#!/usr/bin/env python3
#
# DNSValidator -- modified version.
# Copyright (C) James McLean (@vortexau) and Michael Skelton (@codingo_)
# Original project: https://github.com/vortexau/dnsvalidator
# This repository:  https://github.com/MEl-Deeb/dnsvalidator
# Modifications made in 2026-12-01.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, version 3. See the LICENSE file for the full text.
#
import concurrent.futures
import os
import secrets
import signal
import string
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

import dns.exception
import dns.query
import dns.resolver

from .lib.core.input import (
    DEFAULT_BASELINES,
    DEFAULT_NXDOMAIN_CHECKS,
    DEFAULT_ROOTDOMAIN,
    InputHelper,
    InputParser,
)
from .lib.core.output import Level, OutputHelper

# Exit codes
EXIT_OK = 0
EXIT_NO_VALID_SERVERS = 1
EXIT_BASELINE_FAILURE = 2
EXIT_INVALID_INPUT = 3
EXIT_TIMEOUT = 124
EXIT_INTERRUPTED = 130

# Backward-compatible module-level state (legacy scripts may import these).
baselines = list(DEFAULT_BASELINES)
positivebaselines = [DEFAULT_ROOTDOMAIN]
nxdomainchecks = list(DEFAULT_NXDOMAIN_CHECKS)
goodip = ""
valid_servers = []
responses = {}
arguments = None
output = None


def resolve():
    """Legacy placeholder retained for compatibility."""
    return None


def resolve_address(server):
    """
    Backward-compatible wrapper.

    Legacy code called this with a single server argument and relied on module globals.
    It now returns (ok, status, message) and does not mutate global output/files.
    """
    rootdomain = getattr(arguments, "rootdomain", DEFAULT_ROOTDOMAIN)
    query = getattr(arguments, "query", "dnsvalidator")
    checks = nxdomainchecks
    timeout = float(getattr(arguments, "resolver_timeout", 5.0))
    lifetime = float(getattr(arguments, "resolver_lifetime", 10.0))
    healthy = [item for item in responses.values() if isinstance(item, BaselineResult)]
    if not healthy:
        return False, "error", "baselines not initialized"
    return validate_candidate(server, rootdomain, query, checks, healthy, timeout, lifetime)


class BaselineInitializationError(RuntimeError):
    pass


class InvalidInputError(ValueError):
    pass


@dataclass
class BaselineResult:
    server: str
    provider: str
    positive_answers: Dict[str, Tuple[str, ...]]
    nxdomain_probe: bool
    errors: List[str] = field(default_factory=list)

    @property
    def healthy(self) -> bool:
        return not self.errors

    # Legacy compatibility: old code accessed responses[server]["goodip"/"nxdomain"/"pos"]
    @property
    def goodip(self) -> str:
        # Best-effort legacy value: first answer from first positive baseline.
        for answers in self.positive_answers.values():
            if answers:
                return answers[0]
        return ""

    @property
    def nxdomain(self) -> bool:
        return bool(self.nxdomain_probe)

    @property
    def pos(self) -> Dict[str, str]:
        out = {}
        for name, answers in self.positive_answers.items():
            out[name] = answers[0] if answers else ""
        return out

    def get(self, key, default=None):
        mapping = {
            "goodip": self.goodip,
            "nxdomain": self.nxdomain,
            "pos": self.pos,
        }
        return mapping.get(key, default)

    def __getitem__(self, key):
        mapping = {
            "goodip": self.goodip,
            "nxdomain": self.nxdomain,
            "pos": self.pos,
        }
        if key in mapping:
            return mapping[key]
        raise KeyError(key)


def rand_label(length: int = 10) -> str:
    alphabet = string.ascii_lowercase
    return "".join(secrets.choice(alphabet) for _ in range(length))


def normalize_name(name: str) -> str:
    return str(name).strip().lower().rstrip(".")


def normalize_answers(answer) -> Tuple[str, ...]:
    values: Set[str] = set()
    for rr in answer:
        text = rr.to_text().strip().strip('"').lower()
        if not text:
            continue
        # Normalize IPv4 textual form where possible.
        ip = InputHelper.validate_ipv4_address(text)
        values.add(ip if ip else text)
    return tuple(sorted(values))


def make_resolver(nameservers: Sequence[str], timeout: float, lifetime: float) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(nameservers)
    # dnspython resolver timeout/lifetime semantics: timeout is per try, lifetime overall.
    per_try = max(0.1, float(timeout))
    overall = float(lifetime)
    if overall <= 0:
        overall = per_try
    if overall < per_try:
        overall = per_try
    resolver.timeout = per_try
    resolver.lifetime = overall
    # Avoid search-domain surprises; we pass FQDN-ish names.
    try:
        resolver.search = []
    except Exception:
        pass
    return resolver


def resolve_a_records(
    resolver: dns.resolver.Resolver, name: str
) -> Tuple[Optional[Tuple[str, ...]], Optional[Exception]]:
    qname = normalize_name(name)
    if not qname:
        return None, ValueError("empty query name")
    try:
        answer = resolver.resolve(qname, "A")
        normalized = normalize_answers(answer)
        if not normalized:
            return None, dns.resolver.NoAnswer(f"No A records for {qname}")
        return normalized, None
    except Exception as exc:  # noqa: BLE001 - DNS libs raise many exception types
        return None, exc


def classify_dns_exception(exc: Exception) -> str:
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "NXDOMAIN"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "NOANSWER"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "NONAMESERVERS"
    if isinstance(exc, (dns.exception.Timeout, dns.resolver.LifetimeTimeout)):
        return "TIMEOUT"
    if isinstance(exc, dns.resolver.YXDOMAIN):
        return "YXDOMAIN"
    return exc.__class__.__name__.upper()


def is_hard_dns_failure(exc: Exception) -> bool:
    return isinstance(
        exc,
        (
            dns.exception.Timeout,
            dns.resolver.LifetimeTimeout,
            dns.resolver.NoNameservers,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.YXDOMAIN,
            dns.query.TransferError,
            dns.exception.FormError,
            dns.exception.SyntaxError,
            EOFError,
            OSError,
        ),
    )


def build_nxdomain_query(label: str, rootdomain: str) -> str:
    # Use an explicit dot to avoid accidental concatenation bugs.
    label_part = str(label).strip().strip(".")
    root = normalize_name(rootdomain)
    if not label_part:
        label_part = "dnsvalidator"
    return f"{label_part}.{root}"


def build_random_nxdomain_query(rootdomain: str) -> str:
    return f"{rand_label()}.{normalize_name(rootdomain)}"


def provider_key_for_ip(ip: str) -> str:
    """
    Return a provider grouping key for baseline independence accounting.

    This is a conservative, best-effort mapping for common public DNS providers.
    Custom/unrecognized IPs are treated as their own provider group (by IP) to
    avoid incorrectly collapsing distinct operators.
    """
    known_groups = {
        "1.1.1.1": "cloudflare",
        "1.0.0.1": "cloudflare",
        "8.8.8.8": "google",
        "8.8.4.4": "google",
        "9.9.9.9": "quad9",
        "149.112.112.112": "quad9",
        "149.112.112.10": "quad9",
        "149.112.112.11": "quad9",
        "208.67.222.222": "opendns",
        "208.67.220.220": "opendns",
        "208.67.222.220": "opendns",
        "208.67.220.222": "opendns",
    }
    return known_groups.get(ip, f"ip:{ip}")


def select_healthy_baselines(
    baselines: Sequence[str],
    rootdomain: str,
    positive_baselines: Sequence[str],
    nxdomain_label: str,
    timeout: float,
    lifetime: float,
    min_baselines: int,
    output: Optional[OutputHelper] = None,
) -> List[BaselineResult]:
    results: List[BaselineResult] = []
    seen = set()

    for raw in baselines:
        ip = InputHelper.validate_ipv4_address(raw)
        if not ip:
            msg = f"invalid IPv4 baseline address: {raw}"
            if output:
                output.terminal(Level.ERROR, raw, msg)
            results.append(
                BaselineResult(
                    server=str(raw),
                    provider=str(raw),
                    positive_answers={},
                    nxdomain_probe=False,
                    errors=[msg],
                )
            )
            continue
        if ip in seen:
            if output:
                output.terminal(Level.VERBOSE, ip, "duplicate baseline, skipping")
            continue
        seen.add(ip)

        if output:
            output.terminal(Level.INFO, ip, "resolving baseline")

        resolver = make_resolver([ip], timeout=timeout, lifetime=lifetime)
        baseline = BaselineResult(
            server=ip,
            provider=provider_key_for_ip(ip),
            positive_answers={},
            nxdomain_probe=False,
        )

        # Positive baseline checks: every configured positive baseline must resolve.
        for pb in positive_baselines:
            answers, err = resolve_a_records(resolver, pb)
            if err is not None:
                kind = classify_dns_exception(err)
                baseline.errors.append(f"{pb}:{kind}:{err}")
                if output:
                    output.terminal(
                        Level.ERROR,
                        ip,
                        f"baseline positive lookup failed for {pb}: {kind}",
                    )
                break
            baseline.positive_answers[normalize_name(pb)] = answers

        if baseline.errors:
            results.append(baseline)
            continue

        # NXDOMAIN probe for the configured rootdomain/label. For a healthy baseline
        # this must be NXDOMAIN; any other result is treated as unhealthy.
        nx_name = build_nxdomain_query(nxdomain_label, rootdomain)
        nx_answers, nx_err = resolve_a_records(resolver, nx_name)
        if nx_err is None:
            baseline.nxdomain_probe = False
            baseline.errors.append(f"{nx_name}:UNEXPECTED_ANSWER:{nx_answers}")
            if output:
                output.terminal(
                    Level.ERROR,
                    ip,
                    f"baseline NXDOMAIN probe unexpectedly resolved {nx_name}",
                )
        elif isinstance(nx_err, dns.resolver.NXDOMAIN):
            baseline.nxdomain_probe = True
        else:
            kind = classify_dns_exception(nx_err)
            hint = ""
            if kind == "NOANSWER":
                hint = (
                    " (the name exists but has no A record; this domain does not work as "
                    "a root domain, choose one that returns NXDOMAIN for random labels)"
                )
            baseline.errors.append(f"{nx_name}:{kind}:{nx_err}")
            if output:
                output.terminal(
                    Level.ERROR,
                    ip,
                    f"baseline NXDOMAIN probe failed for {nx_name}: {kind}{hint}",
                )

        results.append(baseline)

    healthy = [b for b in results if b.healthy]
    healthy_providers = {b.provider for b in healthy}
    if len(healthy_providers) < int(min_baselines):
        healthy_ips = ", ".join(b.server for b in healthy) or "none"
        raise BaselineInitializationError(
            f"Insufficient healthy baseline providers: required {min_baselines}, "
            f"got {len(healthy_providers)} ({healthy_ips})"
        )

    # Baselines may legitimately observe different answer sets (e.g., geo/CDN variance).
    # Accept any healthy baseline-observed set for candidate comparison, but require
    # that every healthy baseline produced an answer for each configured positive domain.
    for pb in positive_baselines:
        key = normalize_name(pb)
        missing = [b.server for b in healthy if key not in b.positive_answers]
        if missing:
            raise BaselineInitializationError(
                f"Healthy baselines missing positive domain {pb}: {missing}"
            )
        answer_sets = {b.positive_answers.get(key) for b in healthy}
        if output and len(answer_sets) > 1:
            output.terminal(
                Level.VERBOSE,
                0,
                f"Baselines report legitimate answer variation for {pb}; accepting any baseline-observed set",
            )

    return healthy


def baseline_positive_sets(healthy: Sequence[BaselineResult], rootdomain: str) -> Set[Tuple[str, ...]]:
    root = normalize_name(rootdomain)
    return {b.positive_answers[root] for b in healthy if root in b.positive_answers}


def baseline_nxdomain_consensus(healthy: Sequence[BaselineResult]) -> bool:
    # Conservative: require all healthy baselines to agree that probe is NXDOMAIN.
    return all(b.nxdomain_probe is True for b in healthy)


def check_nxdomain_poisoning(
    resolver: dns.resolver.Resolver, checks: Sequence[str]
) -> Tuple[bool, str]:
    for domain in checks:
        name = build_random_nxdomain_query(domain)
        answers, err = resolve_a_records(resolver, name)
        if err is None:
            return False, f"DNS poisoning detected: {name} resolved to {answers}"
        if isinstance(err, dns.resolver.NXDOMAIN):
            continue
        return False, f"poisoning check failed for {name}: {classify_dns_exception(err)}"
    return True, "ok"


def validate_candidate(
    server: str,
    rootdomain: str,
    nxdomain_label: str,
    nxdomain_checks: Sequence[str],
    healthy_baselines: Sequence[BaselineResult],
    timeout: float,
    lifetime: float,
) -> Tuple[bool, str, str]:
    ip = InputHelper.validate_ipv4_address(server)
    if not ip:
        return False, "invalid", "skipping as not IPv4"

    resolver = make_resolver([ip], timeout=timeout, lifetime=lifetime)

    poisoning_ok, poisoning_msg = check_nxdomain_poisoning(resolver, nxdomain_checks)
    if not poisoning_ok:
        level = "error" if "poisoning check failed" in poisoning_msg else "rejected"
        return False, level, poisoning_msg

    # Candidate must return NXDOMAIN for a random subdomain of the target root domain.
    random_root_query = build_random_nxdomain_query(rootdomain)
    rand_answers, rand_err = resolve_a_records(resolver, random_root_query)
    if rand_err is None:
        return False, "rejected", f"unexpected answer for {random_root_query}: {rand_answers}"
    if not isinstance(rand_err, dns.resolver.NXDOMAIN):
        return False, "error", f"NXDOMAIN check failed for {random_root_query}: {classify_dns_exception(rand_err)}"

    # Candidate must agree with baseline NXDOMAIN probe behavior for query.rootdomain.
    probe_name = build_nxdomain_query(nxdomain_label, rootdomain)
    probe_answers, probe_err = resolve_a_records(resolver, probe_name)
    if probe_err is None:
        candidate_probe_nxdomain = False
    elif isinstance(probe_err, dns.resolver.NXDOMAIN):
        candidate_probe_nxdomain = True
    else:
        return False, "error", f"NXDOMAIN probe failed for {probe_name}: {classify_dns_exception(probe_err)}"

    expected_probe_nxdomain = baseline_nxdomain_consensus(healthy_baselines)
    if candidate_probe_nxdomain != expected_probe_nxdomain:
        return (
            False,
            "rejected",
            f"NXDOMAIN probe mismatch for {probe_name}: "
            f"candidate={'NXDOMAIN' if candidate_probe_nxdomain else 'ANSWER'} "
            f"expected={'NXDOMAIN' if expected_probe_nxdomain else 'ANSWER'}",
        )

    # Positive resolution must match a trusted baseline-observed answer set.
    candidate_answers, candidate_err = resolve_a_records(resolver, rootdomain)
    if candidate_err is not None:
        return False, "error", f"positive lookup failed for {rootdomain}: {classify_dns_exception(candidate_err)}"

    allowed_sets = baseline_positive_sets(healthy_baselines, rootdomain)
    if not allowed_sets:
        return False, "error", "no healthy baseline positive answer sets available"

    if candidate_answers in allowed_sets:
        return True, "accepted", f"provided valid response: {','.join(candidate_answers)}"

    return (
        False,
        "rejected",
        f"positive answer mismatch for {rootdomain}: got {candidate_answers}, expected one of {sorted(allowed_sets)}",
    )


class DnsValidator:
    def __init__(self, arguments, output: Optional[OutputHelper] = None):
        self.arguments = arguments
        self.output = output or OutputHelper(arguments)
        self.valid_servers: List[str] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._accepted_set: Set[str] = set()

    def close(self, success: bool = False) -> bool:
        """Finalize output; returns False if the output file could not be written."""
        ok = self.output.finalize_output(success=success)
        if not ok:
            self._emit(Level.ERROR, 0, "failed to write output file; existing file preserved")
        return ok

    def _record_valid(self, server: str):
        normalized = str(server).strip()
        with self._lock:
            if normalized and normalized not in self._accepted_set:
                self._accepted_set.add(normalized)
                self.valid_servers.append(normalized)

    def _emit(self, level: Level, target, message: str = ""):
        self.output.terminal(level, target, message)

    def get_targets(self) -> List[str]:
        try:
            targets = list(InputHelper.return_targets(self.arguments))
        except Exception as exc:  # noqa: BLE001
            raise InvalidInputError(str(exc)) from exc
        return targets

    def run(self) -> int:
        try:
            healthy = select_healthy_baselines(
                baselines=self.arguments.baselines,
                rootdomain=self.arguments.rootdomain,
                positive_baselines=self.arguments.positive_baselines,
                nxdomain_label=self.arguments.query,
                timeout=float(getattr(self.arguments, "resolver_timeout", 5.0)),
                lifetime=float(getattr(self.arguments, "resolver_lifetime", 10.0)),
                min_baselines=int(getattr(self.arguments, "min_baselines", 2)),
                output=self.output,
            )
        except BaselineInitializationError as exc:
            self._emit(Level.ERROR, 0, str(exc))
            self.close(success=False)
            return EXIT_BASELINE_FAILURE
        except Exception as exc:  # noqa: BLE001
            self._emit(Level.ERROR, 0, f"baseline initialization failed: {exc}")
            self.close(success=False)
            return EXIT_BASELINE_FAILURE

        try:
            targets = self.get_targets()
        except InvalidInputError as exc:
            self._emit(Level.ERROR, 0, f"invalid input: {exc}")
            self.close(success=False)
            return EXIT_INVALID_INPUT

        max_workers = max(1, int(getattr(self.arguments, "threads", 5)))
        timeout = float(getattr(self.arguments, "resolver_timeout", 5.0))
        lifetime = float(getattr(self.arguments, "resolver_lifetime", 10.0))
        overall_timeout = float(getattr(self.arguments, "timeout", 600))
        deadline = time.monotonic() + overall_timeout if overall_timeout > 0 else None
        timed_out = False

        try:
            self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
            pending: Dict[concurrent.futures.Future, str] = {}
            target_iter = iter(targets)

            def _submit_next() -> bool:
                if self._stop_event.is_set():
                    return False
                if deadline is not None and time.monotonic() >= deadline:
                    return False
                try:
                    server = next(target_iter)
                except StopIteration:
                    return False
                future = self._executor.submit(
                    validate_candidate,
                    server,
                    self.arguments.rootdomain,
                    self.arguments.query,
                    self.arguments.nxdomain_checks,
                    healthy,
                    timeout,
                    lifetime,
                )
                pending[future] = server
                return True

            # Bounded submission: keep at most max_workers tasks in flight.
            for _ in range(max_workers):
                if not _submit_next():
                    break

            while pending:
                if self._stop_event.is_set():
                    break
                wait_timeout = 0.2
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        self._emit(Level.ERROR, 0, "Overall timeout reached; cancelling pending validators")
                        for fut in list(pending):
                            fut.cancel()
                        pending.clear()
                        break
                    wait_timeout = min(wait_timeout, remaining)

                done, _ = concurrent.futures.wait(
                    set(pending.keys()),
                    timeout=wait_timeout,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )

                if not done:
                    # Refill queue if there is capacity/time (bounded submission).
                    while len(pending) < max_workers and _submit_next():
                        pass
                    continue

                for future in done:
                    server = pending.pop(future, None)
                    if server is None:
                        continue
                    try:
                        ok, status, message = future.result()
                    except KeyboardInterrupt:
                        raise
                    except concurrent.futures.CancelledError:
                        continue
                    except Exception as exc:  # noqa: BLE001
                        self._emit(Level.ERROR, server, f"worker exception: {exc}")
                        continue

                    if status == "invalid":
                        self._emit(Level.VERBOSE, server, message)
                    elif ok:
                        self._emit(Level.ACCEPTED, server, message)
                        self._record_valid(server)
                    elif status == "error":
                        self._emit(Level.ERROR, server, message)
                    else:
                        self._emit(Level.REJECTED, server, message)

                while len(pending) < max_workers and _submit_next():
                    pass
        except KeyboardInterrupt:
            self._stop_event.set()
            self._emit(Level.ERROR, 0, "Interrupted by user")
            self._shutdown_executor(wait=False, cancel_futures=True)
            self.close(success=False)
            return EXIT_INTERRUPTED
        finally:
            self._shutdown_executor(wait=not timed_out and not self._stop_event.is_set(), cancel_futures=timed_out or self._stop_event.is_set())
            self._executor = None

        if timed_out:
            self._emit(Level.ERROR, 0, "Validation aborted due to overall timeout")
            self.close(success=False)
            return EXIT_TIMEOUT

        if self._stop_event.is_set():
            # Stopped by a signal without an exception propagating (defensive).
            self._emit(Level.ERROR, 0, "Interrupted by user")
            self.close(success=False)
            return EXIT_INTERRUPTED

        self._emit(
            Level.INFO,
            0,
            f"Finished. Discovered {len(self.valid_servers)} valid servers",
        )
        output_ok = self.close(success=True)
        if not output_ok:
            # Results exist but could not be persisted; treat as a fatal runtime error
            # rather than reporting success with a silently missing output file.
            return EXIT_BASELINE_FAILURE
        return EXIT_OK if self.valid_servers else EXIT_NO_VALID_SERVERS

    def _shutdown_executor(self, wait: bool, cancel_futures: bool):
        executor = self._executor
        if executor is None:
            return
        try:
            executor.shutdown(wait=wait, cancel_futures=cancel_futures)
        except TypeError:
            # Python <3.9 compatibility (not expected here, but harmless).
            executor.shutdown(wait=wait)


def _install_signal_handlers(stop_event: threading.Event):
    previous = {}

    def _handler(signum, frame):  # noqa: ARG001
        stop_event.set()
        raise KeyboardInterrupt()

    # SIGBREAK is the Windows equivalent of SIGTERM (Ctrl+Break / service stop).
    # It is absent on POSIX, where getattr() returns None and it is skipped.
    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            previous[sig] = signal.getsignal(sig)
            signal.signal(sig, _handler)
        except Exception:  # noqa: BLE001
            # signal.signal can fail in non-main threads; ignore.
            pass
    return previous


def _restore_signal_handlers(previous):
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except Exception:  # noqa: BLE001
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    parser = InputParser()
    try:
        parsed = parser.parse(list(argv))
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except SystemExit as exc:
        # argparse exits 0 for --help and 2 for usage/argument errors. Exit code 2
        # is reserved here for baseline failure, so usage errors map to
        # EXIT_INVALID_INPUT to keep exit codes unambiguous for scripts.
        code = exc.code if isinstance(exc.code, int) else 2
        return EXIT_OK if code == 0 else EXIT_INVALID_INPUT
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[ERROR] invalid arguments: {exc}\n")
        return EXIT_INVALID_INPUT

    # Keep module-level aliases in sync for legacy imports.
    global arguments, output, baselines, positivebaselines, nxdomainchecks, valid_servers, responses, goodip
    arguments = parsed
    baselines = list(parsed.baselines)
    positivebaselines = list(parsed.positive_baselines)
    nxdomainchecks = list(parsed.nxdomain_checks)
    valid_servers = []
    responses = {}
    goodip = ""

    try:
        output = OutputHelper(arguments)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[ERROR] cannot prepare output file {parsed.output!r}: {exc}\n")
        return EXIT_INVALID_INPUT
    output.print_banner()

    stop_event = threading.Event()
    previous_handlers = _install_signal_handlers(stop_event)
    validator = DnsValidator(arguments, output=output)
    validator._stop_event = stop_event
    try:
        code = int(validator.run())
        valid_servers[:] = validator.valid_servers
        return code
    except KeyboardInterrupt:
        output.terminal(Level.ERROR, 0, "Interrupted by user")
        validator.close(success=False)
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001
        output.terminal(Level.ERROR, 0, f"fatal error: {exc}")
        validator.close(success=False)
        return EXIT_BASELINE_FAILURE
    finally:
        _restore_signal_handlers(previous_handlers)


if __name__ == "__main__":
    raise SystemExit(main())
