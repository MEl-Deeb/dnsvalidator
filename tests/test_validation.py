import concurrent.futures
import io
import os
import sys
import threading
from pathlib import Path

import dns.exception
import dns.resolver
import pytest

# Ensure repo root is importable when running from repo
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dnsvalidator.lib.core.input import InputHelper, InputParser  # noqa: E402
from dnsvalidator.lib.core.output import OutputHelper  # noqa: E402
from dnsvalidator import dnsvalidator as dv  # noqa: E402


class DummyAnswer(list):
    def __init__(self, values):
        super().__init__(values)


class DummyRR:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


def make_answer(values):
    return DummyAnswer([DummyRR(v) for v in values])


def make_args(tmp_path, **overrides):
    argv = [
        "-tL",
        str(tmp_path / "targets.txt"),
        "-r",
        overrides.pop("rootdomain", "iana.org"),
        "-q",
        overrides.pop("query", "dnsvalidator"),
        "--no-color",
    ]
    for key, value in overrides.items():
        flag = f"--{key.replace('_', '-')}"
        if isinstance(value, bool):
            if value:
                argv.append(flag)
        elif isinstance(value, list):
            for item in value:
                argv.extend([flag, str(item)])
        else:
            argv.extend([flag, str(value)])
    (tmp_path / "targets.txt").write_text("198.51.100.10\n", encoding="utf-8")
    return InputParser().parse(argv)


def baseline_result(server, root="iana.org", answers=("93.184.216.34",), nxdomain=True):
    return dv.BaselineResult(
        server=server,
        provider=server,
        positive_answers={root: tuple(sorted(answers))},
        nxdomain_probe=nxdomain,
    )


def test_existing_cli_args_compatibility(tmp_path):
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("1.1.1.1\n8.8.8.8\n", encoding="utf-8")
    p = InputParser()
    args = p.parse(["-tL", str(resolvers), "-threads", "20", "-o", "resolvers.txt"])
    assert args.threads == 20
    assert args.output == "resolvers.txt"
    # Default root domain changed to iana.org (documented intentional change).
    assert args.rootdomain == "iana.org"
    assert args.query == "dnsvalidator"
    assert args.target_list == ["1.1.1.1", "8.8.8.8"]

    args2 = p.parse(["-tL", str(resolvers), "-threads", "20", "-o", "validated.txt"])
    assert args2.output == "validated.txt"

    args3 = p.parse(["-t", "1.1.1.1", "-r", "iana.org", "-threads", "1", "-timeout", "30"])
    assert args3.target == "1.1.1.1"
    assert args3.rootdomain == "iana.org"
    assert args3.threads == 1
    assert args3.timeout == 30


def test_baseline_initialization_success(monkeypatch, tmp_path):
    args = make_args(tmp_path, baselines=["1.1.1.1", "8.8.8.8"], min_baselines=2)

    def fake_resolve(self, name, rdtype):
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines,
        args.rootdomain,
        args.positive_baselines,
        args.query,
        1.0,
        2.0,
        args.min_baselines,
    )
    assert len(healthy) == 2
    assert all(h.healthy for h in healthy)


def test_one_baseline_refused_others_continue(monkeypatch, tmp_path):
    args = make_args(tmp_path, baselines=["9.9.9.9", "1.1.1.1", "8.8.8.8"], min_baselines=2)

    def fake_resolve(self, name, rdtype):
        server = self.nameservers[0]
        if server == "9.9.9.9":
            # Simulate REFUSED/NoNameservers style failure from dnspython.
            raise dns.resolver.NoNameservers(request=None, errors=[])
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines,
        args.rootdomain,
        args.positive_baselines,
        args.query,
        1.0,
        2.0,
        args.min_baselines,
    )
    assert [h.server for h in healthy] == ["1.1.1.1", "8.8.8.8"]


def test_baseline_timeouts_and_servfail_fail_safely(monkeypatch, tmp_path):
    args = make_args(tmp_path, baselines=["1.1.1.1", "8.8.8.8"], min_baselines=2)

    def fake_resolve(self, name, rdtype):
        server = self.nameservers[0]
        if server == "1.1.1.1":
            raise dns.exception.Timeout()
        raise dns.resolver.NoNameservers(request=None, errors=[])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    with pytest.raises(dv.BaselineInitializationError):
        dv.select_healthy_baselines(
            args.baselines,
            args.rootdomain,
            args.positive_baselines,
            args.query,
            1.0,
            2.0,
            args.min_baselines,
        )


def test_insufficient_independent_baselines(tmp_path):
    args = make_args(tmp_path, baselines=["1.1.1.1"], min_baselines=2)
    with pytest.raises(dv.BaselineInitializationError):
        dv.select_healthy_baselines(
            args.baselines,
            args.rootdomain,
            args.positive_baselines,
            args.query,
            1.0,
            2.0,
            args.min_baselines,
        )


def test_identical_records_different_order(monkeypatch):
    healthy = [
        baseline_result("1.1.1.1", answers=("1.2.3.4", "5.6.7.8")),
        baseline_result("8.8.8.8", answers=("5.6.7.8", "1.2.3.4")),
    ]

    def fake_resolve(self, name, rdtype):
        if "dnsvalidator.iana.org" in name:
            raise dns.resolver.NXDOMAIN()
        if name.startswith("rand") or name.split(".")[0].isalnum() and len(name.split(".")[0]) == 10:
            # Random poisoning/root-nxdomain checks should be NXDOMAIN
            if name.endswith(".iana.org") or name.endswith(".facebook.com") or name.endswith(".paypal.com") or name.endswith(".google.com") or name.endswith(".bet365.com") or name.endswith(".wikileaks.com"):
                # distinguish by checking exact positive root
                if name == "iana.org":
                    return make_answer(["5.6.7.8", "1.2.3.4"])
                # random subdomain of iana.org is NXDOMAIN; other checks in fixture are NXDOMAIN
                if name.count(".") >= 2 and name.endswith(".iana.org") and name != "dnsvalidator.iana.org":
                    raise dns.resolver.NXDOMAIN()
        if name == "iana.org":
            return make_answer(["5.6.7.8", "1.2.3.4"])
        if name.startswith("dnsvalidator.iana.org"):
            raise dns.resolver.NXDOMAIN()
        raise dns.resolver.NXDOMAIN()

    # Deterministic: drive by explicit sequence to avoid rand() ambiguity.
    calls = []

    def fake_resolve2(self, name, rdtype):
        calls.append(name)
        if name == "iana.org":
            return make_answer(["5.6.7.8", "1.2.3.4"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve2)
    monkeypatch.setattr(dv, "nxdomainchecks", ["facebook.com"])
    ok, status, _ = dv.validate_candidate(
        "9.9.9.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert ok and status == "accepted"


def test_legitimate_dns_answer_variation(monkeypatch):
    healthy = [
        baseline_result("1.1.1.1", answers=("93.184.216.34",)),
        baseline_result("8.8.8.8", answers=("93.184.216.35",)),
    ]

    def fake_resolve(self, name, rdtype):
        if name == "iana.org":
            return make_answer(["93.184.216.35"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ok, status, _ = dv.validate_candidate(
        "9.9.9.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert ok and status == "accepted"


def test_incorrect_candidate_positive_response(monkeypatch):
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]

    def fake_resolve(self, name, rdtype):
        if name == "iana.org":
            return make_answer(["1.2.3.4"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ok, status, msg = dv.validate_candidate(
        "9.9.9.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert not ok
    assert status == "rejected"
    assert "mismatch" in msg


def test_invalid_nxdomain_response_rejected(monkeypatch):
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]

    def fake_resolve(self, name, rdtype):
        # Poisoning/root-random NXDOMAIN checks unexpectedly resolve
        if name.endswith(".iana.org") and name != "iana.org":
            return make_answer(["1.2.3.4"])
        if name == "iana.org":
            return make_answer(["93.184.216.34"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ok, status, _ = dv.validate_candidate(
        "9.9.9.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert not ok
    assert status == "rejected"


def test_dns_poisoning_detection(monkeypatch):
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]

    def fake_resolve(self, name, rdtype):
        if name.endswith(".facebook.com"):
            return make_answer(["1.2.3.4"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ok, status, msg = dv.validate_candidate(
        "9.9.9.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert not ok
    assert status == "rejected"
    assert "poisoning" in msg.lower()


def test_invalid_ipv4_addresses():
    for bad in ["256.1.1.1", "1.2.3", "abc", "::1", "1.2.3.4.5", ""]:
        assert InputHelper.validate_ipv4_address(bad) is None
    assert InputHelper.validate_ipv4_address("1.2.3.4") == "1.2.3.4"


def test_concurrent_worker_exceptions_are_handled(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("1.1.1.10\n1.1.1.11\n1.1.1.12\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(targets), "-r", "iana.org", "--no-color", "-threads", "3", "--min-baselines", "2",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
    ])

    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    def fake_validate(server, *a, **k):
        if server.endswith(".11"):
            raise RuntimeError("boom")
        return True, "accepted", "ok"

    monkeypatch.setattr(dv, "validate_candidate", fake_validate)
    validator = dv.DnsValidator(args)
    code = validator.run()
    assert code == dv.EXIT_OK
    assert "1.1.1.11" not in validator.valid_servers
    assert len(validator.valid_servers) == 2


def test_output_file_preserved_on_baseline_failure(monkeypatch, tmp_path):
    out = tmp_path / "resolvers.txt"
    out.write_text("keep-me\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("1.2.3.4\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(targets), "-o", str(out), "--no-color", "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
    ])

    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: (_ for _ in ()).throw(dv.BaselineInitializationError("fail")))
    code = dv.main([
        "-tL", str(targets), "-o", str(out), "--no-color", "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "-r", "iana.org",
    ])
    assert code == dv.EXIT_BASELINE_FAILURE
    assert out.read_text(encoding="utf-8") == "keep-me\n"


def test_output_file_preserved_on_interrupt(monkeypatch, tmp_path):
    out = tmp_path / "resolvers.txt"
    out.write_text("keep-me\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("1.2.3.4\n", encoding="utf-8")

    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    def fake_validate(*a, **k):
        raise KeyboardInterrupt()

    monkeypatch.setattr(dv, "validate_candidate", fake_validate)
    code = dv.main([
        "-tL", str(targets), "-o", str(out), "--no-color", "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
        "-r", "iana.org", "--min-baselines", "2",
    ])
    assert code == dv.EXIT_INTERRUPTED
    assert out.read_text(encoding="utf-8") == "keep-me\n"