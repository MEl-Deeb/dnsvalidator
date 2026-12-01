import sys
import threading
import time
from pathlib import Path

import dns.resolver
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dnsvalidator import dnsvalidator as dv  # noqa: E402
from dnsvalidator.lib.core.input import InputParser  # noqa: E402
from dnsvalidator.lib.core.output import OutputHelper  # noqa: E402


class DummyAnswer(list):
    pass


class DummyRR:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


def make_answer(values):
    return DummyAnswer([DummyRR(v) for v in values])


def baseline_result(server, provider=None, answers=("93.184.216.34",), nxdomain=True, root="iana.org"):
    return dv.BaselineResult(
        server=server,
        provider=provider or dv.provider_key_for_ip(server),
        positive_answers={root: tuple(sorted(answers))},
        nxdomain_probe=nxdomain,
    )


def test_same_known_provider_not_counted_as_independent(monkeypatch, tmp_path):
    (tmp_path / "targets.txt").write_text("203.0.113.10\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(tmp_path / "targets.txt"),
        "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "1.0.0.1",
        "--min-baselines", "2",
    ])

    def fake_resolve(self, name, rdtype):
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    with pytest.raises(dv.BaselineInitializationError) as exc:
        dv.select_healthy_baselines(
            args.baselines, args.rootdomain, args.positive_baselines, args.query,
            1.0, 2.0, args.min_baselines,
        )
    assert "got 1" in str(exc.value)


def test_different_known_providers_counted_as_independent(monkeypatch, tmp_path):
    (tmp_path / "targets.txt").write_text("203.0.113.10\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(tmp_path / "targets.txt"),
        "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.4.4",
        "--min-baselines", "2",
    ])

    def fake_resolve(self, name, rdtype):
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines, args.rootdomain, args.positive_baselines, args.query,
        1.0, 2.0, args.min_baselines,
    )
    providers = {h.provider for h in healthy}
    assert providers == {"cloudflare", "google"}


def test_custom_baselines_grouped_by_ip_by_default(monkeypatch, tmp_path):
    (tmp_path / "targets.txt").write_text("203.0.113.10\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(tmp_path / "targets.txt"),
        "-r", "iana.org", "--no-color",
        "--baseline", "203.0.113.53", "--baseline", "203.0.113.54",
        "--min-baselines", "2",
    ])

    def fake_resolve(self, name, rdtype):
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines, args.rootdomain, args.positive_baselines, args.query,
        1.0, 2.0, args.min_baselines,
    )
    providers = {h.provider for h in healthy}
    assert "ip:203.0.113.53" in providers
    assert "ip:203.0.113.54" in providers


def test_default_rootdomain_returns_nxdomain():
    args = InputParser().parse(["-t", "1.1.1.1"])
    assert args.rootdomain == "iana.org"
    assert args.positive_baselines == ["iana.org"]


def test_default_rootdomain_must_be_a_nxdomain_zone():
    """The default root domain must be a zone that returns NXDOMAIN for random labels.

    Regression test: example.com was chosen as the default, but example.com (like
    example.org/.net) is an RFC 2606 reserved zone that answers NOERROR/NODATA for
    unknown names. Every baseline then failed its NXDOMAIN probe, so every default
    run aborted with "Insufficient healthy baseline providers".
    """
    from dnsvalidator.lib.core import input as input_module

    assert input_module.DEFAULT_ROOTDOMAIN not in {
        "example.com", "example.org", "example.net", "example.invalid", "example.test",
    }
    # The poisoning-check list must not contain reserved example zones either.
    for domain in input_module.DEFAULT_NXDOMAIN_CHECKS:
        assert not domain.startswith("example."), domain


def test_noanswer_on_root_probe_reports_actionable_error(monkeypatch):
    """A NOERROR/NODATA baseline probe must fail with a hint, not a silent abort."""
    import dns.resolver

    messages = []

    class FakeOutput:
        def terminal(self, level, target, message=""):
            messages.append(message)

    def fake_resolve(resolver, name):
        if name == "iana.org":
            return ("192.0.43.8",), None
        # Unknown names in the zone answer NOERROR/NODATA instead of NXDOMAIN.
        return None, dns.resolver.NoAnswer(f"No A records for {name}")

    monkeypatch.setattr(dv, "resolve_a_records", fake_resolve)
    with pytest.raises(dv.BaselineInitializationError):
        dv.select_healthy_baselines(
            ["1.1.1.1", "8.8.8.8"], "example.com", ["iana.org"], "dnsvalidator",
            1.0, 2.0, 2, output=FakeOutput(),
        )
    assert any("does not work as a root domain" in m for m in messages)


def test_duplicate_accepted_resolvers_not_written(tmp_path):
    out = tmp_path / "out.txt"
    args = InputParser().parse(["-t", "1.1.1.1", "-o", str(out), "--no-color", "-r", "iana.org"])
    oh = OutputHelper(args)
    oh.terminal(dv.Level.ACCEPTED, "1.2.3.4", "ok")
    oh.terminal(dv.Level.ACCEPTED, "1.2.3.4", "ok again")
    oh.terminal(dv.Level.ACCEPTED, "5.6.7.8", "ok")
    oh.finalize_output(success=True)
    content = out.read_text(encoding="utf-8").splitlines()
    assert content == ["1.2.3.4", "5.6.7.8"]


def test_worker_exception_cannot_cause_false_positive(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("203.0.113.10\n203.0.113.11\n", encoding="utf-8")
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    def fake_validate(server, *args, **kwargs):
        if server == "203.0.113.10":
            raise RuntimeError("boom")
        return False, "rejected", "bad"

    monkeypatch.setattr(dv, "validate_candidate", fake_validate)
    args = InputParser().parse([
        "-tL", str(targets), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
    ])
    validator = dv.DnsValidator(args)
    code = validator.run()
    assert code == dv.EXIT_NO_VALID_SERVERS
    assert validator.valid_servers == []


def test_bounded_task_submission(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join([f"203.0.113.{i}" for i in range(1, 51)]), encoding="utf-8")
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    active = 0
    max_active = 0
    lock = threading.Lock()

    def fake_validate(server, *args, **kwargs):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return False, "rejected", "no"

    monkeypatch.setattr(dv, "validate_candidate", fake_validate)
    args = InputParser().parse([
        "-tL", str(targets), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
        "-threads", "3",
    ])
    validator = dv.DnsValidator(args)
    code = validator.run()
    assert code == dv.EXIT_NO_VALID_SERVERS
    assert max_active <= 3


def test_overall_timeout_preserves_output(monkeypatch, tmp_path):
    out = tmp_path / "out.txt"
    out.write_text("keep\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join([f"203.0.113.{i}" for i in range(1, 31)]), encoding="utf-8")
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    def slow_validate(*args, **kwargs):
        time.sleep(0.3)
        return True, "accepted", "ok"

    monkeypatch.setattr(dv, "validate_candidate", slow_validate)
    code = dv.main([
        "-tL", str(targets), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
        "-threads", "2", "-timeout", "1", "-o", str(out),
    ])
    assert code == dv.EXIT_TIMEOUT
    assert out.read_text(encoding="utf-8") == "keep\n"