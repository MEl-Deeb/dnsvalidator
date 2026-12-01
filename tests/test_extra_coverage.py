import sys
import time
from pathlib import Path

import dns.resolver
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dnsvalidator import dnsvalidator as dv  # noqa: E402
from dnsvalidator.lib.core.input import InputParser  # noqa: E402


class DummyAnswer(list):
    pass


class DummyRR:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


def make_answer(values):
    return DummyAnswer([DummyRR(v) for v in values])


def baseline_result(server, answers=("93.184.216.34",), nxdomain=True):
    return dv.BaselineResult(server, server, {"iana.org": tuple(sorted(answers))}, nxdomain)


def test_nxdomain_probe_mismatch_rejected(monkeypatch):
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]

    def fake_resolve(self, name, rdtype):
        if name == "iana.org":
            return make_answer(["93.184.216.34"])
        if name == "dnsvalidator.iana.org":
            # candidate unexpectedly resolves probe name
            return make_answer(["1.2.3.4"])
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ok, status, msg = dv.validate_candidate(
        "203.0.113.10", "iana.org", "dnsvalidator", ["facebook.com"], healthy, 1.0, 2.0
    )
    assert not ok
    assert status == "rejected"
    assert "NXDOMAIN probe mismatch" in msg


def test_invalid_baseline_ip_causes_insufficient_baselines(tmp_path):
    (tmp_path / "targets.txt").write_text("1.2.3.4\n", encoding="utf-8")
    args = InputParser().parse([
        "-tL", str(tmp_path / "targets.txt"), "-r", "iana.org", "--no-color",
        "--baseline", "not-an-ip", "--baseline", "8.8.8.8", "--min-baselines", "2",
    ])
    with pytest.raises(dv.BaselineInitializationError):
        dv.select_healthy_baselines(
            args.baselines, args.rootdomain, args.positive_baselines, args.query, 1.0, 2.0, args.min_baselines
        )


def test_overall_timeout_stops_work(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join([f"203.0.113.{i}" for i in range(1, 31)]), encoding="utf-8")
    healthy = [baseline_result("1.1.1.1"), baseline_result("8.8.8.8")]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    def slow_validate(*args, **kwargs):
        time.sleep(0.3)
        return True, "accepted", "ok"

    monkeypatch.setattr(dv, "validate_candidate", slow_validate)
    args = InputParser().parse([
        "-tL", str(targets), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
        "-threads", "2", "-timeout", "1",
    ])
    validator = dv.DnsValidator(args)
    start = time.time()
    code = validator.run()
    elapsed = time.time() - start
    assert code == dv.EXIT_TIMEOUT
    assert elapsed < 6
    assert len(validator.valid_servers) < 30