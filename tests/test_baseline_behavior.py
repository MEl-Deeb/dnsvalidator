import sys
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


def make_args(tmp_path, **overrides):
    (tmp_path / "targets.txt").write_text("198.51.100.10\n", encoding="utf-8")
    argv = ["-tL", str(tmp_path / "targets.txt"), "-r", "iana.org", "--no-color"]
    for k, v in overrides.items():
        flag = f"--{k.replace('_', '-')}"
        if isinstance(v, list):
            for item in v:
                argv.extend([flag, str(item)])
        else:
            argv.extend([flag, str(v)])
    return InputParser().parse(argv)


def test_baseline_legitimate_variation_allowed(monkeypatch, tmp_path):
    args = make_args(tmp_path, baselines=["1.1.1.1", "8.8.8.8"], min_baselines=2)

    def fake_resolve(self, name, rdtype):
        server = self.nameservers[0]
        if name.startswith("dnsvalidator."):
            raise dns.resolver.NXDOMAIN()
        if server == "1.1.1.1":
            return make_answer(["93.184.216.34"])
        return make_answer(["93.184.216.35"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines, args.rootdomain, args.positive_baselines, args.query, 1.0, 2.0, args.min_baselines
    )
    assert len(healthy) == 2
    sets = dv.baseline_positive_sets(healthy, "iana.org")
    assert sets == {("93.184.216.34",), ("93.184.216.35",)}


def test_nxdomain_query_concatenation_is_safe():
    assert dv.build_nxdomain_query("dnsvalidator", "iana.org") == "dnsvalidator.iana.org"
    assert dv.build_nxdomain_query("dnsvalidator", "iana.org.") == "dnsvalidator.iana.org"
    assert dv.build_nxdomain_query("", "iana.org") == "dnsvalidator.iana.org"


def test_baseline_refused_nxdomain_probe_excludes_baseline(monkeypatch, tmp_path):
    args = make_args(tmp_path, baselines=["9.9.9.9", "1.1.1.1", "8.8.8.8"], min_baselines=2)

    def fake_resolve(self, name, rdtype):
        server = self.nameservers[0]
        if name.startswith("dnsvalidator."):
            if server == "9.9.9.9":
                raise dns.resolver.NoNameservers(request=None, errors=[])
            raise dns.resolver.NXDOMAIN()
        return make_answer(["93.184.216.34"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    healthy = dv.select_healthy_baselines(
        args.baselines, args.rootdomain, args.positive_baselines, args.query, 1.0, 2.0, args.min_baselines
    )
    assert [h.server for h in healthy] == ["1.1.1.1", "8.8.8.8"]


def test_no_valid_servers_returns_exit_code_1(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("1.2.3.4\n", encoding="utf-8")
    healthy = [dv.BaselineResult("1.1.1.1", "1.1.1.1", {"iana.org": ("93.184.216.34",)}, True),
               dv.BaselineResult("8.8.8.8", "8.8.8.8", {"iana.org": ("93.184.216.34",)}, True)]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)
    monkeypatch.setattr(dv, "validate_candidate", lambda *a, **k: (False, "rejected", "bad"))
    args = InputParser().parse([
        "-tL", str(targets), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
    ])
    validator = dv.DnsValidator(args)
    code = validator.run()
    assert code == dv.EXIT_NO_VALID_SERVERS


def test_output_not_overwritten_when_no_valid_servers(monkeypatch, tmp_path):
    out = tmp_path / "out.txt"
    out.write_text("keep\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("1.2.3.4\n", encoding="utf-8")
    healthy = [dv.BaselineResult("1.1.1.1", "1.1.1.1", {"iana.org": ("93.184.216.34",)}, True),
               dv.BaselineResult("8.8.8.8", "8.8.8.8", {"iana.org": ("93.184.216.34",)}, True)]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)
    monkeypatch.setattr(dv, "validate_candidate", lambda *a, **k: (False, "rejected", "bad"))
    code = dv.main([
        "-tL", str(targets), "-o", str(out), "-r", "iana.org", "--no-color",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8", "--min-baselines", "2",
    ])
    assert code == dv.EXIT_NO_VALID_SERVERS
    assert out.read_text(encoding="utf-8") == "keep\n"
