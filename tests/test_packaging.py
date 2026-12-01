"""Packaging and CLI exit-code regression tests.

These tests must never touch the network: everything here is local-only.
"""

import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dnsvalidator import dnsvalidator as dv  # noqa: E402
from dnsvalidator.lib.core.__version__ import __version__  # noqa: E402
from dnsvalidator.lib.core.input import InputParser  # noqa: E402
from dnsvalidator.lib.core.output import OutputHelper  # noqa: E402


def test_setup_py_works_without_requirements_files(tmp_path):
    """setup.py must not crash when the requirements files are absent.

    Regression test for the sdist build failure: requirements.txt is not part of
    the sdist unless MANIFEST.in includes it, and setup.py previously raised
    FileNotFoundError while computing install_requires.
    """
    import shutil

    # Recreate the minimal layout of an unpacked sdist without requirements files.
    shutil.copy2(REPO_ROOT / "setup.py", tmp_path / "setup.py")
    shutil.copy2(REPO_ROOT / "README.md", tmp_path / "README.md")
    pkg = tmp_path / "dnsvalidator"
    (pkg / "lib" / "core").mkdir(parents=True)
    for rel in (
        "__init__.py",
        "dnsvalidator.py",
        "lib/__init__.py",
        "lib/core/__init__.py",
        "lib/core/__version__.py",
        "lib/core/input.py",
        "lib/core/output.py",
    ):
        shutil.copy2(REPO_ROOT / "dnsvalidator" / rel, pkg / rel)
    # Also drop README.md to exercise the long_description fallback.
    (tmp_path / "README.md").unlink()
    assert not (tmp_path / "requirements.txt").exists()
    assert not (tmp_path / "test-requirements.txt").exists()

    code = (
        "import runpy, setuptools, sys\n"
        "captured = {}\n"
        "setuptools.setup = lambda **kw: captured.update(kw)\n"
        "sys.argv = ['setup.py']\n"
        "runpy.run_path('setup.py', run_name='__main__')\n"
        "assert captured['install_requires'], 'install_requires must have fallback pins'\n"
        "assert captured['extras_require']['test'], 'test extras must have fallback pins'\n"
        "assert captured['long_description'], 'long_description must have a fallback'\n"
        "assert 'dnspython' in ' '.join(captured['install_requires'])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_manifest_declares_packaging_inputs():
    manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    for required in ("README.md", "requirements.txt", "test-requirements.txt"):
        assert required in manifest


def test_built_artifacts_contain_required_metadata():
    dist = REPO_ROOT / "dist"
    wheels = sorted(dist.glob("dnsvalidator-*.whl"))
    sdists = sorted(dist.glob("dnsvalidator-*.tar.gz"))
    if not wheels or not sdists:
        pytest.skip("build artifacts not present; run 'python -m build' first")

    wheel = wheels[-1]
    assert f"dnsvalidator-{__version__}" in wheel.name
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        entry_points = archive.read(f"dnsvalidator-{__version__}.dist-info/entry_points.txt").decode()
        metadata = archive.read(f"dnsvalidator-{__version__}.dist-info/METADATA").decode()
    assert "dnsvalidator/dnsvalidator.py" in names
    assert "dnsvalidator = dnsvalidator.dnsvalidator:main" in entry_points
    assert f"Version: {__version__}" in metadata
    assert "Requires-Dist: dnspython" in metadata

    sdist = sdists[-1]
    with tarfile.open(sdist) as archive:
        sdist_names = archive.getnames()
    root = f"dnsvalidator-{__version__}"
    assert f"{root}/requirements.txt" in sdist_names
    assert f"{root}/test-requirements.txt" in sdist_names
    assert f"{root}/README.md" in sdist_names
    assert f"{root}/dnsvalidator/dnsvalidator.py" in sdist_names


def test_cli_help_exits_zero(capsys):
    assert dv.main(["--help"]) == dv.EXIT_OK


def test_cli_usage_error_exits_invalid_input():
    # A usage error from argparse must not collide with EXIT_BASELINE_FAILURE.
    assert dv.main(["--definitely-not-a-flag"]) == dv.EXIT_INVALID_INPUT
    assert dv.EXIT_INVALID_INPUT != dv.EXIT_BASELINE_FAILURE


def test_unwritable_output_path_exits_invalid_input(monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    # Parent directory path component is a regular file -> creation must fail.
    out = blocker / "nested" / "resolvers.txt"
    code = dv.main(["-t", "1.1.1.1", "-o", str(out), "--no-color", "-r", "iana.org"])
    assert code == dv.EXIT_INVALID_INPUT


def test_failed_atomic_replace_reports_error_and_cleans_temp(monkeypatch, tmp_path):
    """If os.replace fails, no temp file is left behind and the exit code is non-zero."""
    out = tmp_path / "resolvers.txt"
    out.write_text("keep-me\n", encoding="utf-8")
    args = InputParser().parse(["-t", "1.1.1.1", "-o", str(out), "--no-color", "-r", "iana.org"])
    helper = OutputHelper(args)
    helper.terminal(dv.Level.ACCEPTED, "1.2.3.4", "ok")
    temp_path = helper._temp_output_path
    assert temp_path and Path(temp_path).exists()

    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(dv.os, "replace", boom)
    assert helper.finalize_output(success=True) is False
    assert not Path(temp_path).exists(), "temp file must be cleaned up"
    assert out.read_text(encoding="utf-8") == "keep-me\n"


def test_stop_event_yields_interrupted_exit(monkeypatch, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join(f"203.0.113.{i}" for i in range(1, 11)), encoding="utf-8")
    healthy = [
        dv.BaselineResult("1.1.1.1", "cloudflare", {"iana.org": ("93.184.216.34",)}, True),
        dv.BaselineResult("8.8.8.8", "google", {"iana.org": ("93.184.216.34",)}, True),
    ]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)

    args = InputParser().parse([
        "-tL", str(targets), "--no-color", "-r", "iana.org",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
    ])
    validator = dv.DnsValidator(args)
    # Simulate a signal arriving before any work is scheduled.
    validator._stop_event.set()
    monkeypatch.setattr(dv, "validate_candidate", lambda *a, **k: (True, "accepted", "ok"))
    assert validator.run() == dv.EXIT_INTERRUPTED
    assert validator.valid_servers == []


def test_silent_mode_does_not_print_duplicates(tmp_path, capsys):
    out = tmp_path / "out.txt"
    args = InputParser().parse(["-t", "1.1.1.1", "-o", str(out), "--silent", "-r", "iana.org"])
    helper = OutputHelper(args)
    helper.terminal(dv.Level.ACCEPTED, "1.2.3.4", "ok")
    helper.terminal(dv.Level.ACCEPTED, "1.2.3.4", "dup")
    helper.finalize_output(success=True)
    printed = capsys.readouterr().out.split()
    assert printed.count("1.2.3.4") == 1
    assert out.read_text(encoding="utf-8") == "1.2.3.4\n"


def test_sigbreak_handler_is_catchable(monkeypatch):
    """Windows sends SIGBREAK/CTRL_BREAK_EVENT; it must be handled, not fatal."""
    import signal

    sigbreak = getattr(signal, "SIGBREAK", None)
    if sigbreak is None:
        pytest.skip("SIGBREAK is Windows-only")

    stop_event = dv.threading.Event()
    previous = dv._install_signal_handlers(stop_event)
    try:
        assert signal.getsignal(sigbreak) is not signal.SIG_DFL
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(sigbreak)
        assert stop_event.is_set()
    finally:
        dv._restore_signal_handlers(previous)


def test_pending_temp_files_cleaned_up_on_exit(tmp_path):
    """Temp files registered for cleanup are removed by the atexit helper."""
    from dnsvalidator.lib.core import output as output_module

    out = tmp_path / "out.txt"
    args = InputParser().parse(["-t", "1.1.1.1", "-o", str(out), "--no-color", "-r", "iana.org"])
    helper = OutputHelper(args)
    temp_path = helper._temp_output_path
    assert temp_path in output_module._PENDING_TEMP_FILES

    # At interpreter exit the file object is already closed, so close it first.
    helper._temp_output_file.close()
    helper._temp_output_file = None
    output_module._remove_pending_temp_files()
    assert not Path(temp_path).exists()
    assert temp_path not in output_module._PENDING_TEMP_FILES


def test_cleanup_ignores_already_removed_temp_files(tmp_path):
    """The atexit helper must tolerate temp files that no longer exist."""
    from dnsvalidator.lib.core import output as output_module

    missing = tmp_path / ".dnsvalidator-gone.tmp"
    output_module._PENDING_TEMP_FILES.add(str(missing))
    output_module._remove_pending_temp_files()
    assert str(missing) not in output_module._PENDING_TEMP_FILES


def test_successful_run_leaves_no_temp_files(monkeypatch, tmp_path):
    out = tmp_path / "out.txt"
    targets = tmp_path / "targets.txt"
    targets.write_text("203.0.113.7\n", encoding="utf-8")
    healthy = [
        dv.BaselineResult("1.1.1.1", "cloudflare", {"iana.org": ("192.0.43.8",)}, True),
        dv.BaselineResult("8.8.8.8", "google", {"iana.org": ("192.0.43.8",)}, True),
    ]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)
    monkeypatch.setattr(dv, "validate_candidate", lambda *a, **k: (True, "accepted", "ok"))

    code = dv.main([
        "-tL", str(targets), "-o", str(out), "--no-color", "-r", "iana.org",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
    ])
    assert code == dv.EXIT_OK
    assert out.read_text(encoding="utf-8") == "203.0.113.7\n"
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".dnsvalidator-")]
    assert leftovers == [], f"temp files left behind: {leftovers}"


def test_output_write_failure_maps_to_nonzero_exit(monkeypatch, tmp_path):
    out = tmp_path / "resolvers.txt"
    targets = tmp_path / "targets.txt"
    targets.write_text("203.0.113.5\n", encoding="utf-8")

    healthy = [
        dv.BaselineResult(
            server="1.1.1.1",
            provider="cloudflare",
            positive_answers={"iana.org": ("93.184.216.34",)},
            nxdomain_probe=True,
        ),
        dv.BaselineResult(
            server="8.8.8.8",
            provider="google",
            positive_answers={"iana.org": ("93.184.216.34",)},
            nxdomain_probe=True,
        ),
    ]
    monkeypatch.setattr(dv, "select_healthy_baselines", lambda **kwargs: healthy)
    monkeypatch.setattr(dv, "validate_candidate", lambda *a, **k: (True, "accepted", "ok"))
    monkeypatch.setattr(dv.os, "replace", lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")))

    code = dv.main([
        "-tL", str(targets), "-o", str(out), "--no-color", "-r", "iana.org",
        "--baseline", "1.1.1.1", "--baseline", "8.8.8.8",
    ])
    assert code == dv.EXIT_BASELINE_FAILURE
    assert not out.exists()
