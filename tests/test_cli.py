"""The command line: `python3 intelbridge [--dry-run | --preflight]`."""
import importlib.util
import subprocess
import sys

import pytest

import intelbridge as ib
import util.util as util
from conftest import REPO


def bridge_main():
    """intelbridge/__main__.py, imported under another name."""
    spec = importlib.util.spec_from_file_location("bridge_main", REPO / "intelbridge" / "__main__.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_help_works_without_a_config(tmp_path):
    result = subprocess.run([sys.executable, str(REPO / "intelbridge"), "--help"], cwd=tmp_path,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "--dry-run" in result.stdout and "--preflight" in result.stdout
    assert not (tmp_path / "logs").exists(), "--help starts nothing"


def test_dry_run_and_preflight_cannot_be_combined(capsys):
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().parse_args(["--dry-run", "--preflight"])
    assert exit_info.value.code == 2


@pytest.mark.parametrize("argv, expect", [([], ("start", False)), (["--dry-run"], ("start", True)),
                                          (["--preflight"], ("preflight", False))])
def test_each_mode_starts_the_bridge_its_way(monkeypatch, argv, expect):
    seen = []

    class Bridge:
        def __init__(self, dry_run=False):
            self.dry_run = dry_run

        def start(self):
            seen.append(("start", self.dry_run))

        def preflight(self):
            seen.append(("preflight", self.dry_run))
            return 0
    monkeypatch.setattr(ib, "IntelBridge", Bridge)
    monkeypatch.setattr(util, "start_log", lambda: None)
    main = bridge_main().main
    if expect[0] == "preflight":
        with pytest.raises(SystemExit) as exit_info:
            main(argv)
        assert exit_info.value.code == 0
    else:
        main(argv)
    assert seen == [expect]


# --- under cron, stderr is usually discarded: the log file must say why a run failed --

def run_bridge(directory, config):
    """`python3 intelbridge` in directory, with config as its config.ini (None: no config.ini)."""
    if config is not None:
        (directory / "config.ini").write_text(config)
    return subprocess.run([sys.executable, str(REPO / "intelbridge")], cwd=directory,
                          capture_output=True, text=True, timeout=60)


def run_log(directory):
    [log] = (directory / "logs").glob("*_intel_bridge_log.log")
    return log.read_text()


@pytest.mark.parametrize("change, expect", [
    (lambda c: None, "config.ini has no 'CROWDSTRIKE' section or setting"),
    (lambda c: c.replace("[CHRON]\ndisable_loop=1\n", ""), "config.ini has no 'CHRON' section or setting"),
    (lambda c: c.replace("[ZSCALER]\n", "[ZSCALER]\nactivate_pending_changes=maybe\n"),
     "config.ini [ZSCALER] activate_pending_changes must be true or false; got 'maybe'"),
    (lambda c: c.replace("[HTTP]\n", "[HTTP]\nmax_retries=-1\n"), "max_retries"),
], ids=["no config.ini", "missing section", "bad flag", "bad HTTP setting"])
def test_a_config_error_at_startup_is_in_the_log_file(tmp_path, workdir, change, expect):
    result = run_bridge(tmp_path, change((workdir / "config.ini").read_text()))
    assert result.returncode == 1, result.stderr
    assert expect in run_log(tmp_path) and expect in result.stderr
    assert "Traceback" not in result.stderr, "a config error is a message, not a crash"


def test_a_single_run_failure_is_in_the_log_file(tmp_path, workdir):
    # state/ as a file: taking the run lock fails before anything signs in.
    (tmp_path / "state").write_text("")
    result = run_bridge(tmp_path, (workdir / "config.ini").read_text())
    assert result.returncode == 1, result.stderr
    log = run_log(tmp_path)
    assert "Loop 1 failed." in log and "Traceback" in log
    assert "Loop 1 failed." in result.stderr
