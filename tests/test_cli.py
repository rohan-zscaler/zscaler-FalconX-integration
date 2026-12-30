"""The command line: `python3 intelbridge [--dry-run | --preflight]`."""
import importlib.util
import os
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


def test_version_is_the_release_and_starts_nothing(tmp_path):
    from util.version import __version__
    result = subprocess.run([sys.executable, str(REPO / "intelbridge"), "--version"], cwd=tmp_path,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"Intel Bridge {__version__}\n"
    assert not (tmp_path / "logs").exists(), "--version starts nothing"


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
     "config.ini [ZSCALER] activate_pending_changes must be true or false"),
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


# configparser quotes the line it can't parse, and a secret wrapped onto a second line
# would be that line: the log names only where the problem is.
SECRET = "FAKE-SECRET-part2-do-not-log"


@pytest.mark.parametrize("change, expect", [
    (lambda c: c.replace("secret=test-secret\n", f"secret=test-secret\n{SECRET}\n"),
     "config.ini: can't be parsed (line 5): each setting must be name=value on one line"),
    (lambda c: f"client={SECRET}\n" + c,
     "config.ini: can't be parsed (line 1): the file must start with a [section] line"),
    (lambda c: "﻿" + c.lstrip("\n").replace("client=test-client", f"client={SECRET}"),
     "config.ini: can't be parsed (line 1): the file must start with a [section] line"),
    (lambda c: c.replace("[CHRON]\n", f"[CHRON]\ndisable_loop={SECRET}\n"),
     "config.ini: can't be parsed (line 17): disable_loop appears twice in [CHRON]"),
    (lambda c: c + f"\n[LOG]\nlog_indicators={SECRET}\n", "section [LOG] appears twice"),
], ids=["wrapped secret", "no section header", "byte-order mark", "duplicate setting", "duplicate section"])
def test_a_config_parse_error_names_the_line_not_its_text(tmp_path, workdir, change, expect):
    result = run_bridge(tmp_path, change((workdir / "config.ini").read_text()))
    assert result.returncode == 1, result.stderr
    log = run_log(tmp_path)
    assert expect in log and expect in result.stderr
    assert SECRET not in log and SECRET not in result.stderr
    assert "Traceback" not in result.stderr


def test_an_unreadable_config_is_named_as_such(tmp_path, workdir):
    (tmp_path / "config.ini").write_text((workdir / "config.ini").read_text())
    (tmp_path / "config.ini").chmod(0)
    if os.access(tmp_path / "config.ini", os.R_OK):
        pytest.skip("running as root: every file is readable")
    result = run_bridge(tmp_path, None)
    assert result.returncode == 1, result.stderr
    assert "config.ini exists but this user can't read it" in run_log(tmp_path)


def test_an_unwritable_logs_folder_is_named_as_such(tmp_path, workdir):
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs").chmod(0o500)
    if os.access(tmp_path / "logs", os.W_OK):
        pytest.skip("running as root: every folder is writable")
    try:
        result = run_bridge(tmp_path, (workdir / "config.ini").read_text())
    finally:
        (tmp_path / "logs").chmod(0o700)
    assert result.returncode == 1
    assert "Can't start: can't write the log in" in result.stderr
    assert "Traceback" not in result.stderr


# A setting's value can be, or include, a secret: a bad one is named, never quoted.
def zidentity(extra):
    return lambda c: (c.replace("[ZSCALER]\n", "[ZSCALER]\nauth_method=zidentity\n")
                      + f"\n[ZIDENTITY]\nvanity_domain=acme\nclient_id=x\nclient_secret=s\n{extra}\n")


WHOLE_NUMBER = "must be a whole number, digits only (10000, not 10,000)"


@pytest.mark.parametrize("change, expect", [
    (zidentity(f"token_url=https://svc:{SECRET}@acme.zslogin.net/oauth2/v1/token"),
     "config.ini [ZIDENTITY] token_url must be an https:// URL (no query, fragment or credentials)"),
    (zidentity(f"token_url=https://acme.zslogin.net/oauth2/v1/token?client_secret={SECRET}"),
     "config.ini [ZIDENTITY] token_url must be an https:// URL"),
    # urlsplit refuses a host that NFKC turns into a / (U+2100 is a/c), quoting it.
    (zidentity(f"api_base=https://{SECRET}℀.zsapi.net"),
     "config.ini [ZIDENTITY] api_base must be an https:// address with nothing after the host"),
    (lambda c: c.replace("limit=2500\n", f"limit=2500 # {SECRET}\n"), f"config.ini [CROWDSTRIKE] limit {WHOLE_NUMBER}"),
    (lambda c: c.replace("limit=2500\n", "limit=10,000\n"), f"config.ini [CROWDSTRIKE] limit {WHOLE_NUMBER}"),
    (lambda c: c.replace("limit=2500\n", "limit=\n"), f"config.ini [CROWDSTRIKE] limit {WHOLE_NUMBER}"),
    # int() itself accepts a leading sign and underscore digit grouping; whole_number() must not.
    (lambda c: c.replace("limit=2500\n", "limit=-5\n"), f"config.ini [CROWDSTRIKE] limit {WHOLE_NUMBER}"),
    (lambda c: c.replace("limit=2500\n", "limit=1_000\n"), f"config.ini [CROWDSTRIKE] limit {WHOLE_NUMBER}"),
    (lambda c: c.replace("disable_loop=1\n", f"disable_loop={SECRET}\n"), f"config.ini [CHRON] disable_loop {WHOLE_NUMBER}"),
    (lambda c: c.replace("log_indicators=0\n", f"log_indicators={SECRET}\n"),
     f"config.ini [LOG] log_indicators {WHOLE_NUMBER}"),
    (lambda c: c.replace("type=url\n", f"type={SECRET}\n"), "config.ini [CROWDSTRIKE] type must be url, domain or url,domain"),
    (lambda c: c.replace("[ZSCALER]\n", f"[ZSCALER]\nauth_method={SECRET}\n"),
     "config.ini [ZSCALER] auth_method must be legacy or zidentity"),
    (lambda c: c.replace("max_retries=2\n", f"max_retries={SECRET}\n"), "config.ini [HTTP] max_retries must be"),
    (lambda c: c.replace("secret=test-secret\n", f"secret=test-\xff{SECRET}\n"),
     "Can't start: config.ini isn't utf-8 text (byte 46): save it as UTF-8"),
], ids=["token_url credentials", "token_url query", "NFKC host", "limit with a comment", "limit with a comma",
        "blank limit", "negative limit", "underscore-grouped limit", "disable_loop", "log_indicators", "type",
        "auth_method", "HTTP setting", "not UTF-8"])
def test_a_bad_setting_is_named_and_its_value_never_logged(tmp_path, workdir, change, expect):
    config = change((workdir / "config.ini").read_text())
    if "\xff" in config:
        (tmp_path / "config.ini").write_bytes(config.encode("latin-1"))
        config = None
    result = run_bridge(tmp_path, config)
    assert result.returncode == 1, result.stderr
    log = run_log(tmp_path)
    assert expect in log and expect in result.stderr
    assert SECRET not in log and SECRET not in result.stderr
    assert "Traceback" not in result.stderr


def failing_import(monkeypatch, error):
    """`from intelbridge import IntelBridge` raises error."""
    class Module:
        def __getattr__(self, name):
            raise error
    monkeypatch.setitem(sys.modules, "intelbridge", Module())
    monkeypatch.setattr(util, "start_log", lambda: None)


def test_another_value_error_at_startup_is_named_by_type_only(monkeypatch, caplog):
    failing_import(monkeypatch, ValueError(f"invalid literal: {SECRET!r}"))
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main([])
    assert exit_info.value.code == 1
    assert "Can't start: a setting in config.ini can't be read (ValueError)" in caplog.text
    assert SECRET not in caplog.text


def test_any_other_startup_failure_is_logged_with_its_traceback(monkeypatch, caplog):
    failing_import(monkeypatch, ModuleNotFoundError("No module named 'falconpy'"))
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main([])
    assert exit_info.value.code == 1
    assert "Can't start." in caplog.text and "No module named 'falconpy'" in caplog.text
    assert "Traceback" in caplog.text


def test_a_missing_package_before_the_log_starts_is_named(monkeypatch):
    monkeypatch.setitem(sys.modules, "util.util", None)
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main([])
    assert "Can't start:" in str(exit_info.value.code) and "requirements.txt" in str(exit_info.value.code)


@pytest.mark.parametrize("argv", [["--dry-run"], ["--preflight"], []])
def test_a_run_that_fails_outside_its_own_handling_is_logged(monkeypatch, caplog, argv):
    class Bridge:
        def __init__(self, dry_run=False):
            pass

        def start(self):
            raise RuntimeError("boom")

        def preflight(self):
            raise RuntimeError("boom")
    monkeypatch.setattr(ib, "IntelBridge", Bridge)
    monkeypatch.setattr(util, "start_log", lambda: None)
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main(argv)
    assert exit_info.value.code == 1
    assert "The run failed." in caplog.text and "RuntimeError: boom" in caplog.text


def test_a_dry_run_that_fails_is_in_the_log_file(tmp_path, workdir, monkeypatch, caplog):
    def fail(*args):
        raise RuntimeError("boom")
    monkeypatch.setattr(ib.IntelBridge, "etl_loop", fail)
    monkeypatch.setattr(util, "start_log", lambda: None)
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main(["--dry-run"])
    assert exit_info.value.code == 1
    assert "The run failed." in caplog.text and "RuntimeError: boom" in caplog.text
