"""What the logs may hold, and who may read them.

The ZIA user name and the Falcon client ID identify the credentials: the log
shows only enough of them to tell which ones a run used. Log files hold
indicators (licensed threat intelligence) and are readable only by their owner,
like the files in state/.
"""
import os
import stat
import subprocess
import sys

import pytest
import responses

import auth.auth as auth
import util.util as util
from conftest import REPO, ZIA

AUTH = f"{ZIA}/api/v1/authenticatedSession"


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.parametrize("value, shown", [
    ("api-admin@example.com", "****@example.com"),
    ("a@b@tenant.zscalertwo.net", "****@tenant.zscalertwo.net"),
    ("0123456789abcdef0123456789abcdef", "****cdef"),     # a Falcon client ID
    ("shortname", "****"),                                 # too short to show any of it
    ("", "****"),
])
def test_identifiers_are_masked(value, shown):
    assert util.masked(value) == shown


@responses.activate
def test_signing_in_and_out_of_zia_does_not_log_the_user_name(caplog):
    caplog.set_level("INFO")
    responses.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=t; Path=/"})
    responses.add(responses.DELETE, AUTH, json={})
    auth.zs_auth()
    auth.zs_logout("t")
    assert "api-admin" not in caplog.text
    assert "****@example.com" in caplog.text


def test_signing_in_to_falcon_does_not_log_the_client_id(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(auth, "cs_client", "0123456789abcdef0123456789abcdef")
    auth.cs_auth()
    assert "0123456789abcdef" not in caplog.text and "****cdef" in caplog.text


def test_a_whole_run_logs_neither_identifier(monkeypatch, caplog):
    from test_update import run, urls
    caplog.set_level("INFO")
    current = urls(20, "old")
    run(monkeypatch, current, current[:15] + urls(5, "new"))     # signs in to Falcon, logs out of ZIA
    assert "api-admin@example.com" not in caplog.text and "test-client" not in caplog.text


def test_rejected_and_data_logs_are_readable_only_by_their_owner(workdir):
    for f in (workdir / "logs").rglob("*.log"):
        f.unlink()
    util.write_rejected("test", ["a.example.com"])
    util.write_data({"urls": ["a.example.com"]}, False)
    made = list((workdir / "logs").rglob("*.log"))
    assert len(made) == 2
    assert all(mode(f) == 0o600 for f in made), {f.name: oct(mode(f)) for f in made}


def _start_log_in(directory):
    script = ("import logging, sys\n"
              f"sys.path.insert(0, {str(REPO / 'intelbridge')!r})\n"
              "from util.util import start_log\n"
              "start_log()\n"
              "logging.info('hello')\n")
    result = subprocess.run([sys.executable, "-c", script], cwd=directory, capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr


def test_the_run_log_is_readable_only_by_its_owner(tmp_path):
    for d in ("data_log", "rejected_log"):
        (tmp_path / "logs" / d).mkdir(parents=True)
    _start_log_in(tmp_path)
    [log] = (tmp_path / "logs").glob("*_intel_bridge_log.log")
    assert "hello" in log.read_text() and mode(log) == 0o600


def test_missing_log_directories_are_created(tmp_path):
    # An empty volume mounted on logs/ (Docker) has no data_log/ or rejected_log/;
    # the first rejected URL would then stop the run.
    _start_log_in(tmp_path)                                   # no logs/ at all
    assert (tmp_path / "logs" / "rejected_log").is_dir() and (tmp_path / "logs" / "data_log").is_dir()
    _start_log_in(tmp_path)                                   # existing ones are fine
