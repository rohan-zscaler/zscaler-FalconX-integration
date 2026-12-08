"""
Test setup for the Intel Bridge modules.

The modules read config.ini from the current directory when they are imported
and write logs relative to it. Before any test module imports them, this file
moves into a throwaway directory that holds a test config.ini and the logs/
folders, and puts intelbridge/ on sys.path, the same way `python3 intelbridge`
does.

No test may touch the network. HTTP is mocked with `responses`, Falcon with a
fake client, and outbound sockets are blocked.
"""
import atexit
import os
import pathlib
import shutil
import socket
import sys
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
ZIA = "https://zsapi.example.net"

_workdir = pathlib.Path(tempfile.mkdtemp(prefix="intelbridge-tests-"))
atexit.register(shutil.rmtree, _workdir, ignore_errors=True)
(_workdir / "logs" / "data_log").mkdir(parents=True)
(_workdir / "logs" / "rejected_log").mkdir(parents=True)
(_workdir / "config.ini").write_text(f"""
[CROWDSTRIKE]
client=test-client
secret=test-secret
base_url=https://api.example.com
type=url
limit=2500

[ZSCALER]
hostname={ZIA}
username=api-admin@example.com
password=pa%ss
token=abcdefghijklmnop

[CHRON]
disable_loop=1

[LOG]
log_indicators=0

[HTTP]
connect_timeout=1
read_timeout=1
max_retries=2
retry_backoff=0
""")
os.chdir(_workdir)
sys.path.insert(0, str(REPO / "intelbridge"))


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that opens a real outbound connection."""
    def refuse(*args, **kwargs):
        raise RuntimeError("tests must not open network connections")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)  # no DNS lookups either


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Make time.sleep instant and record every requested delay."""
    import time
    slept = []
    monkeypatch.setattr(time, "sleep", lambda seconds: slept.append(seconds))
    return slept


@pytest.fixture(autouse=True)
def fresh_state():
    """Every test starts with an empty state/ directory (no lookup cache, no run state)."""
    shutil.rmtree(_workdir / "state", ignore_errors=True)
    yield
    shutil.rmtree(_workdir / "state", ignore_errors=True)


@pytest.fixture
def workdir():
    """The directory holding the test config.ini and logs/."""
    return _workdir


@pytest.fixture
def rejected_log(workdir):
    """Empty the rejected log; return a function that reads it back."""
    for f in (workdir / "logs" / "rejected_log").glob("*.log"):
        f.unlink()

    def read():
        return "".join(f.read_text() for f in (workdir / "logs" / "rejected_log").glob("*.log"))
    return read
