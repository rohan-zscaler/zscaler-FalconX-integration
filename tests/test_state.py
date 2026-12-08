"""The state/ records: written safely, read sceptically, and the lock."""
import errno
import json
import os

import pytest

import intelbridge as ib
from fake_zia import FakeZia
from test_update import run, urls
from util.util import config_flag
from zscaler import lookup_cache, run_state
import zscaler.zscaler as zs


def test_a_failed_write_leaves_the_previous_record_and_no_temporary_file(monkeypatch, workdir):
    run_state.mark_started("CUSTOM_01", adds=["a.example.com"])
    before = run_state.RUN_STATE_FILE.read_text()

    def disk_full(fd):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(OSError):
        run_state.mark_started("CUSTOM_02")
    assert run_state.RUN_STATE_FILE.read_text() == before
    assert [p.name for p in (workdir / "state").iterdir() if p.name.endswith(".tmp")] == []


def test_state_files_are_readable_only_by_their_owner(workdir):
    run_state.mark_started("CUSTOM_01")
    lookup_cache.save({"a.example.com": {"flagged": False, "checked": 1}}, 7)
    assert oct((workdir / "state").stat().st_mode & 0o777) == "0o700"
    for f in ("run_state.json", "lookup_cache.json"):
        assert oct((workdir / "state" / f).stat().st_mode & 0o777) == "0o600"


def test_a_record_from_the_future_is_not_trusted():
    import time
    now = time.time()
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": now + 3600})
    assert run_state.unfinished("CUSTOM_01", now=now) is None
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": now + 60})
    assert run_state.unfinished("CUSTOM_01", now=now) is not None      # small clock differences


def test_cache_entries_from_the_future_are_ignored(workdir):
    (workdir / "state").mkdir()
    (workdir / "state" / "lookup_cache.json").write_text(json.dumps({
        "ahead.example.com": {"flagged": True, "checked": 1_000_000 + 365 * 86400},
        "ok.example.com": {"flagged": True, "checked": 1_000_000},
    }))
    assert list(lookup_cache.load(7, now=1_000_000 + 60)) == ["ok.example.com"]


def test_cache_expiry_is_spread_over_the_last_quarter():
    lifetimes = [lookup_cache._lifetime(f"u{i}.example.com", 7) / 86400 for i in range(2000)]
    assert 5.25 <= min(lifetimes) < 5.4 and 6.85 < max(lifetimes) <= 7
    assert lookup_cache._lifetime("u1.example.com", 7) == lookup_cache._lifetime("u1.example.com", 7)


@pytest.mark.parametrize("code, held", [(errno.EWOULDBLOCK, False), (errno.EACCES, False),
                                        (errno.ENOLCK, True), (errno.EOPNOTSUPP, True)])
def test_only_another_holder_counts_as_a_held_lock(monkeypatch, caplog, code, held):
    import fcntl

    def flock(fd, op):
        raise OSError(code, os.strerror(code))
    monkeypatch.setattr(fcntl, "flock", flock)
    lock = run_state.RunLock()
    assert lock.acquire() is held
    assert ("Run lock unavailable" in caplog.text) is held


@pytest.mark.parametrize("raw, value", [(None, False), ("", False), ("  ", False), ("true", True),
                                        ("Yes", True), ("1", True), ("off", False), ("0", False)])
def test_flags_read_true_or_false_and_blank_means_the_default(raw, value):
    section = {} if raw is None else {"activate_pending_changes": raw}
    assert config_flag(section, "activate_pending_changes", False, "ZSCALER") is value


def test_a_bad_flag_names_its_key():
    with pytest.raises(ValueError, match=r"\[ZSCALER\] skip_zscaler_flagged must be true or false; got 'maybe'"):
        config_flag({"skip_zscaler_flagged": "maybe"}, "skip_zscaler_flagged", True, "ZSCALER")


# --- the trust guard without a recorded pull ------------------------------------------

def test_without_a_recorded_pull_the_guard_counts_what_the_category_will_hold(monkeypatch):
    # The category holds only what passed the lookup. Half of a short pull's new
    # indicators are already flagged, so its candidates outnumber what it would
    # leave in the category: comparing candidates would let it remove most of it.
    current = urls(500, "old")
    short = current[:150] + urls(200, "new")             # 350 candidates, 150 kept
    tenant, code = run(monkeypatch, current, short, flagged=set(urls(200, "new")[:150]))
    assert "REMOVE" not in tenant.actions() and code == 1     # 150 + 50 = 200 < 250
    assert run_state.pull_baseline(2500) is None


def test_without_a_recorded_pull_a_healthy_pull_still_removes(monkeypatch):
    current = urls(500, "old")
    feed = current[:400] + urls(200, "new")
    tenant, code = run(monkeypatch, current, feed, flagged=set(urls(200, "new")[:100]))
    assert "REMOVE" in tenant.actions() and code == 0
    assert run_state.pull_baseline(2500) == 600


def test_a_smaller_feed_needs_three_pulls_over_a_day(monkeypatch):
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)                   # trusted: 1,000
    run(monkeypatch, current, small)                     # 1st small pull starts the clock
    record = json.loads(run_state.LAST_RUN_FILE.read_text())
    record["smaller_since"] -= 25 * 3600                  # ...a day ago
    run_state._write(run_state.LAST_RUN_FILE, record)
    tenant, code = run(monkeypatch, current, small)       # only the 2nd small pull
    assert "REMOVE" not in tenant.actions() and code == 1
    tenant, code = run(monkeypatch, current, small)       # the 3rd: accepted
    assert "REMOVE" in tenant.actions() and code == 0


def test_steady_small_pulls_are_accepted_even_when_they_take_longer_than_the_gap(monkeypatch):
    # Small pulls at 0 h, 30 h and 40 h: never more than 36 h apart, so they count.
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)
    t0 = 2_000_000_000
    assert run_state.smaller_pull_accepted(24 * 3600, now=t0) is False
    assert run_state.smaller_pull_accepted(24 * 3600, now=t0 + 30 * 3600) is False
    assert run_state.smaller_pull_accepted(24 * 3600, now=t0 + 40 * 3600) is True
    # A gap of more than 36 hours starts the count again.
    run(monkeypatch, current, current)
    assert run_state.smaller_pull_accepted(24 * 3600, now=t0) is False
    assert run_state.smaller_pull_accepted(24 * 3600, now=t0 + 37 * 3600) is False


def test_a_second_bridge_process_exits_75_while_one_holds_the_lock(workdir):
    # Through `python3 intelbridge`, as cron runs it: the exit status itself.
    import subprocess
    import sys
    from conftest import REPO
    held = run_state.RunLock()
    assert held.acquire()
    try:
        result = subprocess.run([sys.executable, str(REPO / "intelbridge")], cwd=workdir,
                                capture_output=True, text=True, timeout=60)
    finally:
        held.release()
    assert result.returncode == 75, result.stderr[-2000:]
    assert "Another Intel Bridge run is in progress" in result.stderr
