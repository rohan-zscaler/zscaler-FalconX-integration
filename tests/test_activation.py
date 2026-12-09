"""An activation that ZIA doesn't answer with ACTIVE.

INPROGRESS is ZIA's "Activation queued" (activation-scope probe, 2026-12-08): while
another identity (an admin, an API client) has saved changes it hasn't activated,
the caller's changes are held, not live, until every admin with saved changes
activates or their sessions end, and /status stays PENDING. So the bridge must not
count an activation as done until ZIA shows ACTIVE:
- the run record stays, and nothing logs "Changes activated";
- an activation at the start of a run that doesn't get there stops the run before
  its first write.
"""
import json
import logging
import math

import pytest
import requests
import responses

import intelbridge as ib
import zscaler.zscaler as zs
from fake_zia import FakeZia
from test_dry_run import changes, dry, go, snapshot
from test_run_safety import _applied_then, attempt
from test_update import ACTIVATE, AUTH, STATUS, run, urls
from zscaler import run_state

POLLS = zs.ACTIVATION_WAIT_SECONDS // zs.ACTIVATION_POLL_SECONDS


def activation(rsps, answer, after):
    """/status answers PENDING before the activation, then `after` in order (the last repeats)."""
    seen = {"activated": False, "reads": 0}

    def status(request):
        if not seen["activated"]:
            return 200, {}, json.dumps({"status": "PENDING"})
        seen["reads"] += 1
        return 200, {}, json.dumps({"status": after[min(seen["reads"], len(after)) - 1]})

    def activate(request):
        seen["activated"] = True
        return 200, {}, json.dumps(answer)
    rsps.add_callback(responses.GET, STATUS, callback=status)
    rsps.add_callback(responses.POST, ACTIVATE, callback=activate)
    rsps.add(responses.DELETE, AUTH, status=200)
    return seen


# --- save_changes ----------------------------------------------------------------------

@pytest.mark.parametrize("answer", [{"status": "INPROGRESS"}, {}, []])
def test_an_activation_that_never_shows_active_keeps_the_record(caplog, no_sleep, answer):
    caplog.set_level(logging.INFO)
    run_state.mark_started("CUSTOM_01")
    with responses.RequestsMock() as rsps:
        seen = activation(rsps, answer, ["PENDING"])
        reply, token, status = zs.save_changes("t")
    assert (reply, token, status) == (answer, "t", "PENDING")
    assert run_state.unfinished("CUSTOM_01") is not None, "the changes aren't live: keep the record"
    assert "Changes activated" not in caplog.text
    warning = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warning) == 1 and "/status still shows PENDING" in warning[0].message
    assert "ZIA queues an activation behind other admins' pending changes" in warning[0].message
    assert "so the bridge's changes aren't live yet" in warning[0].message
    if answer:
        assert "answered the activation with INPROGRESS" in warning[0].message
    # A bounded wait: /status is read every ACTIVATION_POLL_SECONDS, for ACTIVATION_WAIT_SECONDS.
    assert no_sleep == [zs.ACTIVATION_POLL_SECONDS] * POLLS and seen["reads"] == POLLS


def test_an_activation_that_shows_active_within_the_wait_counts_as_activated(caplog, no_sleep):
    caplog.set_level(logging.INFO)
    run_state.mark_started("CUSTOM_01")
    with responses.RequestsMock() as rsps:
        seen = activation(rsps, {"status": "INPROGRESS"}, ["PENDING", "ACTIVE"])
        reply, token, status = zs.save_changes("t")
    assert status == "ACTIVE" and run_state.unfinished() is None
    assert "Changes activated" in caplog.text and "/status shows ACTIVE after 10 s" in caplog.text
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert no_sleep == [zs.ACTIVATION_POLL_SECONDS] * 2 and seen["reads"] == 2, "it stops reading once ACTIVE"


def test_active_only_after_the_wait_is_not_seen(no_sleep):
    run_state.mark_started("CUSTOM_01")
    with responses.RequestsMock() as rsps:
        seen = activation(rsps, {"status": "INPROGRESS"}, ["PENDING"] * POLLS + ["ACTIVE"])
        _, _, status = zs.save_changes("t")
    assert status == "PENDING" and seen["reads"] == POLLS
    assert run_state.unfinished("CUSTOM_01") is not None


def test_an_active_status_read_at_once_after_the_activation_is_not_trusted(no_sleep):
    # /status can still show ACTIVE a few seconds after a write, so the first read waits.
    run_state.mark_started("CUSTOM_01")
    at = {}

    def status(request):
        lagging = "activated" in at and len(no_sleep) == at["activated"]      # no pause since
        return 200, {}, json.dumps({"status": "ACTIVE" if lagging else "PENDING"})

    def activate(request):
        at["activated"] = len(no_sleep)
        return 200, {}, json.dumps({"status": "INPROGRESS"})
    with responses.RequestsMock() as rsps:
        rsps.add_callback(responses.GET, STATUS, callback=status)
        rsps.add_callback(responses.POST, ACTIVATE, callback=activate)
        rsps.add(responses.DELETE, AUTH, status=200)
        _, _, status_seen = zs.save_changes("t")
    assert status_seen == "PENDING" and run_state.unfinished("CUSTOM_01") is not None


def test_an_active_answer_is_trusted_without_waiting(no_sleep):
    run_state.mark_started("CUSTOM_01")
    with responses.RequestsMock() as rsps:
        seen = activation(rsps, {"status": "ACTIVE"}, ["PENDING"])
        _, _, status = zs.save_changes("t")
    assert status == "ACTIVE" and run_state.unfinished() is None
    assert no_sleep == [] and seen["reads"] == 0


# --- the sync's activation ---------------------------------------------------------------

def test_a_run_whose_activation_never_shows_active_keeps_its_record(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    feed = current[:90] + urls(20, "new")
    tenant, code = run(monkeypatch, current, feed, fake=fake, hold=math.inf)
    assert tenant.actions()[:3] == ["ADD", "REMOVE", "ACTIVATE"]
    assert run_state.unfinished("CUSTOM_01") is not None, "the sync's changes aren't live"
    assert "Changes activated" not in caplog.text
    assert "answered the activation with INPROGRESS, and /status still shows PENDING" in caplog.text
    # The next run recognizes them as its own and tries again: still held, so it stops
    # before writing anything.
    held = sorted(fake.stored - {zs.SEED_URL})
    tenant, code = run(monkeypatch, held, feed, fake=fake, pending_at_start=True, hold=math.inf)
    assert tenant.actions() == ["ACTIVATE"] and code == 1
    assert run_state.unfinished("CUSTOM_01") is not None


def test_a_run_whose_activation_never_shows_active_is_degraded(monkeypatch, caplog):
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current[:90] + urls(20, "new"), hold=math.inf)
    assert "ACTIVATE" in tenant.actions() and code == 1, "cron must hear that the changes aren't live"
    assert ("Degraded run: ZIA queued the activation behind other admins' pending changes (/status: PENDING), "
            "so these changes aren't live until those admins activate or their sessions end") in caplog.text


def test_a_run_that_fails_after_a_write_keeps_its_record_if_that_activation_is_held(monkeypatch, caplog):
    # The fail-then-activate path: the run fails anyway (it raises), and the record
    # stays, as save_changes keeps it, so the next run can recognize the changes.
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), fake=fake,
                     before_put=_applied_then("504 after applying", fake), hold=math.inf)
    assert isinstance(err, requests.exceptions.RequestException)
    assert "activating what it changed so far" in caplog.text
    assert "answered the activation with INPROGRESS" in caplog.text
    assert run_state.unfinished("CUSTOM_01") is not None


def test_a_run_whose_activation_shows_active_within_the_wait_is_an_ordinary_run(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])      # an earlier run's leftovers
    feed = current[:90] + urls(20, "new")
    tenant, code = run(monkeypatch, current, feed, pending_at_start=True, hold=2)
    assert code == 0 and tenant.actions() == ["ACTIVATE", "ADD", "REMOVE", "ACTIVATE"]
    assert tenant.live == set(feed) | {zs.SEED_URL} and run_state.unfinished() is None
    assert caplog.text.count("Changes activated") == 2 and "Degraded run" not in caplog.text
    # The last activation went live on /status before the logout, not through it.
    last = max(i for i, r in enumerate(tenant.requests) if r == ("POST", "/api/v1/status/activate"))
    assert tenant.requests[last + 1:] == [("GET", "/api/v1/status")] * 2 + [("DELETE", "/api/v1/authenticatedSession")]
    assert "LOGOUT-ACTIVATED" not in [e[0] for e in tenant.events]


# --- the activation at the start of a run --------------------------------------------------

def category_writes(tenant):
    return [r for r in tenant.requests if r[0] in ("PUT", "POST") and r[1].startswith("/api/v1/urlCategories")]


@pytest.mark.parametrize("why", ["answered INPROGRESS", "answered ACTIVE, /status never shows it"])
@pytest.mark.parametrize("whose", ["leftovers", "activate_pending_changes"])
def test_an_activation_at_the_start_that_does_not_reach_active_stops_before_any_write(
        monkeypatch, caplog, no_sleep, whose, why):
    caplog.set_level(logging.INFO)
    current = urls(100, "old")
    if whose == "leftovers":
        run_state.mark_started("CUSTOM_01", adds=current[:2])  # an earlier run's, landed
    else:
        monkeypatch.setattr(ib, "activate_pending_changes", True)
    if why.startswith("answered ACTIVE"):
        monkeypatch.setattr(ib, "get_status", lambda token: ("PENDING", token))
    tenant, code = run(monkeypatch, current, current[:90] + urls(20, "new"), pending_at_start=True,
                       hold=math.inf if why == "answered INPROGRESS" else 0)
    assert code == 1 and tenant.actions() == ["ACTIVATE"]
    assert category_writes(tenant) == [], "nothing may be written to the category"
    assert not [e for e in tenant.events if e[0] == "LOOKUP"], "it stops at once, before the lookups"
    assert ("DELETE", "/api/v1/authenticatedSession") not in tenant.requests, "a logout would activate"
    assert "The pending changes could not be activated: /status still shows PENDING" in caplog.text
    assert "Nothing was written this run." in caplog.text
    assert "ZIA queues an activation behind other admins' or API clients' pending changes" in caplog.text
    assert "Changes activated" not in caplog.text or why.startswith("answered ACTIVE")
    if whose == "leftovers" and why == "answered INPROGRESS":
        assert run_state.unfinished("CUSTOM_01") is not None, "still the bridge's own, for the next run"
    elif whose == "leftovers":
        assert run_state.unfinished() is None, "ZIA answered ACTIVE: whatever is still pending isn't the bridge's"
    else:
        assert "so the bridge is trying to activate them now" in caplog.text
        assert "they are activated now" not in caplog.text
    # Waits once: after INPROGRESS, only save_changes' wait; after ACTIVE, only the lag wait.
    if why == "answered INPROGRESS":
        assert no_sleep == [zs.ACTIVATION_POLL_SECONDS] * POLLS
    else:
        assert no_sleep == [ib.STATUS_POLL_SECONDS] * (ib.STATUS_LAG_SECONDS // ib.STATUS_POLL_SECONDS)


def test_a_new_category_whose_activation_is_held_is_left_for_the_next_run(monkeypatch, caplog):
    fake = FakeZia(stored=set())
    tenant, code = go(monkeypatch, [], urls(5, "new"), dry_run=False, exists=False, fake=fake, hold=math.inf)
    assert code == 1 and [e[0] for e in tenant.events] == ["CREATE", "ACTIVATE"]
    assert fake.stored == {zs.SEED_URL}
    assert "This run created the category and wrote nothing else." in caplog.text
    assert run_state.unfinished("CUSTOM_01") is not None, "the next run recognizes the new category as its own"


def test_a_held_activation_at_the_start_stops_a_looping_run_like_pending_changes(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    bridge = ib.IntelBridge()
    assert bridge.stop_for_held_activation(False, 1, "PENDING", False) == ib.PENDING_RETRY_SECONDS
    assert bridge.stop_for_pending_changes(False, 1) == ib.PENDING_RETRY_SECONDS
    monkeypatch.setattr(ib, "chron", 1)
    with pytest.raises(SystemExit) as exit_info:
        bridge.stop_for_held_activation(False, 1, "PENDING", False)
    assert exit_info.value.code == 1


# --- the dry run is unaffected -------------------------------------------------------------

@pytest.mark.parametrize("whose", ["leftovers", "activate_pending_changes"])
def test_a_dry_run_reports_the_same_plan_when_activations_would_be_held(monkeypatch, caplog, workdir, whose):
    caplog.set_level(logging.INFO)
    current = urls(100, "old")
    if whose == "leftovers":
        run_state.mark_started("CUSTOM_01", adds=current[:3])
    else:
        monkeypatch.setattr(ib, "activate_pending_changes", True)
    before = snapshot(workdir)
    tenant, code = dry(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True, hold=math.inf)
    assert changes(tenant) == [] and code == 0 and snapshot(workdir) == before
    first = ("activate a previous run's unfinished changes" if whose == "leftovers" else
             "activate the pending changes from another session (activate_pending_changes = true)")
    assert f"A real run would: {first}, add 20, remove 20" in caplog.text
    assert "could not be activated" not in caplog.text
