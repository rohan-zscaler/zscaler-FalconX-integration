"""End-to-end: what a run does when the world misbehaves.

Each test is a failure that an adversarial review found possible: a crash at a
bad moment, a Falcon pull that lies, ZIA refusing or losing writes, a second run,
a full quota. Each asserts the safe outcome:
- someone else's pending changes are never activated;
- the bridge's own pending changes are never orphaned (every later run refusing);
- a URL still in the feed is not lost without a reason the log names;
- the trust guard can't be talked out of protecting the category.
"""
import json
import logging
import sys

import pytest
import requests
import responses

import indicators.indicators as ind
import intelbridge as ib
import zscaler.zscaler as zs
from conftest import ZIA
from fake_zia import FakeZia
from test_dry_run import go
from test_update import AUTH, Tenant, ids, run, urls
from zscaler import run_state

LITE = f"{ZIA}/api/v1/urlCategories/lite"


class EndLoop(BaseException):
    """Ends a test's endless loop; not an Exception, so start() can't catch it."""
CREATE = f"{ZIA}/api/v1/urlCategories"


def attempt(monkeypatch, *args, **kwargs):
    """run(), but an exception other than SystemExit is returned instead of raised."""
    try:
        return run(monkeypatch, *args, **kwargs)
    except Exception as err:
        return None, err


def tenants(monkeypatch):
    """Every Tenant the following runs create, so a run that raises can still be inspected."""
    made = []
    init = Tenant.__init__

    def remember(self, *a, **k):
        init(self, *a, **k)
        made.append(self)
    monkeypatch.setattr(Tenant, "__init__", remember)
    return made


def activation_fails(monkeypatch):
    """Make every activation fail (503) until undone; returns the undo function."""
    def fail(token, logout=True):
        raise requests.exceptions.HTTPError("503 from /api/v1/status/activate")
    monkeypatch.setattr(ib, "save_changes", fail)
    return lambda: monkeypatch.setattr(ib, "save_changes", zs.save_changes)


def ends_with(monkeypatch, error, status="ACTIVE"):
    """One run that stops with `error` while pulling from Falcon."""
    def pull(self, falcon, deleted):
        raise error
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "get_status", lambda token: (status, token))
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (
        {"id": "CUSTOM_01", "content": {"urls": [], "has_seed": True}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", pull)
    with pytest.raises(type(error)):
        ib.IntelBridge().etl_loop(None, "live", False, 1)


def with_real_category(monkeypatch, fake, world, pulled, pending=False, create_reply=None):
    """One run with the real validate_category: /lite, GET and POST against the fake.

    world["exists"] says whether the category exists, across runs.
    returns: (tenant, ("exit", code) or ("raise", exception))
    """
    monkeypatch.setattr(ib, "chron", 1)

    def pull(self, falcon, deleted):
        if isinstance(pulled, Exception):
            raise pulled
        return pulled, True
    monkeypatch.setattr(ib.IntelBridge, "pull", pull)
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, pending=pending)
        rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})

        def lite(request):
            found = [{"id": "CUSTOM_01", "configuredName": "CrowdStrike"}] if world["exists"] else []
            return 200, {}, json.dumps(found)

        def create(request):
            tenant.events.append(("CREATE", None))
            world["exists"] = True
            fake.stored = {zs.SEED_URL}
            tenant.pending = True                    # a new category is a pending change
            return create_reply or (200, {}, json.dumps({"id": "CUSTOM_01", "urls": [zs.SEED_URL]}))
        rsps.add_callback(responses.GET, LITE, callback=lite)
        rsps.add_callback(responses.POST, CREATE, callback=create)
        try:
            ib.IntelBridge().etl_loop(None, "live", False, 1)
            outcome = ("return", None)
        except SystemExit as e:
            outcome = ("exit", e.code)
        except Exception as e:
            outcome = ("raise", e)
    return tenant, outcome


# --- pending changes: whose are they? ----------------------------------------------

def test_a_leftover_marker_is_dropped_once_nothing_is_pending(monkeypatch):
    # Run 1 stopped after writing; an admin then activated (or discarded) its changes.
    current = urls(100, "old")
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": 1000, "adds": current[:3]})
    record = json.loads(run_state.RUN_STATE_FILE.read_text())
    record["started"] = __import__("time").time() - 3600
    run_state._write(run_state.RUN_STATE_FILE, record)
    calls = iter([("ACTIVE", "t"), ("PENDING", "t")])
    monkeypatch.setattr(ib, "get_status", lambda token: next(calls))
    run(monkeypatch, current, current[:90] + urls(20, "new"))
    monkeypatch.undo()
    assert run_state.unfinished() is None, "nothing was pending, so no leftover can be ours"
    # Run 3: someone else's changes are pending. They must not pass for the bridge's own.
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.events == [] and code == 1


@pytest.mark.parametrize("ends", ["Falcon error", "killed before writing"])
def test_a_leftover_whose_writes_never_landed_is_not_ours(monkeypatch, ends):
    current = urls(100, "old")
    if ends == "Falcon error":
        # A Falcon failure now ends a run before ZIA is touched: no record at all.
        ends_with(monkeypatch, RuntimeError("Falcon 500"))
        monkeypatch.undo()
    else:
        # Killed after recording what it was about to write, before writing it.
        run_state.mark_started("CUSTOM_01", adds=urls(5, "new"), removes=current[:5])
    # Someone else's changes are pending now; the category shows none of the
    # record's writes, so they must not pass for the bridge's own.
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.events == [] and code == 1
    assert run_state.unfinished() is None


@pytest.mark.parametrize("status", [None, "INPROGRESS"])
def test_a_status_other_than_active_counts_as_pending(monkeypatch, status):
    monkeypatch.setattr(ib, "get_status", lambda token: (status, token))
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current[:90] + urls(20, "new"))
    assert tenant.events == [] and code == 1


def test_an_override_run_that_fails_before_writing_leaves_no_marker(monkeypatch):
    # activate_pending_changes = true lets a run proceed over someone else's changes;
    # if it then fails without writing, nothing pending is the bridge's own, even
    # once the override is turned off again.
    monkeypatch.setattr(ib, "activate_pending_changes", True)

    def fails_before_writing(self, *a):
        raise RuntimeError("network gone")
    monkeypatch.setattr(ib.IntelBridge, "sync", fails_before_writing)
    current = urls(100, "old")
    _, err = attempt(monkeypatch, current, current[:90] + urls(20, "new"), pending_at_start=True)
    assert isinstance(err, RuntimeError)
    assert run_state.unfinished() is None


def test_a_resumed_run_that_fails_before_writing_keeps_the_marker(monkeypatch):
    run_state.mark_started("CUSTOM_01")          # the bridge's own changes are pending
    ends_with(monkeypatch, RuntimeError("Falcon 500"), status="PENDING")
    assert run_state.unfinished("CUSTOM_01") is not None, "those changes are still the bridge's own"


def test_leftovers_are_activated_before_the_run_goes_on(monkeypatch):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])   # its first adds landed

    def fails_before_writing(self, *a):
        raise RuntimeError("network gone")
    monkeypatch.setattr(ib.IntelBridge, "sync", fails_before_writing)
    tenant, err = attempt(monkeypatch, current, current[:90] + urls(20, "new"), pending_at_start=True)
    assert isinstance(err, RuntimeError)
    assert run_state.unfinished() is None, "the leftovers were activated, so nothing of the bridge's is pending"


def test_an_edit_made_during_a_resumed_run_is_not_activated_with_it(monkeypatch):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])
    tenant_ref = {}
    real_lookup = zs.look_up_indicators

    def admin_edits_meanwhile(new, token):
        result = real_lookup(new, token)
        tenant_ref["t"].pending = True                 # someone starts editing after the takeover
        return result
    monkeypatch.setattr(ib, "look_up_indicators", admin_edits_meanwhile)
    orig_tenant = Tenant.__init__

    def remember(self, *a, **k):
        orig_tenant(self, *a, **k)
        tenant_ref["t"] = self
    monkeypatch.setattr(Tenant, "__init__", remember)
    tenant, code = run(monkeypatch, current, current[:90] + urls(20, "new"), pending_at_start=True)
    assert tenant.actions() == ["ACTIVATE"], "only the leftovers, before the edit began"
    assert code == 1


def test_a_write_refused_with_an_edit_conflict_does_not_count_as_a_change(monkeypatch):
    monkeypatch.setattr(zs, "MAX_CONFLICT_RETRIES", 2)
    current = urls(100, "old")

    def conflict(request):
        return 409, {}, '{"message": "conflict"}'
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), before_put=conflict)
    assert isinstance(err, requests.exceptions.HTTPError)
    assert run_state.unfinished() is None


def _applied_then(reply, fake):
    def applied_then_bad_reply(request):
        fake(request)                                 # ZIA applied the ADD...
        if reply == "timeout after applying":
            raise requests.exceptions.ReadTimeout("read timed out")
        return (200, {}, "<html>ok</html>") if reply == "200 without JSON" else (504, {}, "Gateway Timeout")
    return applied_then_bad_reply


@pytest.mark.parametrize("reply", ["200 without JSON", "504 after applying", "timeout after applying"])
def test_a_run_that_fails_after_a_write_may_have_applied_activates_what_it_changed(monkeypatch, reply):
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    made = tenants(monkeypatch)
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), fake=fake, before_put=_applied_then(reply, fake))
    assert isinstance(err, (RuntimeError, requests.exceptions.RequestException)), "the run still fails"
    assert made[0].actions()[-1] == "ACTIVATE" and set(urls(10, "new")) <= made[0].live
    assert run_state.unfinished() is None, "nothing of the bridge's is left pending"


@pytest.mark.parametrize("reply", ["200 without JSON", "504 after applying", "timeout after applying"])
def test_if_that_activation_fails_too_the_next_run_finishes_it(monkeypatch, reply):
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    undo = activation_fails(monkeypatch)
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), fake=fake, before_put=_applied_then(reply, fake))
    assert set(urls(10, "new")) <= fake.stored
    assert run_state.unfinished("CUSTOM_01") is not None
    undo()
    # ...so the next run finishes the job instead of refusing forever.
    now_held = sorted(fake.stored - {zs.SEED_URL})
    tenant, code = run(monkeypatch, now_held, current + urls(10, "new"), fake=fake, pending_at_start=True)
    assert tenant.actions() == ["ACTIVATE"] and code == 0
    assert tenant.live == set(current + urls(10, "new")) | {zs.SEED_URL}


def test_a_refused_write_does_not_count_as_a_change(monkeypatch):
    current = urls(100, "old")

    def refuse(request):
        return 404, {}, '{"message": "not found"}'
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), before_put=refuse)
    assert isinstance(err, requests.exceptions.HTTPError)
    assert run_state.unfinished() is None


def test_a_falcon_failure_on_the_first_run_creates_nothing(monkeypatch):
    # A wrong Falcon secret or a missing scope on a first install: the run stops
    # before ZIA is touched, so nothing is left pending.
    fake, world = FakeZia(stored=set()), {"exists": False}
    tenant, outcome = with_real_category(monkeypatch, fake, world, RuntimeError("Falcon 403"))
    assert outcome[0] == "raise" and not world["exists"] and tenant.events == []
    assert run_state.unfinished() is None
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")))
    assert outcome == ("exit", 0) and tenant.actions() == ["CREATE", "ACTIVATE", "ADD", "ACTIVATE"]
    assert tenant.live == set(urls(5, "new")) | {zs.SEED_URL}


def test_a_category_created_by_a_run_that_then_fails_is_already_active(monkeypatch):
    fake, world = FakeZia(stored=set()), {"exists": False}

    def lookup_fails(new, token):
        raise requests.exceptions.ConnectionError("lookup outage")
    monkeypatch.setattr(ib, "look_up_indicators", lookup_fails)
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")))
    assert outcome[0] == "raise" and tenant.actions() == ["CREATE", "ACTIVATE"] and not tenant.pending
    assert run_state.unfinished() is None


def test_a_category_created_without_a_reply_is_finished_by_the_next_run(monkeypatch):
    # The POST was applied but its reply was lost (504 until the retries ran out).
    fake, world = FakeZia(stored=set()), {"exists": False}
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")),
                                         create_reply=(504, {}, "Gateway Timeout"))
    assert outcome[0] == "raise" and world["exists"]
    assert run_state.unfinished() is not None, "the create may have been applied"
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")), pending=True)
    assert outcome == ("exit", 0) and tenant.actions()[-1] == "ACTIVATE"


def test_a_new_category_is_filled_although_its_creation_shows_as_pending(monkeypatch):
    # /status turns PENDING once the category is created; the re-check before the
    # first write must not mistake that for someone else's changes.
    fake, world = FakeZia(stored=set()), {"exists": False}
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")))
    assert outcome == ("exit", 0)
    assert tenant.actions() == ["CREATE", "ACTIVATE", "ADD", "ACTIVATE"]


def test_no_category_is_created_while_someone_elses_changes_are_pending(monkeypatch):
    run_state.mark_started("CUSTOM_99")          # a marker, but for another category
    fake, world = FakeZia(stored=set()), {"exists": False}
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")), pending=True)
    assert outcome == ("exit", 1) and not world["exists"] and tenant.events == []


# --- the trust guard -----------------------------------------------------------------

def test_an_empty_pull_does_not_lower_the_baseline(monkeypatch):
    current = urls(1000, "old")
    run(monkeypatch, current, current)                       # trusted: 1,000
    tenant, code = run(monkeypatch, current, [])             # empty: held back
    assert code == 1 and run_state.pull_baseline(ind.limit) == 1000
    tenant, code = run(monkeypatch, current, urls(1, "new"))
    assert not tenant.removals() and code == 1


def test_an_incomplete_pull_does_not_lower_the_baseline(monkeypatch):
    current = urls(1000, "old")
    run(monkeypatch, current, current)
    run(monkeypatch, current, current[:100], complete=False)
    assert run_state.pull_baseline(ind.limit) == 1000


def test_a_much_smaller_feed_is_accepted_only_after_it_persists(monkeypatch):
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)                       # trusted: 1,000
    for _ in range(2):                                       # within 24 hours: held back
        tenant, code = run(monkeypatch, current, small)
        assert not tenant.removals() and code == 1
    record = json.loads(run_state.LAST_RUN_FILE.read_text())
    record["smaller_since"] -= 24 * 3600
    run_state._write(run_state.LAST_RUN_FILE, record)
    tenant, code = run(monkeypatch, current, small)          # 24 hours on: accepted
    assert tenant.live == set(small) | {zs.SEED_URL} and code == 0
    assert run_state.pull_baseline(ind.limit) == 100


def test_lowering_limit_is_not_mistaken_for_a_broken_pull(monkeypatch):
    current = urls(1000, "old")
    run(monkeypatch, current, current)                       # 1,000 distinct at limit 2,500
    monkeypatch.setattr(ind, "limit", 1000)                  # expect about 400 now
    tenant, code = run(monkeypatch, current, current[:300])
    assert "REMOVE" in tenant.actions() and code == 0


def test_the_baseline_is_trusted_only_from_a_valid_record(monkeypatch):
    for record in ({"candidates": 0}, {"candidates": -5}, {"candidates": "1000"}, [1000]):
        run_state._write(run_state.LAST_RUN_FILE, record)
        assert run_state.pull_baseline(2500) is None


# --- quota, eviction and the seed ------------------------------------------------------

def test_room_retired_for_refused_new_indicators_is_given_back(monkeypatch, caplog):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)        # full
    good = urls(200, "new")
    refused = [f"bad{i}.example.com\\x" for i in range(100)]               # any form ZIA refuses
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (refused + good + current, 0))
    tenant, code = run(monkeypatch, current, [], fake=fake)
    assert set(good) <= tenant.live
    assert len(fake.stored) == fake.quota, "no slot may stay empty"
    assert set(current[:1800]) <= tenant.live, "the newest of the retired ones come back first"
    assert code == 1                             # 200 indicators from the feed don't fit
    assert "200 indicators from Falcon are not in the category" in caplog.text


def test_the_add_back_restores_retired_feed_indicators_before_stale_ones(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    kept, stale = urls(1000, "kept"), urls(1000, "stale")
    fake = FakeZia(stored=set(stale + kept) | {zs.SEED_URL}, quota=2001)   # full
    new = urls(1490, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new + kept, 0))
    tenant, code = run(monkeypatch, stale + kept, [], fake=fake)
    missing_kept = [u for u in kept if u not in tenant.live]
    stale_back = [u for u in stale if u in tenant.live]
    assert not (missing_kept and stale_back), "quota spent on URLs that left the feed"
    assert code == 1


def test_eviction_budgets_the_seed_it_will_restore(monkeypatch):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current), quota=2005)          # 5 free, seed missing, nothing stale
    new = urls(300, "new")
    tenant, code = run(monkeypatch, current, new + current, fake=fake, has_seed=False)
    assert set(new) <= tenant.live and zs.SEED_URL in tenant.live
    assert len(tenant.live) == fake.quota and set(current[:1704]) <= tenant.live
    assert code == 1                             # 296 indicators from the feed don't fit


def test_a_seed_that_cannot_be_restored_is_reported(monkeypatch, caplog):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current), quota=2000)          # full, seed missing

    def full_for_the_seed(request):
        if zs.SEED_URL in json.loads(request.body)["urls"]:
            return 403, {}, json.dumps({"code": "INVALID_OPERATION", "message":
                                        "Exceeded the overall url limit of 2000. With the addition of 1 "
                                        "new urls, the url count would become 2001."})
        return None
    tenant, code = run(monkeypatch, current, urls(300, "new") + current, fake=fake, has_seed=False,
                       before_put=full_for_the_seed)
    assert code == 1 and "seed URL could not be restored" in caplog.text


def test_with_the_quota_unknown_skipped_indicators_are_retried_after_removal(monkeypatch):
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2100)      # 99 free, unknown to the run
    feed = urls(500, "new") + current[:1000]                             # 1,000 stale
    tenant, code = run(monkeypatch, current, feed, fake=fake)
    assert tenant.live == set(feed) | {zs.SEED_URL} and code == 0


def test_new_indicators_are_still_tried_when_the_removal_is_called_off(monkeypatch, caplog):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 0)
    current = urls(150, "old")                                   # all stale
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=201)   # 50 free
    new = [f"e{i}.example.com/a&#x26;b" for i in range(5)] + urls(95, "new")
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new, 0))
    tenant, code = run(monkeypatch, current, [], fake=fake)
    # The first 50 were set aside whole, so nothing is removed; the other 50 still fit.
    assert not tenant.removals()
    assert set(new[50:]) <= tenant.live and code == 1


# --- before activating ------------------------------------------------------------------

def test_kept_indicators_that_a_removal_took_are_restored_before_activating(monkeypatch, caplog):
    # A ZIA whose REMOVE also matched the form without a trailing "/" (never seen,
    # but nothing short of reading the category back would notice).
    current = ["twin.example.com/", "keep.example.com/x"]
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})

    def loose_remove(request):
        body = json.loads(request.body)
        if "REMOVE_FROM_LIST" in request.url:
            gone = {u.rstrip("/") for u in body["urls"]}
            fake.stored -= {s for s in fake.stored if s.rstrip("/") in gone and s != zs.SEED_URL}
        return None
    feed_ids = ["url_http://twin.example.com/", "url_http://keep.example.com/x"]   # canonical: twin.example.com
    tenant, code = run(monkeypatch, current, feed_ids=feed_ids, fake=fake, before_put=loose_remove)
    assert {"twin.example.com", "keep.example.com/x"} <= tenant.live
    assert code == 1 and "missing after the removal" in caplog.text


def test_the_summary_counts_indicators_added_back(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current = urls(3000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=3001)      # 0 free: remove first
    new = urls(2990, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new, 0))
    tenant, code = run(monkeypatch, current, [], fake=fake)
    back = len(tenant.live & set(current))
    assert back > 0 and f"Removed: 3000 of 3000 (3000 stale); {back} added back;" in caplog.text


# --- the lock and looping mode ----------------------------------------------------------

def test_a_run_that_cannot_take_the_lock_does_not_sign_in(monkeypatch):
    signed_in = []
    monkeypatch.setattr(ib, "cs_auth", lambda: signed_in.append("falcon"))
    monkeypatch.setattr(ib, "zs_auth", lambda: signed_in.append("zia"))
    monkeypatch.setattr(ib, "chron", 1)
    held = run_state.RunLock()
    assert held.acquire()
    try:
        with pytest.raises(SystemExit) as exit_info:
            ib.IntelBridge().start()
    finally:
        held.release()
    assert exit_info.value.code == 75 and signed_in == []


def test_the_lock_is_released_after_a_run(monkeypatch):
    run(monkeypatch, urls(10, "old"), urls(10, "old"))
    other = run_state.RunLock()
    assert other.acquire(), "a finished run must not keep the lock"
    other.release()


def _loop_once(monkeypatch):
    monkeypatch.setattr(ib, "chron", 0)
    monkeypatch.setattr(ib, "get_status", lambda token: ("ACTIVE", token))
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (
        {"id": "CUSTOM_01", "content": {"urls": []}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (["url_a.example.com"], True))
    monkeypatch.setattr(ib, "look_up_indicators", lambda new, token: ({"urls": list(new)}, 0, token))
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))
    monkeypatch.setattr(ib.IntelBridge, "sync", lambda self, token, *a: (
        {"pushed": 0, "rejected": 0, "unisolated": 0, "quota_skipped": 0}, None, [], token))


def test_looping_mode_does_not_hold_the_lock_while_waiting(monkeypatch):
    _loop_once(monkeypatch)
    free_while_waiting = []

    def sleep(seconds):
        other = run_state.RunLock()
        free_while_waiting.append(other.acquire())
        other.release()
    monkeypatch.setattr(ib.time, "sleep", sleep)
    assert ib.IntelBridge().etl_loop(None, "live", False, 1) == (False, 2)
    assert free_while_waiting == [True]


def test_looping_mode_survives_a_failed_cycle(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    cycles = []

    def etl_loop(self, falcon, token, deleted, loop):
        cycles.append(loop)
        if len(cycles) == 1:
            raise RuntimeError("Falcon outage that outlasted the retries")
        raise EndLoop                      # ends the test's loop
    monkeypatch.setattr(ib.IntelBridge, "etl_loop", etl_loop)
    with pytest.raises(EndLoop):
        ib.IntelBridge().start()
    assert cycles == [1, 2] and no_sleep == [ib.PENDING_RETRY_SECONDS]


def test_a_single_run_lets_an_error_end_it(monkeypatch, caplog):
    monkeypatch.setattr(ib, "chron", 1)
    cycles = []

    def etl_loop(self, *a):
        cycles.append(1)
        if len(cycles) > 1:
            raise EndLoop                  # a second cycle: ends the test's loop
        raise RuntimeError("Falcon outage")
    monkeypatch.setattr(ib.IntelBridge, "etl_loop", etl_loop)
    with pytest.raises(SystemExit) as exit_info:
        ib.IntelBridge().start()
    assert exit_info.value.code == 1 and cycles == [1]
    # Logged with its traceback: under cron the log file may be all there is.
    [record] = [r for r in caplog.records if r.levelname == "ERROR"]
    assert record.getMessage() == "Loop 1 failed." and "RuntimeError: Falcon outage" in caplog.text


def test_a_single_run_lets_a_sys_exit_through_unlogged(monkeypatch, caplog):
    monkeypatch.setattr(ib, "chron", 1)

    def etl_loop(self, *a):
        sys.exit(75)
    monkeypatch.setattr(ib.IntelBridge, "etl_loop", etl_loop)
    with pytest.raises(SystemExit) as exit_info:
        ib.IntelBridge().start()
    assert exit_info.value.code == 75 and "failed" not in caplog.text


def test_waiting_times():
    assert ib.CYCLE_SECONDS == 12 * 3600 and ib.PENDING_RETRY_SECONDS == 3600
    assert zs.PUT_INTERVAL_SECONDS == 1


# --- round 2: creating the category, retries, a full quota, a lagging /status ----------

def _world_run(monkeypatch, fake, world, pulled, pending=False, create=None):
    """One run with the real validate_category; create(request, tenant) answers the POST."""
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (pulled, True))
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, pending=pending)
        rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})

        def lite(request):
            found = [{"id": "CUSTOM_01", "configuredName": "CrowdStrike"}] if world["exists"] else []
            return 200, {}, json.dumps(found)

        def on_create(request):
            tenant.events.append(("CREATE", None))
            return create(request, tenant)
        rsps.add_callback(responses.GET, LITE, callback=lite)
        rsps.add_callback(responses.POST, CREATE, callback=on_create)
        try:
            ib.IntelBridge().etl_loop(None, "live", False, 1)
            outcome = ("return", None)
        except SystemExit as e:
            outcome = ("exit", e.code)
        except Exception as e:
            outcome = ("raise", e)
    return tenant, outcome


def _created(world, fake, tenant):
    world["exists"] = True
    fake.stored = {zs.SEED_URL}
    tenant.pending = True
    return 200, {}, json.dumps({"id": "CUSTOM_01", "urls": [zs.SEED_URL]})


@pytest.mark.parametrize("failure", ["connection refused", "rate limited for over an hour"])
def test_a_create_that_never_applied_does_not_explain_later_pending_changes(monkeypatch, failure):
    fake, world = FakeZia(stored=set()), {"exists": False}

    def never_applied(request, tenant):
        if failure == "connection refused":
            raise requests.exceptions.ConnectionError("connection refused")
        return 429, {"Retry-After": "1000"}, '{"message": "Rate Limit (1/SECOND) exceeded"}'
    _, outcome = _world_run(monkeypatch, fake, world, ids(urls(5, "new")), create=never_applied)
    assert outcome[0] == "raise" and not world["exists"]
    # An admin is now editing. The category still doesn't exist, so what is pending
    # can't be the bridge's create.
    tenant, outcome = _world_run(monkeypatch, fake, world, ids(urls(5, "new")), pending=True,
                                 create=lambda r, t: _created(world, fake, t))
    assert tenant.events == [] and outcome == ("exit", 1)
    assert run_state.unfinished() is None


@pytest.mark.parametrize("failure", ["503", "connection dropped"])
def test_a_create_applied_behind_a_5xx_is_not_sent_again_and_keeps_its_record(monkeypatch, failure):
    fake, world = FakeZia(stored=set()), {"exists": False}
    posts = []

    def applied_then_gateway_error(request, tenant):
        posts.append(1)
        _created(world, fake, tenant)
        if failure == "connection dropped":
            raise requests.exceptions.ConnectionError("connection reset")
        return 503, {}, "Service Unavailable"
    _, outcome = _world_run(monkeypatch, fake, world, ids(urls(5, "new")), create=applied_then_gateway_error)
    assert outcome[0] == "raise" and posts == [1], "creating the category is not retried"
    assert run_state.unfinished() is not None
    tenant, outcome = _world_run(monkeypatch, fake, world, ids(urls(5, "new")), pending=True)
    assert outcome == ("exit", 0) and tenant.actions() == ["ACTIVATE", "ADD", "ACTIVATE"]


def test_a_write_that_may_have_applied_counts_even_if_its_retry_is_refused(monkeypatch):
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    replies = []

    def applied_then_refused(request):
        replies.append(1)
        if len(replies) == 1:
            fake(request)
            return 503, {}, "Service Unavailable"
        return 404, {}, '{"message": "not found"}'
    made = tenants(monkeypatch)
    _, err = attempt(monkeypatch, current, current + urls(10, "new"), fake=fake, before_put=applied_then_refused)
    assert isinstance(err, requests.exceptions.HTTPError)
    assert made[0].actions()[-1] == "ACTIVATE", "the applied write is activated, not orphaned"


def test_a_feed_larger_than_the_quota_settles(monkeypatch):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)            # full
    feed = urls(300, "new") + current                                         # newest first
    run(monkeypatch, current, feed, fake=fake)
    assert fake.stored == set(feed[:2000]) | {zs.SEED_URL}
    for _ in range(2):                                   # the same feed again: nothing to change
        tenant, code = run(monkeypatch, sorted(fake.stored - {zs.SEED_URL}), feed, fake=fake)
        assert tenant.actions() == [] and fake.stored == set(feed[:2000]) | {zs.SEED_URL}
        assert code == 1                                 # 300 indicators still don't fit


def test_new_indicators_older_than_all_kept_ones_wait_for_room(monkeypatch, rejected_log):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)            # full
    feed = current + urls(300, "older")
    tenant, code = run(monkeypatch, current, feed, fake=fake)
    assert tenant.actions() == [] and code == 1
    assert "custom URL quota full" in rejected_log()


def test_a_full_quota_with_the_seed_missing_restores_it_after_the_removal(monkeypatch, caplog):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current), quota=2000)                           # full, seed missing
    tenant, code = run(monkeypatch, current, urls(300, "new") + current, fake=fake, has_seed=False)
    assert "seed URL could not be restored" not in caplog.text
    assert zs.SEED_URL in fake.stored and len(fake.stored) == 2000
    assert set(urls(300, "new")) <= tenant.live


def test_a_failed_read_back_still_activates_the_finished_sync(monkeypatch, caplog):
    current = urls(100, "old")
    feed = current[:80] + urls(20, "new")

    def read_fails(token, category_id):
        raise requests.exceptions.ReadTimeout("read timed out")
    monkeypatch.setattr(ib, "read_category", read_fails)
    tenant, code = run(monkeypatch, current, feed)
    assert tenant.actions()[-1] == "ACTIVATE" and tenant.live == set(feed) | {zs.SEED_URL}
    assert code == 1 and "could not be checked" in caplog.text


def test_a_lagging_active_status_does_not_orphan_a_run_that_just_stopped(monkeypatch, no_sleep):
    current = urls(100, "old")
    feed = current[:90] + urls(20, "new")
    run_state.mark_started("CUSTOM_01", adds=current[:1])   # a run wrote, then stopped, seconds ago
    lagging = iter([("ACTIVE", "t")])                      # /status still lags the write
    real = zs.get_status
    monkeypatch.setattr(ib, "get_status", lambda token: next(lagging, None) or real(token))
    tenant, code = run(monkeypatch, current, feed, pending_at_start=True)
    assert no_sleep[0] == ib.STATUS_LAG_SECONDS
    assert code == 0 and tenant.actions() == ["ACTIVATE", "ADD", "REMOVE", "ACTIVATE"]


def test_an_old_record_is_dropped_at_once_when_nothing_is_pending(monkeypatch, no_sleep):
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": 1})
    current = urls(10, "old")
    run(monkeypatch, current, current)
    assert ib.STATUS_LAG_SECONDS not in no_sleep and run_state.unfinished() is None


@pytest.mark.parametrize("indicator", [
    "url_user:pass@evil.example.com/x",
    "url_admin:admin@93.184.216.34",
])
def test_schemeless_userinfo_is_not_guessed(indicator):
    # Without "//", "user:pass@host" can't be told from "mailto:x@host", and guessing
    # wrong blocks a whole mail provider. Falcon URL indicators carry a scheme.
    assert ind.canonical_url(indicator) == (None, "not a web URL")


def test_a_full_quota_counts_the_room_stale_indicators_free(monkeypatch):
    kept, stale, new = urls(1000, "kept"), urls(1000, "stale"), urls(1500, "new")
    fake = FakeZia(stored=set(stale + kept) | {zs.SEED_URL}, quota=2001)   # full
    tenant, code = run(monkeypatch, stale + kept, new + kept, fake=fake)
    # 2,000 slots once the stale ones go: all 1,500 new and the newest 500 kept.
    assert tenant.live == set(new) | set(kept[:500]) | {zs.SEED_URL}
    assert code == 1


# --- round 3: evidence that a stopped run's writes landed, and the order of sign-ins ----

def test_a_stopped_run_that_only_restored_the_seed_is_recognized(monkeypatch):
    current = urls(100, "old")
    fake = FakeZia(stored=set(current))                    # seed missing
    stale_and_new = current[:80] + urls(20, "new")

    def conflict_on_adds(request):
        body = json.loads(request.body)
        if zs.SEED_URL not in body["urls"] and "ADD_TO_LIST" in request.url:
            return 409, {}, '{"message": "conflict"}'
        return None
    monkeypatch.setattr(zs, "MAX_CONFLICT_RETRIES", 1)
    undo = activation_fails(monkeypatch)
    _, err = attempt(monkeypatch, current, stale_and_new, fake=fake, has_seed=False, before_put=conflict_on_adds)
    assert isinstance(err, requests.exceptions.HTTPError) and zs.SEED_URL in fake.stored
    undo()
    # The seed restore is the only write that landed; it is still the bridge's own.
    tenant, code = run(monkeypatch, current, stale_and_new, fake=fake, has_seed=True, pending_at_start=True)
    assert tenant.actions()[0] == "ACTIVATE" and code == 0


def test_a_created_category_whose_activation_failed_is_recognized(monkeypatch):
    fake, world = FakeZia(stored=set()), {"exists": False}
    calls = []
    real_save = zs.save_changes

    def save_fails_once(token, logout=True):
        calls.append(1)
        if len(calls) == 1:
            raise requests.exceptions.HTTPError("503 from /api/v1/status/activate")
        return real_save(token, logout)
    monkeypatch.setattr(ib, "save_changes", save_fails_once)
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")))
    assert outcome[0] == "raise" and world["exists"] and tenant.pending
    assert run_state.unfinished("CUSTOM_01") is not None
    tenant, outcome = with_real_category(monkeypatch, fake, world, ids(urls(5, "new")), pending=True)
    assert outcome == ("exit", 0) and tenant.actions() == ["ACTIVATE", "ADD", "ACTIVATE"]


def test_activating_leftovers_keeps_the_session(monkeypatch):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])
    tenant, code = run(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True)
    kinds = [e[0] for e in tenant.events if e[0] != "LOOKUP"]
    assert kinds.count("LOGOUT") == 1 and kinds[-1] == "LOGOUT" and code == 0


def test_an_interrupted_sync_keeps_its_record_which_is_dropped_if_nothing_landed(monkeypatch):
    def interrupted(self, *a):
        raise EndLoop()                                 # Ctrl-C, SIGTERM: not an Exception
    monkeypatch.setattr(ib.IntelBridge, "sync", interrupted)
    current = urls(100, "old")
    with pytest.raises(EndLoop):
        run(monkeypatch, current, current[:90] + urls(20, "new"))
    # A write may have been in flight: the record stays...
    assert run_state.unfinished("CUSTOM_01") is not None
    monkeypatch.undo()
    # ...and since none of its writes show, it can't pass someone else's changes off.
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.events == [] and code == 1 and run_state.unfinished() is None


def test_an_interrupted_first_write_that_landed_is_finished_by_the_next_run(monkeypatch):
    current = urls(100, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})

    def applied_then_interrupted(request):
        fake(request)
        raise EndLoop()                                 # Ctrl-C while the reply is on its way
    with pytest.raises(EndLoop):
        run(monkeypatch, current, current + urls(10, "new"), fake=fake, before_put=applied_then_interrupted)
    now_held = sorted(fake.stored - {zs.SEED_URL})
    tenant, code = run(monkeypatch, now_held, current + urls(10, "new"), fake=fake, pending_at_start=True)
    assert tenant.actions() == ["ACTIVATE"] and code == 0


def test_falcon_is_pulled_before_zia_is_signed_in(monkeypatch):
    order = []
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "cs_auth", lambda: order.append("falcon sign-in") or object())
    monkeypatch.setattr(ib, "zs_auth", lambda: order.append("zia sign-in") or "t")

    def pull(self, falcon, deleted):
        order.append("pull")
        raise RuntimeError("Falcon 403: missing scope")
    monkeypatch.setattr(ib.IntelBridge, "pull", pull)
    with pytest.raises(SystemExit) as exit_info:
        ib.IntelBridge().start()
    assert exit_info.value.code == 1
    assert order == ["falcon sign-in", "pull"], "ZIA must not be touched when Falcon fails"


def test_zia_is_signed_in_after_the_pull(monkeypatch):
    order = []
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "cs_auth", lambda: object())
    monkeypatch.setattr(ib, "zs_auth", lambda: order.append("zia sign-in") or "t")
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, f, d: order.append("pull") or ([], True))

    def status(token):
        order.append(f"status with {token}")
        return "PENDING", token
    monkeypatch.setattr(ib, "get_status", status)
    with pytest.raises(SystemExit):
        ib.IntelBridge().start()
    assert order == ["pull", "zia sign-in", "status with t"]


def test_a_record_for_another_category_is_not_ours_even_if_its_urls_match(monkeypatch):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_99", adds=current[:2])   # its "adds" happen to be here
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.events == [] and code == 1


# --- round 4 -----------------------------------------------------------------------------

def test_a_creation_record_is_not_evidence_once_the_category_holds_more_than_the_seed(monkeypatch):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", created=True)      # left by a create long done
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.events == [] and code == 1


def test_an_old_smaller_pull_does_not_count_toward_accepting_a_smaller_feed(monkeypatch):
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)                       # trusted: 1,000
    run(monkeypatch, current, small)                         # a small pull...
    record = json.loads(run_state.LAST_RUN_FILE.read_text())
    record["smaller_since"] -= 10 * 86400                    # ...10 days ago
    record["smaller_last"] -= 10 * 86400
    run_state._write(run_state.LAST_RUN_FILE, record)
    for _ in range(2):                                       # two more today: not yet three in a row
        tenant, code = run(monkeypatch, current, small)
        assert not tenant.removals() and code == 1


def test_after_activating_leftovers_the_run_waits_for_status_to_show_it(monkeypatch, no_sleep):
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])
    real = zs.get_status
    lag = {"left": 2}

    def lagging(token):
        status, token = real(token)
        if status == "ACTIVE" and lag["left"]:
            lag["left"] -= 1
            return "PENDING", token                          # the activation doesn't show yet
        return status, token
    monkeypatch.setattr(ib, "get_status", lagging)
    tenant, code = run(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True)
    assert no_sleep.count(ib.STATUS_POLL_SECONDS) == 2
    assert tenant.actions() == ["ACTIVATE", "ADD", "REMOVE", "ACTIVATE"] and code == 0


def test_evidence_is_sampled_across_the_first_write():
    run_state.mark_started("CUSTOM_01", adds=[f"a{i}.example.com" for i in range(10000)])
    adds = json.loads(run_state.RUN_STATE_FILE.read_text())["adds"]
    assert adds[0] == "a0.example.com" and len(adds) == run_state.SAMPLE_SIZE
    assert max(int(a[1:].split(".")[0]) for a in adds) > 4000, "spread over the first 5,000"
    assert all(int(a[1:].split(".")[0]) < 5000 for a in adds)


def test_a_record_a_little_in_the_future_still_counts_as_recent():
    import time
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": time.time() + 5})
    assert run_state.started_within(ib.RECENT_RUN_SECONDS)


# --- a run with nothing to change ends its session only if nothing is pending -------------

def someone_starts_editing(tenant):
    tenant.pending = True                                    # the same admin, in the portal


@pytest.mark.parametrize("plan", ["all new flagged", "nothing new"])
def test_a_run_with_nothing_to_change_does_not_log_out_onto_changes_made_during_its_lookups(
        monkeypatch, caplog, plan):
    # A logout activates every pending change of this admin, from any of its sessions.
    caplog.set_level("INFO")
    current = urls(100, "old")
    flagged = set(urls(10, "flagged"))
    feed = current + sorted(flagged) if plan == "all new flagged" else current
    tenant, code = go(monkeypatch, current, feed, dry_run=False, after_lookup=someone_starts_editing,
                      flagged=flagged)
    assert "LOGOUT" not in [e[0] for e in tenant.events], "the logout would activate someone else's changes"
    assert tenant.actions() == [] and tenant.pending and code == 0
    assert "Run: not logging out, since a logout would activate pending changes (/status: PENDING)" in caplog.text


def test_a_run_whose_writes_were_all_refused_does_not_log_out_onto_an_edit_begun_meanwhile(monkeypatch):
    current = urls(100, "old")
    made = tenants(monkeypatch)

    def refused_while_someone_edits(request):
        made[0].pending = True                               # someone began editing after the run's check
        named = ", ".join(json.loads(request.body)["urls"])
        return 400, {}, json.dumps({"code": "INVALID_INPUT_ARGUMENT", "message": f"Invalid urls [{named}]"})
    tenant, code = run(monkeypatch, current, current + urls(3, "new"), before_put=refused_while_someone_edits)
    assert "ADD" in [e[0] for e in tenant.events] and "LOGOUT" not in [e[0] for e in tenant.events]
    assert tenant.pending and "ACTIVATE" not in tenant.actions()


def test_a_run_with_nothing_to_change_logs_out_at_once_when_nothing_is_pending(monkeypatch, no_sleep):
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current)
    assert [e[0] for e in tenant.events] == ["LOGOUT"] and code == 0
    # Its own record of starting is no reason to wait: nothing of it is pending.
    assert ib.STATUS_LAG_SECONDS not in no_sleep and run_state.unfinished() is None


def test_a_run_with_nothing_to_change_does_not_log_out_if_status_cannot_be_read(monkeypatch, caplog):
    caplog.set_level("INFO")
    current = urls(100, "old")
    real, reads = zs.get_status, []

    def fails_at_the_end(token):
        reads.append(1)
        if len(reads) > 1:
            raise requests.exceptions.ConnectionError("connection reset")
        return real(token)
    monkeypatch.setattr(ib, "get_status", fails_at_the_end)
    tenant, code = run(monkeypatch, current, current)
    assert "LOGOUT" not in [e[0] for e in tenant.events] and code == 0 and len(reads) == 2
    assert "(/status: unreadable)" in caplog.text
