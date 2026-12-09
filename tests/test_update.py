"""End-to-end: the diff sync against a stateful fake ZIA.

The properties that matter:
- a URL still in the feed is not removed (except the oldest, retired to make
  room when the quota is full), so it stays in force whatever activates mid-run;
- stale URLs are removed only when the pull can be trusted;
- the category that gets activated is what the feed, the lookup and the quota
  justify, and a degraded run says so with a non-zero exit.
"""
import json
from urllib.parse import urlsplit

import pytest
import requests
import responses

import intelbridge as ib
import zscaler.zscaler as zs
from conftest import ZIA
from fake_zia import FakeZia
from zscaler.sync import newest_that_fit, plan_sync

API = f"{ZIA}/api/v1"
PUT = f"{API}/urlCategories/CUSTOM_01"
AUTH = f"{API}/authenticatedSession"
STATUS = f"{API}/status"
ACTIVATE = f"{API}/status/activate"
LOOKUP = f"{API}/urlLookup"
QUOTA = f"{API}/urlCategories/urlQuota"


def credential(request):
    """How a request authenticated: its session cookie, or its OneAPI bearer token."""
    return request.headers.get("cookie") or request.headers.get("Authorization")


def urls(n, tag):
    return [f"{tag}{i}.example.com/x" for i in range(n)]


def ids(canonical):
    return [f"url_http://{u}" for u in canonical]


class Tenant:
    """A fake ZIA tenant: the category, lookups, quota, status, activate and logout.

    `live` is what the last activation made live. `removed_ever` holds every URL any
    REMOVE touched, to check that kept URLs are never removed. As in ZIA, a logout
    activates whatever is pending (recorded as LOGOUT-ACTIVATED).

    `hold` > 0 makes every activation answer INPROGRESS and stay in progress for that
    many /status reads (math.inf: for good), /status showing PENDING meanwhile: ZIA's
    "Activation queued", behind another identity's unactivated changes. As in ZIA, the
    fake makes the changes live only when the hold ends (but its logout still makes
    them live, which ZIA didn't do for a queued activation; no test relies on it).
    """

    def __init__(self, rsps, fake, flagged=(), before_put=None, pending=False, hold=0, api=API):
        self.fake, self.events, self.removed_ever = fake, [], set()
        self.live = set(fake.stored)
        self.flagged = set(flagged)
        self.pending = pending
        self.hold, self.in_progress = hold, 0

        def put(request):
            action = ("REMOVE" if "REMOVE_FROM_LIST" in request.url else
                      "ADD" if "ADD_TO_LIST" in request.url else "REPLACE")
            self.events.append((action, credential(request)))
            if action == "REMOVE":
                self.removed_ever |= set(json.loads(request.body)["urls"])
            before = set(fake.stored)
            try:
                early = before_put(request) if before_put else None
                result = early or fake(request)
            finally:
                # Whatever took them out, also when the reply is lost (the hook raises).
                self.removed_ever |= before - fake.stored
                if fake.stored != before:
                    self.pending = True
            if result[0] == 200:
                self.pending = True
            return result

        def status(request):
            if self.in_progress:
                self.in_progress -= 1
                if not self.in_progress:
                    self.live, self.pending = set(fake.stored), False
            return 200, {}, json.dumps({"status": "PENDING" if self.pending or self.in_progress else "ACTIVE"})

        def lookup(request):
            sent = json.loads(request.body)
            self.events.append(("LOOKUP", len(sent)))
            return 200, {}, json.dumps([{"url": u, "urlClassificationsWithSecurityAlert":
                                         ["MALWARE_SITE"] if u in self.flagged else []} for u in sent])

        def quota(request):
            used = fake.used_elsewhere + len(fake.stored)
            return 200, {}, json.dumps({"uniqueUrlsProvisioned": used, "remainingUrlsQuota": fake.quota - used})

        def activate(request):
            self.events.append(("ACTIVATE", credential(request)))
            if self.hold:
                self.in_progress = self.hold
                return 200, {}, json.dumps({"status": "INPROGRESS"})
            self.live = set(fake.stored)
            self.pending = False
            return 200, {}, json.dumps({"status": "ACTIVE"})

        def read(request):
            return 200, {}, json.dumps(fake.category())

        def logout(request):
            self.events.append(("LOGOUT", credential(request)))
            if self.pending:
                self.events.append(("LOGOUT-ACTIVATED", credential(request)))
                self.live = set(fake.stored)
                self.pending = False
            return 200, {}, "{}"

        rsps.add_callback(responses.PUT, f"{api}/urlCategories/CUSTOM_01", callback=put)
        rsps.add_callback(responses.GET, f"{api}/urlCategories/CUSTOM_01", callback=read)
        rsps.add_callback(responses.POST, f"{api}/urlLookup", callback=lookup)
        rsps.add_callback(responses.GET, f"{api}/urlCategories/urlQuota", callback=quota)
        rsps.add_callback(responses.GET, f"{api}/status", callback=status)
        rsps.add_callback(responses.POST, f"{api}/status/activate", callback=activate)
        rsps.add_callback(responses.DELETE, f"{api}/authenticatedSession", callback=logout)

    def actions(self):
        return [e[0] for e in self.events if e[0] not in ("LOOKUP", "LOGOUT")]

    def removals(self):
        """The writes that can remove URLs: REMOVE_FROM_LIST, and full replaces."""
        return [a for a in self.actions() if a in ("REMOVE", "REPLACE")]


def run(monkeypatch, current, feed=(), complete=True, fake=None, flagged=(), before_put=None, has_seed=True,
        feed_ids=None, pending_at_start=False, hold=0, api=API, sign_in=None, zs_token="live"):
    """Run one etl_loop (disable_loop=1) and return (tenant, exit code).

    api is the ZIA API base the fake tenant answers at; sign_in(rsps) mocks the
    sign-in (default: a legacy session); zs_token is the token the run starts with
    (None: it signs in after the Falcon pull). tenant.requests lists every request
    the run sent, as (method, path); tenant.calls holds the calls themselves.
    """
    fake = fake or FakeZia(stored=set(current) | ({zs.SEED_URL} if has_seed else set()))
    category = {"id": "CUSTOM_01", "content": {"urls": list(current), "dbCategorizedUrls": [], "has_seed": has_seed}}
    pulled = feed_ids if feed_ids is not None else ids(feed)
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (category, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (pulled, complete))
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, flagged=flagged, before_put=before_put, pending=pending_at_start, hold=hold,
                        api=api)
        if sign_in:
            sign_in(rsps)
        else:
            rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})
        try:
            with pytest.raises(SystemExit) as exit_info:
                ib.IntelBridge().etl_loop(None, zs_token, False, 1)
        finally:
            tenant.requests = [(c.request.method, urlsplit(c.request.url).path) for c in rsps.calls]
            tenant.calls = list(rsps.calls)
        tenant.sign_ins = [c for c in rsps.calls if c.request.method == "POST" and c.request.url == AUTH]
    return tenant, exit_info.value.code


def test_only_the_difference_is_removed_and_added_then_activated_once(monkeypatch):
    current = urls(3000, "old")
    feed = urls(500, "new") + current[:2500]            # 2,500 kept, 500 stale, 500 new
    tenant, code = run(monkeypatch, current, feed)
    assert tenant.actions() == ["ADD", "REMOVE", "ACTIVATE"]   # new ones in before stale ones go
    assert tenant.live == set(feed) | {zs.SEED_URL}
    assert not (tenant.removed_ever & set(feed)), "a URL still in the feed was removed"
    assert code == 0


def test_only_new_urls_are_looked_up(monkeypatch):
    current = urls(300, "old")
    tenant, _ = run(monkeypatch, current, current + urls(150, "new"))
    assert sum(n for kind, n in tenant.events if kind == "LOOKUP") == 150


def test_flagged_new_urls_are_not_added_and_kept_ones_stay(monkeypatch):
    current, new = urls(100, "old"), urls(50, "new")
    tenant, code = run(monkeypatch, current, new + current, flagged=set(new[:20]))
    assert tenant.live == set(current) | set(new[20:]) | {zs.SEED_URL}
    assert code == 0


def test_nothing_changed_means_no_activation(monkeypatch):
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current)
    assert tenant.actions() == [] and code == 0


@pytest.mark.parametrize("feed, complete, reason", [
    ("empty", True, "Falcon returned no usable indicators"),
    ("small", True, "below"),
    ("same", False, "did not complete"),
])
def test_untrustworthy_pulls_never_remove(monkeypatch, feed, complete, reason, caplog):
    current = urls(1000, "old")
    feed = {"empty": [], "small": urls(100, "new"), "same": current[:900] + urls(100, "new")}[feed]
    tenant, code = run(monkeypatch, current, feed, complete=complete)
    assert not tenant.removals()
    assert tenant.live >= set(current)
    assert code == 1 and reason in caplog.text


def test_tight_quota_adds_what_fits_removes_then_adds_the_rest(monkeypatch):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=25000, used_elsewhere=22900)
    feed = urls(500, "new") + current[:1000]           # 1,000 stale; 99 free before removing
    tenant, code = run(monkeypatch, current, feed, fake=fake)
    assert tenant.actions() == ["ADD", "REMOVE", "ADD", "ACTIVATE"]
    assert tenant.live == set(feed) | {zs.SEED_URL}
    assert code == 0


def test_full_quota_retires_the_oldest_indicators_for_the_newest(monkeypatch):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001, used_elsewhere=0)   # full
    feed = urls(300, "new") + current                  # nothing stale; 300 newer indicators
    tenant, code = run(monkeypatch, current, feed, fake=fake)
    assert set(urls(300, "new")) <= tenant.live, "the newest indicators must get the room"
    assert not (tenant.live & set(current[-300:])), "the oldest kept ones make room"
    assert set(current[:1700]) <= tenant.live
    assert code == 1, "indicators from the feed left out for quota make a degraded run"


def test_a_session_ending_mid_run_carries_the_new_token_through_add_and_activate(monkeypatch):
    current, feed = urls(6000, "old"), urls(6000, "new")
    expired = []

    def expire_first_put(request):
        if not expired:
            expired.append(True)
            return 401, {}, "SESSION_NOT_VALID"
        return None

    tenant, code = run(monkeypatch, current, feed, before_put=expire_first_put)
    writes = [e for e in tenant.events if e[0] != "LOOKUP"]
    assert writes[0] == ("ADD", "JSESSIONID=live")        # refused: the session had ended
    later = writes[1:]
    assert [a for a, _ in later].count("ACTIVATE") == 1
    assert all(c == "JSESSIONID=fresh" for _, c in later)
    assert len(tenant.sign_ins) == 1
    assert tenant.live == set(feed) | {zs.SEED_URL}


def test_the_token_from_the_lookup_reaches_the_sync(monkeypatch):
    seen = {}
    monkeypatch.setattr(ib, "look_up_indicators", lambda new, token: ({"urls": list(new)}, 0, "after-lookup"))
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))

    def sync(self, token, *rest):
        seen["sync"] = token
        return {"pushed": 0, "rejected": 0, "unisolated": 0, "quota_skipped": 0}, None, [], token
    monkeypatch.setattr(ib.IntelBridge, "sync", sync)
    monkeypatch.setattr(ib, "get_status", lambda token: ("ACTIVE", token))
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (
        {"id": "CUSTOM_01", "content": {"urls": [], "has_seed": True}}, "after-validate"))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (["url_a.example.com"], True))
    with pytest.raises(SystemExit):
        ib.IntelBridge().etl_loop(None, "initial", False, 1)
    assert seen == {"sync": "after-lookup"}


def test_a_missing_seed_is_restored_before_anything_is_removed(monkeypatch):
    current = urls(10, "old")
    tenant, code = run(monkeypatch, current, urls(8, "new"), has_seed=False)
    assert tenant.actions() == ["ADD", "ADD", "REMOVE", "ACTIVATE"]   # seed, new, then stale
    assert tenant.live == set(urls(8, "new")) | {zs.SEED_URL}


def test_set_aside_without_isolation_is_degraded_but_kept_urls_stay(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current = urls(3000, "old")                              # 2,000 kept, 1,000 stale
    new = urls(4990, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (current[:2000] + new, 0))
    tenant, code = run(monkeypatch, current, [])
    assert tenant.live >= set(current[:2000])
    assert not (tenant.removed_ever & set(current[:2000]))
    assert code == 1


def test_legacy_forms_in_the_category_are_replaced_by_canonical_ones(monkeypatch):
    current = ["Evil.Example.com/A", "198.51.100.9:8080", "kept.example.com/x", "93.184.216.34:8080"]
    feed_ids = ["url_https://evil.example.com/a?q=1", "url_http://kept.example.com/x",
                "url_http://93.184.216.34:8080/x?y=1"]
    tenant, code = run(monkeypatch, current, feed_ids=feed_ids)
    assert tenant.live == {"evil.example.com/a?q=1", "kept.example.com/x", "93.184.216.34", zs.SEED_URL}
    assert code == 0


def test_plan_sync_rules():
    plan = plan_sync(["a", "b", "c"], ["b", "c", "d"], True)
    assert (plan.keep, plan.new, plan.stale, plan.remove) == (["b", "c"], ["a"], ["d"], True)
    held = plan_sync(["a"], ["b", "c", "d"], True)
    assert held.remove is False and "below" in held.held_back
    assert plan_sync([], [], True).remove is False
    # The size guard compares with the last trusted pull when one is known.
    assert plan_sync(["a", "b"], ["c"] * 1, True, baseline=10).remove is False
    assert plan_sync(["a"] * 1 + ["b"] * 1, ["c"], True, baseline=4).remove is True
    # A full category holds the newest, kept and new together.
    feed = ["n1", "k1", "n2", "k2", "k3"]
    plan = plan_sync(feed, ["k1", "k2", "k3", "x"], True)
    assert newest_that_fit(plan, feed, ["n1", "n2"], 3) == (["k3", "k2"], ["n1", "n2"], [])
    assert newest_that_fit(plan, feed, ["n1", "n2"], 2) == (["k3", "k2"], ["n1"], ["n2"])
    untrusted = plan_sync(feed, ["k1", "k2", "k3", "x"], False)
    assert newest_that_fit(untrusted, feed, ["n1", "n2"], 2) == ([], ["n1", "n2"], [])


def test_someone_elses_pending_changes_stop_the_run_untouched(monkeypatch, caplog, workdir):
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, urls(100, "new"), pending_at_start=True)
    assert tenant.events == [], "nothing may be written, activated or logged out"
    assert code == 1 and "changes pending that this bridge cannot tell are its own" in caplog.text
    assert not (workdir / "state" / "run_state.json").exists()


def test_own_unfinished_run_is_recognized_and_completed(monkeypatch):
    from zscaler import run_state
    current = urls(100, "old")
    # The stopped run had added its first new URLs; they show in the category.
    run_state.mark_started("CUSTOM_01", adds=current[:3] + ["gone.example.com/x"])
    tenant, code = run(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True)
    # Its leftovers are activated first; then this run is an ordinary one.
    assert tenant.actions() == ["ACTIVATE", "ADD", "REMOVE", "ACTIVATE"] and code == 0
    assert run_state.unfinished() is None


def test_activate_pending_changes_true_proceeds(monkeypatch):
    monkeypatch.setattr(ib, "activate_pending_changes", True)
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True)
    assert tenant.actions()[-1] == "ACTIVATE"


def _crashing_run(monkeypatch, writes):
    def explode(self, *a):
        zs.writes_maybe_applied += writes
        raise RuntimeError("network gone")
    monkeypatch.setattr(ib.IntelBridge, "sync", explode)
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "get_status", lambda token: ("ACTIVE", token))
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (
        {"id": "CUSTOM_01", "content": {"urls": [], "has_seed": True}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (["url_a.example.com"], True))
    monkeypatch.setattr(ib, "look_up_indicators", lambda new, token: ({"urls": list(new)}, 0, token))
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))
    with pytest.raises(RuntimeError, match="network gone"):
        ib.IntelBridge().etl_loop(None, "live", False, 1)


def test_a_run_that_stops_after_writing_leaves_its_marker(monkeypatch):
    from zscaler import run_state
    _crashing_run(monkeypatch, writes=1)
    assert run_state.unfinished("CUSTOM_01")["category"] == "CUSTOM_01"


def test_a_run_that_stops_before_writing_leaves_no_marker(monkeypatch):
    from zscaler import run_state
    _crashing_run(monkeypatch, writes=0)
    assert run_state.unfinished() is None


def test_looping_mode_retries_later_after_pending_changes(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (["url_a.example.com"], True))
    monkeypatch.setattr(ib, "get_status", lambda token: ("PENDING", token))
    assert ib.IntelBridge().etl_loop(None, "live", False, 3) == (False, 4)
    assert no_sleep == [ib.PENDING_RETRY_SECONDS]


def test_removal_is_allowed_at_exactly_half_the_category():
    # The guard holds removals back only when the feed is *below* half the category.
    assert plan_sync(["a", "b"], ["a", "c", "d", "e"], True).remove is True
    assert plan_sync(["a"], ["a", "c", "d", "e"], True).remove is False
    # 2 of 5 (40%) is below half.
    assert plan_sync(["a", "b"], ["a", "c", "d", "e", "f"], True).remove is False


def test_an_untrusted_pull_retires_nothing_to_make_room(monkeypatch):
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)   # full
    feed = urls(300, "new") + current                  # would retire 300 if trusted
    tenant, code = run(monkeypatch, current, feed, fake=fake, complete=False)
    assert not tenant.removals() and set(current) <= tenant.live
    assert code == 1


def test_with_the_quota_unknown_new_forms_still_go_in_before_old_ones_go(monkeypatch):
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))
    current = [f"Mig{i}.Example.com/" for i in range(50)]
    feed_ids = [f"url_http://mig{i}.example.com/" for i in range(50)]
    tenant, code = run(monkeypatch, current, feed_ids=feed_ids)
    assert tenant.actions() == ["ADD", "REMOVE", "ACTIVATE"] and code == 0


def test_a_marker_is_trusted_for_two_days():
    from zscaler import run_state
    import time
    now = time.time()
    for age_days, trusted in ((1, True), (1.9, True), (2.1, False), (30, False)):
        run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": now - age_days * 86400})
        assert (run_state.unfinished("CUSTOM_01", now=now) is not None) is trusted, age_days


def test_a_newly_created_category_is_activated_even_if_nothing_is_added(monkeypatch):
    # The create itself is a pending change: leaving it unactivated would leave it to
    # whatever activates next.
    new = urls(5, "new")
    fake = FakeZia(stored={zs.SEED_URL})
    category = {"id": "CUSTOM_01", "content": {"urls": [], "dbCategorizedUrls": [], "has_seed": True, "created": True}}
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: (category, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (ids(new), True))
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, flagged=set(new))      # every new URL already flagged
        with pytest.raises(SystemExit):
            ib.IntelBridge().etl_loop(None, "live", False, 1)
    assert tenant.actions() == ["ACTIVATE"]


def test_resumed_pending_changes_are_activated_even_with_nothing_new(monkeypatch):
    from zscaler import run_state
    current = urls(50, "old")
    run_state.mark_started("CUSTOM_01", removes=["stale.example.com/x"])   # removed: no longer there
    tenant, code = run(monkeypatch, current, current, pending_at_start=True)
    assert tenant.actions() == ["ACTIVATE"] and code == 0


def test_a_marker_for_another_category_or_too_old_is_not_ours(monkeypatch, caplog):
    from zscaler import run_state
    run_state.mark_started("CUSTOM_99")
    tenant, code = run(monkeypatch, urls(50, "old"), urls(50, "old"), pending_at_start=True)
    assert tenant.events == [] and code == 1
    assert "cannot tell are its own" in caplog.text
    record = {"category": "CUSTOM_01", "started": 0}
    run_state._write(run_state.RUN_STATE_FILE, record)
    assert run_state.unfinished("CUSTOM_01") is None


def test_changes_that_appear_before_the_first_write_stop_the_run(monkeypatch, caplog):
    calls = iter([("ACTIVE", "t"), ("PENDING", "t")])
    monkeypatch.setattr(ib, "get_status", lambda token: next(calls))
    current = urls(100, "old")
    tenant, code = run(monkeypatch, current, current[:90] + urls(20, "new"))
    assert tenant.actions() == [] and code == 1
    assert next(calls, None) is None, "the status must be read again before the first write"
    assert "cannot tell are its own" in caplog.text


def test_a_second_run_does_not_start_while_one_holds_the_lock(monkeypatch, caplog):
    from zscaler import run_state
    held = run_state.RunLock()
    assert held.acquire()
    try:
        monkeypatch.setattr(ib, "chron", 1)
        with pytest.raises(SystemExit) as exit_info:
            ib.IntelBridge().etl_loop(None, "live", False, 1)
        # EX_TEMPFAIL, not 1: an hourly cron job whose first run is still going
        # must not report a failure.
        assert exit_info.value.code == 75
        assert "Another Intel Bridge run is in progress" in caplog.text
    finally:
        held.release()


def test_migration_adds_canonical_forms_before_removing_legacy_ones(monkeypatch):
    current = [f"Mig{i}.Example.com/" for i in range(300)]        # legacy: case + trailing slash
    feed_ids = [f"url_http://mig{i}.example.com/" for i in range(300)]
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})
    order = []

    def watch(request):
        order.append(("REMOVE" if "REMOVE_FROM_LIST" in request.url else "ADD", set(fake.stored)))
        return None
    tenant, code = run(monkeypatch, current, feed_ids=feed_ids, fake=fake, before_put=watch)
    first_remove = next(stored for action, stored in order if action == "REMOVE")
    assert {f"mig{i}.example.com" for i in range(300)} <= first_remove, \
        "canonical forms must be in before legacy ones are removed"
    assert tenant.live == {f"mig{i}.example.com" for i in range(300)} | {zs.SEED_URL}


def test_an_add_failure_during_migration_leaves_the_legacy_entries(monkeypatch):
    current = [f"Mig{i}.Example.com/" for i in range(300)]
    feed_ids = [f"url_http://mig{i}.example.com/" for i in range(300)]
    fake = FakeZia(stored=set(current) | {zs.SEED_URL})

    def fail_adds(request):
        if "ADD_TO_LIST" in request.url:
            return 404, {}, '{"message": "not found"}'
        return None
    monkeypatch.setattr(ib, "chron", 1)
    with pytest.raises(requests.exceptions.HTTPError):
        run(monkeypatch, current, feed_ids=feed_ids, fake=fake, before_put=fail_adds)
    assert set(current) <= fake.stored, "nothing may be removed before the new forms are in"


def test_the_seed_url_in_the_feed_is_not_pushed_again(monkeypatch):
    current = urls(20, "old")
    tenant, code = run(monkeypatch, current, feed_ids=ids(current) + [f"url_http://{zs.SEED_URL}/"])
    assert tenant.actions() == [] and code == 0


def test_restoring_the_seed_takes_a_slot_from_the_budget(monkeypatch, rejected_log):
    current = urls(10, "old")
    fake = FakeZia(stored=set(current), quota=15, used_elsewhere=0)   # 5 free, seed missing
    tenant, code = run(monkeypatch, current, current[:5] + urls(9, "new"), fake=fake, has_seed=False)
    assert code == 0, "the budget must leave room for the seed it restores"
    assert tenant.live == set(current[:5]) | set(urls(9, "new")) | {zs.SEED_URL}
    assert "custom URL quota full" not in rejected_log(), "no PUT may be sent that can't fit"


def test_a_held_back_removal_does_not_count_toward_the_add_budget(monkeypatch, rejected_log):
    current = urls(1000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=1011, used_elsewhere=0)   # 10 free
    tenant, code = run(monkeypatch, current, urls(50, "new"), fake=fake)   # far smaller: removal held back
    assert tenant.live - set(current) - {zs.SEED_URL} == set(urls(10, "new")), "the newest ones fit"
    assert tenant.actions() == ["ADD", "ACTIVATE"], "only what fits is sent"
    # The 40 that don't fit are reported, not silently dropped.
    assert "custom URL quota full" in rejected_log() and code == 1


def test_with_nothing_to_retire_the_newest_new_indicators_get_the_room(monkeypatch):
    fake = FakeZia(stored={zs.SEED_URL}, quota=6, used_elsewhere=0)   # 5 free, empty category
    tenant, code = run(monkeypatch, [], urls(10, "new"), fake=fake)
    assert tenant.live == set(urls(5, "new")) | {zs.SEED_URL}
    assert code == 1, "leaving indicators out for quota is a degraded run"


def test_unisolated_adds_before_removal_keep_the_stale_indicators(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current = urls(3000, "old")                                     # all stale
    new = urls(4990, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new, 0))
    tenant, code = run(monkeypatch, current, [])
    assert "ADD" in tenant.actions() and not tenant.removals()
    assert tenant.live >= set(current) and code == 1


def test_unisolated_adds_after_removal_put_the_stale_indicators_back(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current = urls(3000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=3001, used_elsewhere=0)   # 0 free: remove first
    new = urls(2990, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new, 0))
    tenant, code = run(monkeypatch, current, [], fake=fake)
    assert tenant.actions()[:2] == ["REMOVE", "ADD"]
    # The removed indicators are added back as far as the quota allows: the category
    # ends full, not short by the chunks that were set aside.
    assert tenant.actions()[-2:] == ["ADD", "ACTIVATE"]
    assert len(tenant.live) == fake.quota and len(tenant.live & set(current)) > 0
    assert code == 1


def test_a_complete_pull_records_its_size_for_the_next_run(monkeypatch):
    from zscaler import run_state
    current = urls(100, "old")
    run(monkeypatch, current, current + urls(900, "new"))
    assert run_state.pull_baseline(2500) == 1000
    # Next run: a far smaller pull is held back even though the category is small.
    tenant, code = run(monkeypatch, urls(10, "old"), urls(300, "other"))
    assert not tenant.removals() and code == 1
