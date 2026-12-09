"""--dry-run: the plan of a real run, with nothing changed.

A dry run pulls, plans, looks up and budgets the quota exactly as a real run
would, then reports instead of syncing. It must not:
- write to ZIA, create the category or activate anything;
- change state/ in a way that changes later runs: no trusted pull recorded, no
  smaller-feed clock started or advanced, no run record written or dropped.
New lookup verdicts are cached, as a real run caches them.
"""
import json

import pytest
import requests
import responses

import intelbridge as ib
import zscaler.zscaler as zs
from conftest import ZIA
from fake_zia import FakeZia
from test_update import API, AUTH, Tenant, ids, run, urls
from zscaler import run_state

LITE = f"{ZIA}/api/v1/urlCategories/lite"
CREATE = f"{ZIA}/api/v1/urlCategories"


def snapshot(workdir):
    """The state/ records that decide later runs (not the lookup cache or the lock file)."""
    d = workdir / "state"
    if not d.exists():
        return {}
    return {p.name: p.read_bytes() for p in d.iterdir() if p.name not in ("lookup_cache.json", "lock")}


def dry(monkeypatch, current, feed=(), complete=True, fake=None, flagged=(), has_seed=True,
        pending_at_start=False, exists=True, feed_ids=None, hold=0, api=API, sign_in=None):
    """One `--dry-run`, with the real validate_category.

    api is the ZIA API base the fakes answer at; sign_in(rsps) mocks the sign-in
    (default: a legacy session). tenant.calls holds every request made.
    returns: (tenant, exit code)
    """
    fake = fake or FakeZia(stored=set(current) | ({zs.SEED_URL} if has_seed else set()))
    pulled = feed_ids if feed_ids is not None else ids(feed)
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (pulled, complete))
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, flagged=flagged, pending=pending_at_start, hold=hold, api=api)
        if sign_in:
            sign_in(rsps)
        else:
            rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})

        def lite(request):
            return 200, {}, json.dumps([{"id": "CUSTOM_01", "configuredName": "CrowdStrike"}] if exists else [])

        def create(request):
            tenant.events.append(("CREATE", None))
            return 200, {}, json.dumps({"id": "CUSTOM_01", "urls": [zs.SEED_URL]})
        rsps.add_callback(responses.GET, f"{api}/urlCategories/lite", callback=lite)
        rsps.add_callback(responses.POST, f"{api}/urlCategories", callback=create)
        try:
            with pytest.raises(SystemExit) as exit_info:
                ib.IntelBridge(dry_run=True).start()
        finally:
            tenant.calls = list(rsps.calls)
    assert not zs.READ_ONLY and not run_state.READ_ONLY, "the switches are reset when it ends"
    return tenant, exit_info.value.code


def changes(tenant):
    """Every event that changes ZIA: writes, creating, activating (logging out isn't one)."""
    return [e[0] for e in tenant.events if e[0] not in ("LOOKUP", "LOGOUT")]


def test_a_dry_run_reports_the_plan_and_changes_nothing(monkeypatch, caplog, workdir):
    caplog.set_level("INFO")
    current = urls(3000, "old")
    feed = urls(500, "new") + current[:2500]                 # 2,500 kept, 500 stale, 500 new
    tenant, code = dry(monkeypatch, current, feed)
    assert changes(tenant) == [] and tenant.live == set(current) | {zs.SEED_URL}
    assert code == 0
    for line in ("Kept: 2500;", "New: 500 (0 already flagged by Zscaler, skipped; 500 would be added);",
                 "Stale: 500;", "Evicted: 0;", "Trust guard: trusted (",
                 "A real run would: add 500, remove 500 (500 stale, 0 retired), read the category back, "
                 "then activate.", "Exit status a real run would have: 0."):
        assert line in caplog.text, line
    assert snapshot(workdir) == {}, "a real run would have recorded the trusted pull"


def test_a_dry_run_looks_up_only_new_urls_and_caches_the_verdicts(monkeypatch, workdir):
    current = urls(300, "old")
    new = urls(150, "new")
    tenant, code = dry(monkeypatch, current, new + current, flagged=set(new[:50]))
    assert sum(n for kind, n in tenant.events if kind == "LOOKUP") == 150
    cache = json.loads((workdir / "state" / "lookup_cache.json").read_text())
    assert set(cache) == set(new) and sum(v["flagged"] for v in cache.values()) == 50


def test_a_dry_run_ends_its_session_when_nothing_is_pending(monkeypatch):
    tenant, code = dry(monkeypatch, urls(10, "old"), urls(10, "old"))
    assert [e[0] for e in tenant.events if e[0] != "LOOKUP"] == ["LOGOUT"]


def test_a_dry_run_does_not_record_the_trusted_pull(monkeypatch, workdir):
    current = urls(1000, "old")
    run(monkeypatch, current, current)                        # a real run: baseline 1,000
    before = snapshot(workdir)
    tenant, code = dry(monkeypatch, current, current[:900] + urls(800, "new"))
    assert snapshot(workdir) == before and run_state.pull_baseline(2500) == 1000


def test_a_dry_run_holding_removals_back_says_why_and_exits_as_a_real_run_would(monkeypatch, caplog, workdir):
    caplog.set_level("INFO")
    current = urls(1000, "old")
    run(monkeypatch, current, current)                        # baseline 1,000
    before = snapshot(workdir)
    tenant, code = dry(monkeypatch, current, urls(100, "new"))
    assert changes(tenant) == [] and code == 1
    assert "Trust guard: not trusted: only 100 indicators against 1000 in the last trusted pull" in caplog.text
    assert "removals held back" in caplog.text
    assert snapshot(workdir) == before, "the smaller-feed clock must not start"


def test_dry_runs_do_not_count_toward_accepting_a_smaller_feed(monkeypatch):
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)                        # baseline 1,000
    run(monkeypatch, current, small)                          # real small pull 1: the clock starts
    for _ in range(3):
        dry(monkeypatch, current, small)
    record = json.loads(run_state.LAST_RUN_FILE.read_text())
    assert record["smaller_pulls"] == 1
    record["smaller_since"] -= 25 * 3600
    record["smaller_last"] -= 1 * 3600
    run_state._write(run_state.LAST_RUN_FILE, record)
    tenant, code = run(monkeypatch, current, small)           # real small pull 2 of the 3 needed
    assert not tenant.removals() and code == 1


def test_a_dry_run_predicts_that_a_persisting_smaller_feed_is_accepted(monkeypatch, caplog, workdir):
    current, small = urls(1000, "old"), urls(100, "new")
    run(monkeypatch, current, current)
    run(monkeypatch, current, small)
    record = json.loads(run_state.LAST_RUN_FILE.read_text())
    record["smaller_since"] -= 25 * 3600
    run_state._write(run_state.LAST_RUN_FILE, record)
    run(monkeypatch, current, small)                          # 2 of 3, a day apart
    before = snapshot(workdir)
    caplog.set_level("INFO")
    tenant, code = dry(monkeypatch, current, small)
    assert changes(tenant) == [] and code == 0
    assert "trusted, accepted as the feed's new size after persisting" in caplog.text
    assert "remove 1000 (1000 stale, 0 retired)" in caplog.text
    assert snapshot(workdir) == before
    tenant, code = run(monkeypatch, current, small)           # the real 3rd pull is accepted
    assert "REMOVE" in tenant.actions() and code == 0


def test_a_dry_run_keeps_the_record_a_real_run_would_drop(monkeypatch, workdir):
    run_state._write(run_state.RUN_STATE_FILE, {"category": "CUSTOM_01", "started": 1})
    before = snapshot(workdir)
    dry(monkeypatch, urls(10, "old"), urls(10, "old"))
    assert snapshot(workdir) == before


def test_a_dry_run_does_not_activate_the_bridges_own_leftovers(monkeypatch, caplog, workdir):
    caplog.set_level("INFO")
    current = urls(100, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:3])     # its first adds landed
    before = snapshot(workdir)
    tenant, code = dry(monkeypatch, current, current[:80] + urls(20, "new"), pending_at_start=True)
    assert tenant.events == [e for e in tenant.events if e[0] == "LOOKUP"], "no write, activation or logout"
    assert "A real run would: activate a previous run's unfinished changes, add 20, remove 20" in caplog.text
    assert code == 0 and snapshot(workdir) == before


def test_a_dry_run_stops_where_a_real_run_would_for_someone_elses_changes(monkeypatch, caplog):
    tenant, code = dry(monkeypatch, urls(100, "old"), urls(100, "new"), pending_at_start=True)
    assert tenant.events == [] and code == 1
    assert "Dry run: a real run would stop here." in caplog.text


def test_a_dry_run_with_activate_pending_changes_says_it_would_activate_them(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ib, "activate_pending_changes", True)
    current = urls(100, "old")
    tenant, code = dry(monkeypatch, current, current[:90] + urls(10, "new"), pending_at_start=True)
    assert changes(tenant) == [] and "activate the pending changes from another session" in caplog.text


def test_a_dry_run_does_not_create_a_missing_category(monkeypatch, caplog, workdir):
    caplog.set_level("INFO")
    tenant, code = dry(monkeypatch, [], urls(5, "new"), exists=False, fake=FakeZia(stored=set()))
    assert changes(tenant) == [] and code == 0
    assert "CrowdStrike: doesn't exist; a real run would create it" in caplog.text
    assert "A real run would: create the category and activate it, add 5, then activate." in caplog.text
    assert run_state.unfinished() is None and snapshot(workdir) == {}


def test_a_dry_run_reports_what_a_full_quota_would_retire(monkeypatch, caplog, rejected_log):
    caplog.set_level("INFO")
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)          # full
    tenant, code = dry(monkeypatch, current, urls(300, "new") + current, fake=fake)
    assert changes(tenant) == []
    assert "Evicted: 300;" in caplog.text
    assert "Full: the 300 oldest kept indicators would be retired to make room and 0 new ones left out" in caplog.text
    assert "add 300, remove 300 (0 stale, 300 retired)" in caplog.text
    assert code == 1, "a real run leaves 300 indicators out: degraded"
    assert "custom URL quota full" not in rejected_log(), "nothing was left out: nothing ran"


def test_a_dry_run_reports_the_quota_budget(monkeypatch, caplog):
    caplog.set_level("INFO")
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=25000, used_elsewhere=22900)   # 99 free
    tenant, code = dry(monkeypatch, current, urls(500, "new") + current[:1000], fake=fake)
    assert "URL quota: 99 more URLs fit; room for 99 new indicators before removing, 1099 after;" in caplog.text
    assert code == 0


def test_a_dry_run_exits_75_while_another_run_holds_the_lock(monkeypatch):
    signed_in = []
    monkeypatch.setattr(ib, "cs_auth", lambda: signed_in.append("falcon"))
    monkeypatch.setattr(ib, "zs_auth", lambda: signed_in.append("zia"))
    held = run_state.RunLock()
    assert held.acquire()
    try:
        with pytest.raises(SystemExit) as exit_info:
            ib.IntelBridge(dry_run=True).start()
    finally:
        held.release()
    assert exit_info.value.code == 75 and signed_in == []


def test_a_dry_run_runs_once_even_in_looping_mode(monkeypatch):
    monkeypatch.setattr(ib, "chron", 0)
    tenant, code = dry(monkeypatch, urls(10, "old"), urls(10, "old"))
    assert code == 0


def test_a_dry_run_that_fails_raises_and_resets_the_switches(monkeypatch):
    def pull(self, falcon, deleted):
        raise RuntimeError("Falcon 403")
    monkeypatch.setattr(ib.IntelBridge, "pull", pull)
    with pytest.raises(RuntimeError, match="Falcon 403"):
        ib.IntelBridge(dry_run=True).start()
    assert not zs.READ_ONLY and not run_state.READ_ONLY


# --- the switches themselves: a write that slipped through would be refused --------------

@responses.activate
def test_read_only_refuses_every_zia_write_before_sending_it():
    responses.add(responses.GET, f"{ZIA}/api/v1/status", json={"status": "PENDING"})   # save_changes reads it first
    writes_before = zs.writes_maybe_applied
    with ib.read_only():
        for call in (lambda: zs.push_indicators("t", "CUSTOM_01", {"urls": ["a.example.com"]}, False),
                     lambda: zs.push_indicators("t", "CUSTOM_01", {"urls": ["a.example.com"]}, True),
                     lambda: zs.create_catagory("t"),
                     lambda: zs.save_changes("t")):
            with pytest.raises(RuntimeError, match="must not change anything in ZIA"):
                call()
    assert all(c.request.method == "GET" for c in responses.calls)
    assert zs.writes_maybe_applied == writes_before, "nothing was sent, so nothing may have applied"


@responses.activate
def test_read_only_still_allows_reads_and_lookups():
    responses.add(responses.GET, f"{ZIA}/api/v1/status", json={"status": "ACTIVE"})
    responses.add(responses.POST, f"{ZIA}/api/v1/urlLookup", json=[{"url": "a.example.com"}])
    with ib.read_only():
        assert zs.get_status("t") == ("ACTIVE", "t")
        zs._send("POST", f"{ZIA}/api/v1/urlLookup", {}, "t", data="[]")


def test_read_only_leaves_state_records_alone_but_gives_the_same_answers(workdir):
    import time
    run_state.record_trusted_pull(1000, 2500)
    t0 = time.time()
    with ib.read_only():
        run_state.mark_started("CUSTOM_01", adds=["a.example.com"])
        run_state.record_trusted_pull(5, 2500)
        assert run_state.smaller_pull_accepted(0, now=t0) is False
        run_state.mark_finished()
    assert run_state.unfinished() is None and run_state.pull_baseline(2500) == 1000
    assert "smaller_since" not in json.loads(run_state.LAST_RUN_FILE.read_text())
    # With a clock already running, a read-only call gives the answer a real run would.
    for n in range(2):
        run_state.smaller_pull_accepted(0, now=t0 + n)
    with ib.read_only():
        assert run_state.smaller_pull_accepted(0, now=t0 + 10) is True
    assert json.loads(run_state.LAST_RUN_FILE.read_text())["smaller_pulls"] == 2
    run_state.mark_started("CUSTOM_01")
    with ib.read_only():
        run_state.mark_finished()
    assert run_state.unfinished() is not None


def test_a_dry_run_with_only_leftovers_to_activate_says_so(monkeypatch, caplog):
    caplog.set_level("INFO")
    current = urls(50, "old")
    run_state.mark_started("CUSTOM_01", adds=current[:2])
    tenant, code = dry(monkeypatch, current, current, pending_at_start=True)
    assert "A real run would: activate a previous run's unfinished changes and change nothing else." in caplog.text
    assert code == 0


def test_a_dry_run_of_an_empty_pull_exits_as_a_degraded_run_would(monkeypatch, caplog):
    caplog.set_level("INFO")
    tenant, code = dry(monkeypatch, urls(50, "old"), [])
    assert changes(tenant) == [] and code == 1
    assert "Trust guard: not trusted: Falcon returned no usable indicators" in caplog.text
    assert "no usable indicators from Falcon" in caplog.text


def test_a_dry_run_in_looping_mode_exits_75_on_a_held_lock(monkeypatch):
    monkeypatch.setattr(ib, "chron", 0)
    held = run_state.RunLock()
    assert held.acquire()
    try:
        with pytest.raises(SystemExit) as exit_info:
            ib.IntelBridge(dry_run=True).start()
    finally:
        held.release()
    assert exit_info.value.code == 75


def test_a_dry_run_in_looping_mode_exits_1_where_a_run_stops_for_pending_changes(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    tenant, code = dry(monkeypatch, urls(100, "old"), urls(100, "old"), pending_at_start=True)
    assert code == 1 and tenant.events == [] and no_sleep == []


# --- review round 1: the dry run against a real run with the same inputs ------------------

ORIGINAL_LOOKUP = ib.look_up_indicators


def go(monkeypatch, current, feed, dry_run, fake=None, exists=True, name="CrowdStrike", after_lookup=None,
       flagged=(), hold=0):
    """One run through start(), real or dry, with the real validate_category and create.

    after_lookup(tenant) runs once the URL lookups are done (someone acting in ZIA meanwhile).
    returns: (tenant, exit code)
    """
    fake = fake if fake is not None else FakeZia(stored=set(current) | {zs.SEED_URL})
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (ids(feed), True))
    there = {"exists": exists}
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, flagged=flagged, hold=hold)
        rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})

        def lite(request):
            return 200, {}, json.dumps([{"id": "CUSTOM_01", "configuredName": name}] if there["exists"] else [])

        def create(request):
            # As in ZIA: the new category holds the seed, which counts against the quota,
            # and is a pending change until activated.
            tenant.events.append(("CREATE", None))
            fake.stored |= set(json.loads(request.body)["urls"])
            there["exists"] = True
            tenant.pending = True
            return 200, {}, json.dumps({"id": "CUSTOM_01", "urls": sorted(fake.stored)})
        rsps.add_callback(responses.GET, LITE, callback=lite)
        rsps.add_callback(responses.POST, CREATE, callback=create)

        def lookup(*args, **kwargs):
            out = ORIGINAL_LOOKUP(*args, **kwargs)
            if after_lookup:
                after_lookup(tenant)
            return out
        monkeypatch.setattr(ib, "look_up_indicators", lookup)
        with pytest.raises(SystemExit) as exit_info:
            ib.IntelBridge(dry_run=dry_run).start()
    return tenant, exit_info.value.code


def kinds(tenant):
    return [e[0] for e in tenant.events]


@pytest.mark.parametrize("plan", ["writes", "no writes"])
def test_a_dry_run_does_not_log_out_onto_changes_that_became_pending_while_it_ran(monkeypatch, plan):
    # Someone (same admin, in the portal) starts editing during the lookups. A real
    # run re-reads /status before its first write and stops without logging out; a
    # logout activates every live session's pending changes.
    current = urls(100, "old")
    feed = current[:90] + urls(10, "new") if plan == "writes" else current + urls(10, "flagged")

    def someone_starts_editing(tenant):
        tenant.pending = True
    flagged = set(urls(10, "flagged"))
    real, real_code = go(monkeypatch, current, feed, dry_run=False, after_lookup=someone_starts_editing,
                         flagged=flagged)
    dry_tenant, dry_code = go(monkeypatch, current, feed, dry_run=True, after_lookup=someone_starts_editing,
                              flagged=flagged)
    assert "LOGOUT" not in kinds(dry_tenant), "a logout would activate someone else's pending changes"
    # With writes planned, a real run stops before the first; with none, it reaches
    # its end, and doesn't log out there either.
    assert "LOGOUT" not in kinds(real)
    assert real_code == (1 if plan == "writes" else 0) and dry_code == real_code


def test_a_dry_run_budgets_a_missing_category_as_the_real_run_will(monkeypatch):
    # The real run creates the category with the seed first; the seed takes a quota slot.
    feed = urls(5, "new")
    real, real_code = go(monkeypatch, [], feed, dry_run=False, exists=False, fake=FakeZia(stored=set(), quota=5))
    assert "CREATE" in kinds(real)
    dry_tenant, dry_code = go(monkeypatch, [], feed, dry_run=True, exists=False, fake=FakeZia(stored=set(), quota=5))
    assert "CREATE" not in kinds(dry_tenant)
    assert dry_code == real_code == 1


def test_a_dry_run_says_the_seed_comes_back_only_when_a_real_run_would_restore_it(monkeypatch, caplog):
    caplog.set_level("INFO")
    current = urls(10, "old")
    tenant, code = run(monkeypatch, current, current, has_seed=False)      # nothing stale: no removal
    assert tenant.actions() == [] and zs.SEED_URL not in tenant.fake.stored
    caplog.clear()
    dry(monkeypatch, current, current, has_seed=False)
    assert "its seed URL is missing" in caplog.text and "would be restored" not in caplog.text
    caplog.clear()
    dry(monkeypatch, current, current[:5], has_seed=False)                  # stale: a removal restores it first
    assert "its seed URL is missing and would be restored before removing" in caplog.text


def test_a_dry_run_writes_nothing_to_the_rejected_log(monkeypatch, rejected_log):
    current, new = urls(10, "old"), urls(10, "new")
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new + current, 3))
    dry(monkeypatch, current, new + current, flagged=set(new[:3]))
    assert rejected_log() == ""


def test_a_dry_run_stops_where_a_real_run_would_on_a_creation_record_whose_category_is_missing(monkeypatch):
    # A record of creating the category, which doesn't exist, while changes are
    # pending: the create never applied, so what is pending is someone else's.
    run_state.mark_started(None)
    tenant, code = dry(monkeypatch, [], urls(5, "new"), exists=False, fake=FakeZia(stored=set()),
                       pending_at_start=True)
    assert code == 1 and tenant.events == []


def test_a_dry_run_must_run_read_only(monkeypatch):
    bridge = ib.IntelBridge(dry_run=True)
    with pytest.raises(RuntimeError, match="read_only"):
        bridge._etl_cycle(object(), "t", False, 1)


def test_a_category_made_for_the_bridge_works_on_every_run_once_it_holds_the_seed(monkeypatch):
    monkeypatch.setattr(zs, "zs_url_category", "Falcon Intel")
    fake = FakeZia(stored={zs.SEED_URL})                     # the admin added the seed, as the message says
    for feed in (urls(10, "new"), urls(5, "newer") + urls(10, "new")):
        _, code = go(monkeypatch, [], feed, dry_run=False, fake=fake, name="Falcon Intel")
        assert code == 0
    assert fake.stored == set(urls(5, "newer") + urls(10, "new")) | {zs.SEED_URL}
