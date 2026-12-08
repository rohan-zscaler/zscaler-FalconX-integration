"""Stale entries that REMOVE_FROM_LIST refuses, removed with one full-replace PUT.

REMOVE validates like ADD, so entries an older version stored in forms ZIA now
refuses (HTML entities, backslashes, schemes) can't be removed that way. A PUT
without an action replaces the category's list. The fallback keeps every PR 1
rule:
- only after a trusted pull, and only for refused stale entries;
- never a kept or new URL, and never the seed;
- the category is read back before activating;
- only for categories of up to MAX_REPLACE_URLS URLs (the largest PUT seen live);
- sent once: no retries, which would resend an old snapshot, and no new session.
"""
import json
import logging

import pytest
import requests

import intelbridge as ib
import zscaler.zscaler as zs
from fake_zia import FakeZia
from test_update import ids, run, urls

LEGACY = ["http://legacy.example.com/a",        # a scheme: 400 "Invalid urls [...]" names it
          "entity.example.com/a&amp;b",         # an entity: 400 "HTML content" names nothing
          "slash.example.com\\x"]               # a backslash: named


def category(n_old=100, legacy=LEGACY, **fake_args):
    current = urls(n_old, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, legacy=legacy, **fake_args)
    return current, fake


def replaces(tenant):
    return [a for a in tenant.actions() if a == "REPLACE"]


def phases(tenant):
    """The run's writes, with repeats collapsed (a refused REMOVE is split into several PUTs)."""
    out = []
    for a in tenant.actions():
        if not out or out[-1] != a:
            out.append(a)
    return out


def test_refused_stale_entries_are_removed_by_one_full_replace(monkeypatch, caplog, rejected_log):
    caplog.set_level(logging.INFO)
    current, fake = category()
    feed = urls(10, "new") + current[:90]                   # 90 kept, 10 stale + 3 legacy, 10 new
    tenant, code = run(monkeypatch, current + LEGACY, feed, fake=fake)
    assert phases(tenant) == ["ADD", "REMOVE", "REPLACE", "ACTIVATE"] and len(replaces(tenant)) == 1
    assert tenant.live == set(feed) | {zs.SEED_URL}, "kept, new and the seed stay; stale and legacy go"
    assert not (tenant.removed_ever & (set(feed) | {zs.SEED_URL}))
    assert code == 0
    assert "Removed: 13 of 13 (13 stale); 3 by replacing the category's URL list;" in caplog.text
    assert "could not be removed and stay in the category" not in caplog.text
    assert "removed by replacing the category's URL list" in rejected_log()


def test_the_replace_sends_the_categorys_other_fields_back_as_they_were(monkeypatch):
    fields = {"configuredName": "CrowdStrike", "customCategory": True, "superCategory": "USER_DEFINED",
              "description": "Falcon indicators", "keywords": ["evilcorp"], "dbCategorizedUrls": ["db.example.com"],
              "ipRanges": ["203.0.113.0/24"], "scopes": [{"Type": "ORGANIZATION"}]}
    current, fake = category(fields=fields)
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake)
    assert replaces(tenant) == ["REPLACE"] and fake.fields == fields


def test_only_refused_entries_are_dropped_from_a_fresh_read(monkeypatch):
    # Something added after the run read the category stays too: the replace is
    # built from the category as it is just before it, minus the refused entries.
    current, fake = category()
    late = "late.example.com/x"

    def add_late(request):
        if "REMOVE_FROM_LIST" in request.url:
            fake.stored.add(late)
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=add_late)
    assert late in fake.stored and not (set(LEGACY) & fake.stored)


@pytest.mark.parametrize("complete, feed", [(False, "same"), (True, "much smaller"), (True, "empty")])
def test_nothing_is_replaced_without_a_trusted_pull(monkeypatch, complete, feed):
    current, fake = category()
    feed = {"same": current, "much smaller": current[:10], "empty": []}[feed]
    tenant, code = run(monkeypatch, current + LEGACY, feed, fake=fake, complete=complete)
    assert not tenant.removals() and replaces(tenant) == []
    assert set(LEGACY) <= fake.stored


def test_nothing_is_replaced_while_removed_indicators_are_being_added_back(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current, fake = category(n_old=3000, quota=3004)        # 0 free: remove first
    new = urls(2990, "new") + [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new, 0))
    tenant, code = run(monkeypatch, current + LEGACY, [], fake=fake)
    assert phases(tenant)[:2] == ["REMOVE", "ADD"] and replaces(tenant) == []
    assert code == 1


def test_a_category_over_the_cap_keeps_its_refused_entries_and_says_why(monkeypatch, caplog):
    monkeypatch.setattr(zs, "MAX_REPLACE_URLS", 50)
    current, fake = category()
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake)
    assert replaces(tenant) == [] and set(LEGACY) <= fake.stored
    assert "more than the 50 a full replace is used for" in caplog.text
    assert "3 indicators could not be removed and stay in the category" in caplog.text
    assert code == 0, "as before: refused removals alone don't make a run degraded"


def test_a_category_at_the_cap_is_replaced(monkeypatch):
    monkeypatch.setattr(zs, "MAX_REPLACE_URLS", 101)        # 100 + the seed after the replace
    current, fake = category()
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake)
    assert replaces(tenant) == ["REPLACE"] and not (set(LEGACY) & fake.stored)


def test_no_replace_is_sent_for_a_category_without_the_seed():
    # A run restores a missing seed before it removes anything, so only a seed lost
    # meanwhile reaches replace_without (test_a_seed_missing_at_replace_time_...).
    import responses
    category_url = f"{zs.zs_hostname}/api/v1/urlCategories/CUSTOM_01"
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(responses.GET, category_url, json={"id": "CUSTOM_01", "urls": ["a.example.com"] + LEGACY})
        result = zs.replace_without("t", "CUSTOM_01", LEGACY)
        assert [c.request.method for c in rsps.calls] == ["GET"]
    assert result == {"taken": [], "why": "the category's seed URL is missing", "before": None}


def test_a_seed_missing_at_replace_time_stops_the_replace(monkeypatch, caplog):
    current, fake = category()

    def lose_the_seed(request):
        if "REMOVE_FROM_LIST" in request.url:
            fake.stored.discard(zs.SEED_URL)                  # someone took it out meanwhile
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=lose_the_seed)
    assert replaces(tenant) == [] and "seed URL is missing" in caplog.text


@pytest.mark.parametrize("reply", [(400, {}, '{"message": "Invalid urls [old1.example.com/x]"}'),
                                   (413, {}, "Request Entity Too Large")])
def test_a_refused_replace_changes_nothing_and_the_run_goes_on(monkeypatch, caplog, reply):
    current, fake = category()
    feed = urls(5, "new") + current

    def refuse_replace(request):
        return reply if "action=" not in request.url else None
    tenant, code = run(monkeypatch, current + LEGACY, feed, fake=fake, before_put=refuse_replace)
    assert set(LEGACY) <= fake.stored and set(feed) <= tenant.live
    assert tenant.actions()[-1] == "ACTIVATE" and code == 0
    assert f"Could not replace the category's URL list to remove the stale entries ZIA refused to remove: " \
           f"ZIA answered HTTP {reply[0]}" in caplog.text


def test_a_replace_whose_reply_is_lost_is_still_activated_and_checked(monkeypatch):
    # Only refused entries are stale and nothing is new: the replace is the run's
    # only change. If it applied but its reply was lost, it must still be
    # activated, or it would stay pending with no record to recognize it by.
    current, fake = category()

    def applied_then_lost(request):
        if "action=" not in request.url:
            fake(request)
            raise requests.exceptions.ReadTimeout("read timed out")
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=applied_then_lost)
    assert tenant.actions()[-1] == "ACTIVATE" and not tenant.pending
    assert tenant.live == set(current) | {zs.SEED_URL}


def test_a_replace_that_takes_more_than_it_should_is_caught_by_the_read_back(monkeypatch, caplog):
    # A ZIA whose replace also dropped a kept URL (never seen): the read-back adds it again.
    current, fake = category()

    def greedy(request):
        if "action=" not in request.url:
            result = fake(request)
            fake.stored -= {current[0], zs.SEED_URL}
            return result
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=greedy)
    assert {current[0], zs.SEED_URL} <= tenant.live
    assert code == 1 and "missing after the removal" in caplog.text


def test_after_a_replace_the_next_run_changes_nothing(monkeypatch):
    current, fake = category()
    run(monkeypatch, current + LEGACY, current, fake=fake)
    tenant, code = run(monkeypatch, current, current, fake=fake)
    assert tenant.actions() == [] and code == 0


def test_refused_removals_of_kept_urls_retired_for_room_are_not_replaced_away(monkeypatch):
    # Only stale entries are dropped: a retired (evicted) URL that REMOVE refused is
    # still a feed indicator.
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, quota=2001)          # full
    feed = urls(300, "new") + current
    retired = current[-300:]

    def refuse_retiring(request):
        if "REMOVE_FROM_LIST" in request.url:
            body = json.loads(request.body)["urls"]
            if set(body) & set(retired):
                return 400, {}, json.dumps({"message": f"Invalid urls [{', '.join(body)}]"})
        return None
    tenant, code = run(monkeypatch, current, feed, fake=fake, before_put=refuse_retiring)
    assert replaces(tenant) == [] and set(retired) <= fake.stored


def test_a_dry_run_never_replaces(monkeypatch):
    from test_dry_run import dry
    current, fake = category()
    tenant, code = dry(monkeypatch, current + LEGACY, current, fake=fake)
    assert tenant.actions() == [] and set(LEGACY) <= fake.stored


def test_a_lost_reply_still_gets_the_read_back(monkeypatch):
    # Applied, reply lost, and the replace took a kept URL with it: nothing but
    # the read-back can notice.
    current, fake = category()

    def greedy_then_lost(request):
        if "action=" not in request.url:
            fake(request)
            fake.stored.discard(current[0])
            raise requests.exceptions.ReadTimeout("read timed out")
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=greedy_then_lost)
    assert current[0] in tenant.live and tenant.actions()[-1] == "ACTIVATE"


def test_a_replace_that_zia_ignores_is_reported_not_counted(monkeypatch, caplog):
    current, fake = category()

    def ignored(request):
        if "action=" not in request.url:
            return 200, {}, json.dumps(fake.category())       # accepted, nothing changed
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=ignored)
    assert set(LEGACY) <= fake.stored
    assert "3 of them were still in the category afterwards" in caplog.text
    assert "3 indicators could not be removed and stay in the category" in caplog.text


@pytest.mark.parametrize("drop, sent", [
    ([zs.SEED_URL, "x.example.com"], [zs.SEED_URL, "a.example.com"]),   # the seed is never dropped
    (["absent.example.com"], None),                                    # nothing to take out: nothing sent
])
def test_replace_without_never_drops_the_seed_and_sends_nothing_needless(drop, sent):
    import responses
    category_url = f"{zs.zs_hostname}/api/v1/urlCategories/CUSTOM_01"
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(responses.GET, category_url, json={"id": "CUSTOM_01", "urls": [zs.SEED_URL, "a.example.com",
                                                                               "x.example.com"]})
        rsps.add(responses.PUT, category_url, json={"id": "CUSTOM_01", "urls": [zs.SEED_URL, "a.example.com"]})
        result = zs.replace_without("t", "CUSTOM_01", drop)
        taken, why = result["taken"], result["why"]
        puts = [json.loads(c.request.body) for c in rsps.calls if c.request.method == "PUT"]
    if sent is None:
        assert puts == [] and taken == [] and why is None
    else:
        assert [p["urls"] for p in puts] == [sent] and taken == ["x.example.com"]
        assert "action" not in puts[0] and all("action=" not in c.request.url for c in rsps.calls)


# --- review round 1 -------------------------------------------------------------------------

FIELDS = {"configuredName": "CrowdStrike", "customCategory": True, "superCategory": "USER_DEFINED",
          "keywords": ["evilcorp"], "ipRanges": ["IP-1/24"], "dbCategorizedUrls": ["db.example.com"]}


@pytest.mark.parametrize("refusal", [
    (429, {"Retry-After": "1"}, '{"message": "Rate Limit (1/SECOND) exceeded"}'),   # another writer, this admin
    (409, {}, '{"message": "conflict"}'),
    (503, {}, "Service Unavailable"),
    (401, {}, "SESSION_NOT_VALID"),
])
def test_the_replace_is_sent_once_and_never_resends_its_snapshot(monkeypatch, caplog, refusal):
    # The body is the category as read just before. Sent again after a wait, it
    # would revert whatever was written meanwhile (ZIA has no optimistic locking that
    # was seen to stop it), including fields ADD and REMOVE never touch.
    current, fake = category(fields=FIELDS)
    attempts = []

    def edit_then_refuse(request):
        if "action=" in request.url:
            return None
        attempts.append(1)
        fake.fields["keywords"] = ["evilcorp", "added-by-soc"]
        return refusal
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=edit_then_refuse)
    assert len(attempts) == 1, "the replace was sent again"
    assert fake.fields["keywords"] == ["evilcorp", "added-by-soc"] and set(LEGACY) <= fake.stored
    assert tenant.sign_ins == [], "the replace must not open a new session"
    if refusal[0] >= 500:
        # It may have applied: activated, and read back, which sees the other edit.
        assert tenant.actions()[-1] == "ACTIVATE" and code == 1
        assert "these fields of the category differ from what was read just before it: keywords" in caplog.text
    else:
        # Refused: nothing changed (the removal refused every stale entry), so nothing is activated.
        assert "ACTIVATE" not in tenant.actions() and code == 0


def test_the_replace_can_take_no_url_added_back_into_retired_room(monkeypatch):
    # The quota is full: retired room that ZIA's refusals left unused goes back to
    # retired URLs. The replace runs before that, so it can't take them.
    current = urls(2000, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, legacy=LEGACY, quota=2004)        # full
    new = urls(290, "new") + [f"bad{i}.example.com/a\\b" for i in range(10)]             # 10 refused by ZIA
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (new + current, 0))
    order, refilled = [], []

    def watch(request):
        body = json.loads(request.body)["urls"]
        if "action=" not in request.url:
            order.append("REPLACE")
        elif "ADD_TO_LIST" in request.url and set(body) <= set(current):
            order.append("REFILL")
            refilled.extend(body)
        return None
    tenant, code = run(monkeypatch, current + LEGACY, [], fake=fake, before_put=watch)
    assert order == ["REPLACE", "REFILL"] and set(refilled) <= tenant.live
    assert not (set(LEGACY) & tenant.live)


def test_a_replace_that_loses_other_fields_is_reported(monkeypatch, caplog):
    current, fake = category(fields=FIELDS)

    def resets_fields(request):
        if "action=" not in request.url:
            result = fake(request)
            fake.fields.pop("keywords"), fake.fields.pop("dbCategorizedUrls")
            return result
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=resets_fields)
    assert code == 1
    assert "the category's other fields differ after the full replace: dbCategorizedUrls, keywords" in caplog.text


def test_other_fields_in_another_order_are_not_reported_as_changed():
    before = {"keywords": ["a", "b"], "scopes": [{"Type": "ORGANIZATION"}], "lastUpdated": 1, "description": "d"}
    after = {"keywords": ["b", "a"], "scopes": [{"Type": "ORGANIZATION"}], "lastUpdated": 2, "description": "d"}
    assert zs.fields_changed(before, after) == []
    assert zs.fields_changed(before, {**after, "description": ""}) == ["description"]


def test_a_replace_that_applied_with_its_reply_lost_is_counted_from_the_read_back(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    current, fake = category()

    def applied_then_lost(request):
        if "action=" not in request.url:
            fake(request)
            raise requests.exceptions.ReadTimeout("read timed out")
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=applied_then_lost)
    assert not (set(LEGACY) & tenant.live)
    assert "could not be removed and stay in the category" not in caplog.text
    assert "Removed: 3 of 3 (3 stale); 3 by replacing the category's URL list;" in caplog.text


def test_a_timed_out_replace_is_sent_once_with_the_default_retry_settings(monkeypatch, no_sleep):
    from util.util import HttpSettings
    monkeypatch.setattr(zs, "http_settings", HttpSettings())          # 120 s, 5 retries, 30 s backoff
    current, fake = category()

    def applied_then_lost(request):
        if "action=" not in request.url:
            fake(request)
            raise requests.exceptions.ReadTimeout("read timed out")
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=applied_then_lost)
    assert len(replaces(tenant)) == 1 and not [s for s in no_sleep if s >= 30]
    assert tenant.actions()[-1] == "ACTIVATE"


@pytest.mark.parametrize("reply", [json.dumps({"id": "CUSTOM_01", "configuredName": "CrowdStrike"}), ""])
def test_a_2xx_without_the_url_list_is_not_counted_as_a_removal(monkeypatch, caplog, reply):
    caplog.set_level(logging.INFO)
    current, fake = category()

    def not_applied(request):
        if "action=" not in request.url:
            return 200, {}, reply
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=not_applied)
    assert set(LEGACY) <= fake.stored
    assert "without the category's URL list" in caplog.text
    assert "3 indicators could not be removed and stay in the category" in caplog.text
    assert "by replacing the category's URL list" not in caplog.text.split("Finished loop")[-1]


def test_a_2xx_without_the_url_list_is_not_counted_even_without_a_read_back(monkeypatch, caplog):
    # The read-back fails, so only the reply can say what the replace took.
    current, fake = category()

    def read_fails(token, category_id):
        raise requests.exceptions.ReadTimeout("read timed out")
    monkeypatch.setattr(zs, "read_category_object", read_fails)

    def no_urls(request):
        if "action=" not in request.url:
            return 200, {}, json.dumps({"id": "CUSTOM_01"})
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=no_urls)
    assert set(LEGACY) <= fake.stored and code == 1          # the read-back failed: degraded
    assert "3 indicators could not be removed and stay in the category" in caplog.text


def test_the_tenant_fake_records_what_a_lost_reply_replace_took(monkeypatch):
    current, fake = category()

    def greedy_then_lost(request):
        if "action=" not in request.url:
            fake(request)
            fake.stored.discard(current[0])                      # a kept URL taken too
            raise requests.exceptions.ReadTimeout("read timed out")
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=greedy_then_lost)
    assert current[0] in tenant.removed_ever and set(LEGACY) <= tenant.removed_ever
    assert current[0] in tenant.live, "the read-back put it back before activating"


def test_one_over_the_cap_is_not_replaced(monkeypatch):
    monkeypatch.setattr(zs, "MAX_REPLACE_URLS", 100)        # 100 + the seed = 101 afterwards
    current, fake = category()
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake)
    assert replaces(tenant) == [] and set(LEGACY) <= fake.stored


def test_no_replace_when_new_indicators_were_set_aside_whole_even_with_nothing_removed(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    current = urls(10, "old")
    fake = FakeZia(stored=set(current) | {zs.SEED_URL}, legacy=LEGACY, quota=10 + 1 + 3)   # 0 free
    new = [f"e{i}.example.com/a&#x26;b" for i in range(10)]
    monkeypatch.setattr(ib, "prepare_indicators", lambda indicators: (current + new, 0))
    tenant, code = run(monkeypatch, current + LEGACY, [], fake=fake)
    assert replaces(tenant) == []


def test_the_cap_is_the_largest_put_seen_live():
    assert zs.MAX_REPLACE_URLS == 10000


def test_a_replace_that_fails_unexpectedly_does_not_stop_the_run(monkeypatch, caplog):
    current, fake = category()

    def broken(token, category_id, drop):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(ib, "replace_without", broken)
    tenant, code = run(monkeypatch, current + LEGACY, current + urls(5, "new"), fake=fake)
    assert set(urls(5, "new")) <= tenant.live and tenant.actions()[-1] == "ACTIVATE" and code == 0
    assert "Could not replace the category's URL list" in caplog.text and "RuntimeError: unexpected" in caplog.text


def test_the_replaces_read_is_sent_once_too(monkeypatch):
    # The read before the replace is answered 401 (the session ended): the replace
    # opens no new session, and isn't sent.
    import responses
    current, fake = category()
    real_add_callback = responses.RequestsMock.add_callback

    def add_callback(self, method, url, callback, **kw):
        if method == responses.GET and url.endswith("/urlCategories/CUSTOM_01"):
            callback = lambda request: (401, {}, "SESSION_NOT_VALID")
        return real_add_callback(self, method, url, callback, **kw)
    monkeypatch.setattr(responses.RequestsMock, "add_callback", add_callback)
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake)
    assert replaces(tenant) == [] and tenant.sign_ins == [] and set(LEGACY) <= fake.stored


def test_a_refused_replace_counts_nothing_whatever_its_body_says(monkeypatch, caplog):
    # A non-2xx proves nothing changed, even with a body that looks like a category.
    current, fake = category()

    def refused_with_a_category_body(request):
        if "action=" not in request.url:
            return 400, {}, json.dumps({"id": "CUSTOM_01", "urls": current, "message": "Request body is invalid."})
        return None
    tenant, code = run(monkeypatch, current + LEGACY, current, fake=fake, before_put=refused_with_a_category_body)
    assert set(LEGACY) <= fake.stored and "ACTIVATE" not in tenant.actions()
    assert "ZIA answered HTTP 400 Request body is invalid." in caplog.text
    assert "3 indicators could not be removed and stay in the category" in caplog.text
