"""End-to-end: update() and etl_loop() against a stateful fake ZIA.

The property that matters: whatever goes wrong, the category that gets activated
never holds less protection than the data justifies.
"""
import json

import pytest
import responses

import intelbridge as ib
import zscaler.zscaler as zs
from conftest import ZIA
from fake_zia import FakeZia

PUT = f"{ZIA}/api/v1/urlCategories/CUSTOM_01"
AUTH = f"{ZIA}/api/v1/authenticatedSession"
STATUS = f"{ZIA}/api/v1/status"
ACTIVATE = f"{ZIA}/api/v1/status/activate"


def urls(n, tag):
    return [f"{tag}{i}.example.com/x" for i in range(n)]


class Tenant:
    """FakeZia for PUTs, plus /status, activate and logout, recording the order of events."""

    def __init__(self, rsps, fake, before_put=None):
        self.fake, self.events = fake, []
        self.live = set(fake.stored)  # what an activation makes live

        def put(request):
            action = "REMOVE" if "REMOVE_FROM_LIST" in request.url else "ADD"
            self.events.append((action, request.headers.get("cookie")))
            early = before_put(request) if before_put else None
            return early or fake(request)

        def activate(request):
            self.events.append(("ACTIVATE", request.headers.get("cookie")))
            self.live = set(fake.stored)
            return 200, {}, json.dumps({"status": "ACTIVE"})

        rsps.add_callback(responses.PUT, PUT, callback=put)
        rsps.add(responses.GET, STATUS, json={"status": "PENDING"})
        rsps.add_callback(responses.POST, ACTIVATE, callback=activate)
        rsps.add(responses.DELETE, AUTH, status=200)

    def actions(self):
        return [e[0] for e in self.events]


def run_update(previous, new, fake=None, token="live"):
    fake = fake or FakeZia(stored=set(previous) | {zs.SEED_URL})
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake)
        added, removed, degraded = ib.IntelBridge().update(token, {"urls": previous}, "CUSTOM_01",
                                                          {"urls": new}, False)
    return tenant, added, removed, degraded


def test_replaces_previous_indicators_then_activates_once():
    old, new = urls(3000, "old"), urls(2000, "old") + urls(1500, "new")
    tenant, added, removed, degraded = run_update(old, new)
    assert tenant.actions() == ["REMOVE", "ADD", "ACTIVATE"]
    assert tenant.live == set(new) | {zs.SEED_URL}
    assert degraded == []


def test_no_new_indicators_changes_nothing_and_activates_nothing():
    old = urls(3000, "old")
    tenant, added, removed, degraded = run_update(old, [])
    assert tenant.events == []
    assert degraded == ["no indicators to push"]


def test_a_much_smaller_new_set_is_added_without_removing():
    old, new = urls(4000, "old"), urls(100, "new")
    tenant, _, removed, degraded = run_update(old, new)
    assert "REMOVE" not in tenant.actions()
    assert tenant.live >= set(old) | set(new)
    assert removed is None and any("much smaller" in d for d in degraded)


def test_unisolated_set_aside_after_removal_restores_the_previous_indicators(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 2)
    old = urls(6000, "old")
    new = urls(5990, "new") + [f"e{i}.example.com/&amp;" for i in range(10)]
    tenant, added, removed, degraded = run_update(old, new)
    assert added["unisolated"] > 0
    assert tenant.actions()[-1] == "ACTIVATE"
    assert tenant.live >= set(old), "the activated category lost previous indicators"
    assert any("without finding the offending URL" in d for d in degraded)


def test_quota_full_is_degraded_and_keeps_what_fits():
    old = urls(2000, "old")
    fake = FakeZia(stored=set(old) | {zs.SEED_URL}, quota=25000, used_elsewhere=22000)
    tenant, added, removed, degraded = run_update(old, urls(5000, "new"), fake=fake)
    # Removals free quota at once (measured live), so after removing 2,000 the new set partly fits.
    assert added["pushed"] == 2999 and added["quota_skipped"] == 2001
    assert any("quota full" in d for d in degraded)


def test_a_session_ending_mid_remove_carries_the_new_token_to_add_and_activate():
    old, new = urls(6000, "old"), urls(6000, "new")
    fake = FakeZia(stored=set(old) | {zs.SEED_URL})
    expired = []

    def expire_first_put(request):
        if not expired:
            expired.append(True)
            return 401, {}, "SESSION_NOT_VALID"
        return None

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake, before_put=expire_first_put)
        rsps.add(responses.POST, AUTH, json={}, headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"})
        ib.IntelBridge().update("old-token", {"urls": old}, "CUSTOM_01", {"urls": new}, False)
        sign_ins = [c for c in rsps.calls if c.request.method == "POST" and c.request.url == AUTH]
    assert tenant.events[0] == ("REMOVE", "JSESSIONID=old-token")
    later = tenant.events[1:]
    assert [a for a, _ in later].count("ACTIVATE") == 1
    assert all(c == "JSESSIONID=fresh" for _, c in later)
    assert len(sign_ins) == 1
    assert tenant.live == set(new) | {zs.SEED_URL}


def test_seed_is_never_treated_as_content_wherever_it_appears():
    assert zs._without_seed(["a.example.com", zs.SEED_URL, "b.example.com"]) == ["a.example.com", "b.example.com"]


@pytest.mark.parametrize("degraded, code", [([], 0), (["quota full"], 1)])
def test_a_degraded_run_exits_non_zero(monkeypatch, degraded, code):
    monkeypatch.setattr(ib, "chron", 1)
    monkeypatch.setattr(ib, "validate_category", lambda token: ({"id": "CUSTOM_01", "content": {"urls": []}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: [])
    monkeypatch.setattr(ib.IntelBridge, "prepare", lambda self, token, indicators: ({"urls": ["a.example.com"]}, 0, token))
    monkeypatch.setattr(ib.IntelBridge, "update",
                        lambda self, *a: ({"pushed": 1, "rejected": 0, "quota_skipped": 0}, None, degraded))
    with pytest.raises(SystemExit) as exit_info:
        ib.IntelBridge().etl_loop(None, "live", False, 1)
    assert exit_info.value.code == code


def test_etl_loop_hands_the_token_from_lookup_to_update(monkeypatch):
    monkeypatch.setattr(ib, "chron", 1)
    seen = {}
    monkeypatch.setattr(ib, "validate_category", lambda token: ({"id": "CUSTOM_01", "content": {"urls": []}}, "after-validate"))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: ["url_a.example.com"])
    monkeypatch.setattr(ib.IntelBridge, "prepare",
                        lambda self, token, indicators: (seen.setdefault("prepare", token), ({"urls": ["a.example.com"]}, 0, "after-lookup"))[1])

    def update(self, token, *rest):
        seen["update"] = token
        return {"pushed": 1, "rejected": 0, "quota_skipped": 0}, None, []
    monkeypatch.setattr(ib.IntelBridge, "update", update)
    with pytest.raises(SystemExit):
        ib.IntelBridge().etl_loop(None, "initial", False, 1)
    assert seen == {"prepare": "after-validate", "update": "after-lookup"}


@responses.activate
def test_validate_category_excludes_the_seed_wherever_zia_lists_it():
    responses.add(responses.GET, f"{ZIA}/api/v1/urlCategories?customOnly=true",
                  json=[{"id": "CUSTOM_01", "configuredName": "CrowdStrike", "dbCategorizedUrls": [],
                         "urls": ["first.example.com", zs.SEED_URL, "third.example.com"]}])
    category, _ = zs.validate_category("live")
    assert category["content"]["urls"] == ["first.example.com", "third.example.com"]


def test_a_missing_seed_is_restored_before_anything_is_removed():
    old, new = urls(10, "old"), urls(10, "old")[:6] + urls(4, "new")
    fake = FakeZia(stored=set(old))  # no seed: removing every URL would empty the category
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        tenant = Tenant(rsps, fake)
        ib.IntelBridge().update("live", {"urls": old, "has_seed": False}, "CUSTOM_01", {"urls": new}, False)
    assert tenant.actions() == ["ADD", "REMOVE", "ADD", "ACTIVATE"]
    assert tenant.live == set(new) | {zs.SEED_URL}


@responses.activate
def test_validate_category_reports_whether_the_seed_is_present():
    responses.add(responses.GET, f"{ZIA}/api/v1/urlCategories?customOnly=true",
                  json=[{"id": "CUSTOM_01", "configuredName": "CrowdStrike", "dbCategorizedUrls": [],
                         "urls": ["first.example.com"]}])
    category, _ = zs.validate_category("live")
    assert category["content"]["has_seed"] is False
