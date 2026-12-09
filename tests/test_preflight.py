"""--preflight: every check a run depends on, with nothing written anywhere.

Each check is logged as PASS, WARN, FAIL or SKIP; the exit status is 1 if any
check failed, 75 if another run holds the lock, else 0. Nothing may be written
to ZIA, and a refused check must not open another ZIA session.
"""
import json

import pytest
import responses

import intelbridge as ib
import zscaler.zscaler as zs
from conftest import ZIA
from zscaler import run_state

API = f"{ZIA}/api/v1"
ADMIN = {"id": 7, "loginName": "API-Admin@example.com", "role": {"id": 3, "name": "Bridge"}, "isAuditor": False}
ROLE = {"id": 3, "name": "Bridge", "policyAccess": "READ_WRITE", "isAuditor": False}


class Falcon:
    def __init__(self, status=200, total=1914538, errors=()):
        self.status, self.total, self.errors, self.calls = status, total, list(errors), []

    def command(self, action, parameters=None, **kwargs):
        self.calls.append((action, parameters))
        return {"status_code": self.status, "headers": {},
                "body": {"meta": {"pagination": {"total": self.total}}, "resources": ["url_x"][:self.status == 200],
                         "errors": self.errors}}


def preflight(monkeypatch, falcon=None, status="ACTIVE", lite=None, category_urls=("a.example.com", zs.SEED_URL),
              quota=(200, {"remainingUrlsQuota": 24000}), lookup=200, admins=(200, [ADMIN]),
              roles=(200, [ROLE]), sign_in=200, api=API, mock_sign_in=None):
    """One --preflight against mocked APIs.

    api is the ZIA API base the mocks answer at; mock_sign_in(rsps), if given,
    mocks the sign-in instead of a legacy session.
    returns: (exit status, every ZIA request made)
    """
    falcon = falcon or Falcon()
    monkeypatch.setattr(ib, "cs_auth", lambda: falcon)
    lite = [{"id": "CUSTOM_01", "configuredName": "CrowdStrike"}] if lite is None else lite
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        if mock_sign_in:
            mock_sign_in(rsps)
        else:
            rsps.add(responses.POST, f"{api}/authenticatedSession", status=sign_in, json={},
                     headers={"Set-Cookie": "JSESSIONID=fresh; Path=/"} if sign_in == 200 else {})
        rsps.add(responses.DELETE, f"{api}/authenticatedSession", json={})
        rsps.add(responses.GET, f"{api}/status", json={"status": status})
        rsps.add(responses.GET, f"{api}/urlCategories/lite", json=lite)
        rsps.add(responses.GET, f"{api}/urlCategories/CUSTOM_01", json={"id": "CUSTOM_01", "urls": list(category_urls)})
        rsps.add(responses.GET, f"{api}/urlCategories/urlQuota", status=quota[0], json=quota[1])
        rsps.add(responses.POST, f"{api}/urlLookup", status=lookup, json=[{"url": zs.SEED_URL}])
        rsps.add(responses.GET, f"{api}/adminUsers", status=admins[0], json=admins[1])
        rsps.add(responses.GET, f"{api}/adminRoles/lite", status=roles[0], json=roles[1])
        code = ib.IntelBridge().preflight()
        calls = [(c.request.method, c.request.url.split("/api/v1")[1].split("?")[0]) for c in rsps.calls
                 if "/api/v1" in c.request.url]
    assert not zs.READ_ONLY and not run_state.READ_ONLY
    return code, calls


def writes(calls):
    """Requests other than reads, lookups and signing in and out."""
    return [c for c in calls if c[0] != "GET" and c[1] not in ("/urlLookup", "/authenticatedSession")]


def test_a_healthy_setup_passes_everything_and_writes_nothing(monkeypatch, caplog, workdir):
    caplog.set_level("INFO")
    code, calls = preflight(monkeypatch)
    assert code == 0 and writes(calls) == []
    for line in ("PASS state/: writable", "PASS Falcon API: the API client may read indicators; 1914538",
                 "PASS ZIA sign-in: ****@example.com", "PASS ZIA /status: ACTIVE",
                 "PASS category: CrowdStrike (CUSTOM_01), 1 entries", "PASS URL quota: 24000 more URLs fit",
                 "PASS URL lookup: POST /urlLookup answered HTTP 200",
                 "PASS ZIA admin role: Bridge, policy access READ_WRITE",
                 "Preflight: 10 passed, 0 warnings, 0 failed, 0 not checked."):
        assert line in caplog.text, line
    assert calls[-1] == ("DELETE", "/authenticatedSession"), "it signs out when nothing is pending"
    assert "api-admin" not in caplog.text.lower()
    assert sorted(p.name for p in (workdir / "state").iterdir()) == ["lock"], "state/ holds only the lock"


def test_the_admin_is_found_without_sending_its_name(monkeypatch):
    seen = []
    real = zs._send_once

    def spy(method, path, token, **kw):
        seen.append(path)
        return real(method, path, token, **kw)
    monkeypatch.setattr(zs, "_send_once", spy)
    preflight(monkeypatch)
    assert not any("admin" in p.lower() and "example.com" in p.lower() for p in seen)


def test_a_falcon_client_that_is_refused_fails_and_says_which_scope_it_needs(monkeypatch, caplog):
    falcon = Falcon(status=403, errors=[{"code": 403, "message": "access denied, authorization failed"}])
    code, calls = preflight(monkeypatch, falcon=falcon)
    assert code == 1
    assert "FAIL Falcon API: QueryIntelIndicatorIds answered HTTP 403: access denied" in caplog.text
    assert "Indicators (Falcon Intelligence): Read" in caplog.text
    assert ("GET", "/status") in calls, "the ZIA checks still run"


def test_a_falcon_sign_in_failure_names_the_reason(monkeypatch, caplog):
    falcon = Falcon(status=401)
    falcon.token_fail_reason = "Failed to issue access token - Not Authorized"
    code, _ = preflight(monkeypatch, falcon=falcon)
    assert code == 1 and "HTTP 401: Failed to issue access token - Not Authorized" in caplog.text


def test_a_refused_zia_sign_in_skips_the_rest(monkeypatch, caplog):
    caplog.set_level("INFO")
    code, calls = preflight(monkeypatch, sign_in=401)
    assert code == 1 and "FAIL ZIA sign-in" in caplog.text
    assert calls == [("POST", "/authenticatedSession")], "nothing else, and no sign-out"
    assert caplog.text.count("SKIP") == 5


def test_pending_changes_warn_and_the_session_is_left_alone(monkeypatch, caplog):
    code, calls = preflight(monkeypatch, status="PENDING")
    assert code == 0 and "WARN ZIA /status: PENDING: changes are pending. A run now stops" in caplog.text
    assert ("DELETE", "/authenticatedSession") not in calls, "a logout would activate them"


def test_a_missing_category_passes_and_is_not_created(monkeypatch, caplog):
    caplog.set_level("INFO")
    code, calls = preflight(monkeypatch, lite=[])
    assert code == 0 and "PASS category: CrowdStrike doesn't exist yet; the first run creates it" in caplog.text
    assert writes(calls) == []


def test_a_category_name_that_belongs_to_someone_else_fails(monkeypatch, caplog):
    monkeypatch.setattr(zs, "zs_url_category", "Blocked Sites")
    code, calls = preflight(monkeypatch, lite=[{"id": "CUSTOM_01", "configuredName": "Blocked Sites"}],
                            category_urls=["mine.example.com"])
    assert code == 1 and "FAIL category: RuntimeError: config.ini [ZSCALER] category_name" in caplog.text


@pytest.mark.parametrize("quota, verdict", [
    ((200, {"remainingUrlsQuota": 100}), "WARN URL quota: 100 more URLs fit, so the category can hold at most 101 "
                                         "indicators, fewer than limit 2500"),
    ((403, {"message": "no"}), "WARN URL quota: couldn't be read"),
])
def test_quota_problems_warn(monkeypatch, caplog, quota, verdict):
    code, _ = preflight(monkeypatch, quota=quota)
    assert code == 0 and verdict in caplog.text


@pytest.mark.parametrize("lookup", [403, 401])
def test_a_refused_lookup_fails_without_signing_in_again(monkeypatch, caplog, lookup):
    code, calls = preflight(monkeypatch, lookup=lookup)
    assert code == 1 and f"FAIL URL lookup: POST /urlLookup answered HTTP {lookup}" in caplog.text
    assert calls.count(("POST", "/authenticatedSession")) == 1


def test_no_lookup_is_made_when_runs_make_none(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(zs, "SKIP_ZSCALER_FLAGGED", False)
    code, calls = preflight(monkeypatch)
    assert ("POST", "/urlLookup") not in calls and "SKIP URL lookup" in caplog.text and code == 0


@pytest.mark.parametrize("admins, roles, verdict, code", [
    ((200, [ADMIN]), (200, [{**ROLE, "isAuditor": True}]), "FAIL ZIA admin role: Bridge is an auditor role", 1),
    ((200, [{**ADMIN, "isAuditor": True}]), (200, [ROLE]), "FAIL ZIA admin role: Bridge is an auditor role", 1),
    ((200, [ADMIN]), (200, [{**ROLE, "policyAccess": "READ_ONLY"}]),
     "WARN ZIA admin role: Bridge has policy access READ_ONLY", 0),
    ((401, {"message": "SESSION_NOT_VALID"}), (200, [ROLE]), "SKIP ZIA admin role: GET /adminUsers answered HTTP 401", 0),
    ((403, {"message": "no"}), (200, [ROLE]), "SKIP ZIA admin role: GET /adminUsers answered HTTP 403", 0),
    ((200, [{**ADMIN, "loginName": "other@example.com"}]), (200, [ROLE]), "SKIP ZIA admin role: this admin", 0),
    ((200, [ADMIN]), (403, {"message": "no"}), "SKIP ZIA admin role: GET /adminRoles/lite answered HTTP 403", 0),
    ((200, [ADMIN]), (200, [{**ROLE, "id": 4}]), "SKIP ZIA admin role: this admin's role isn't", 0),
    ((200, {"not": "a list"}), (200, [ROLE]), "SKIP ZIA admin role:", 0),
])
def test_the_admin_role_is_checked_where_it_can_be_read(monkeypatch, caplog, admins, roles, verdict, code):
    caplog.set_level("INFO")
    got, calls = preflight(monkeypatch, admins=admins, roles=roles)
    assert got == code and verdict in caplog.text
    if verdict.startswith("SKIP"):
        assert "Whether this admin may edit URL categories and activate" in caplog.text
    assert calls.count(("POST", "/authenticatedSession")) == 1, "a refused check must not sign in again"


def test_preflight_exits_75_while_another_run_holds_the_lock(monkeypatch):
    signed_in = []
    monkeypatch.setattr(ib, "cs_auth", lambda: signed_in.append("falcon"))
    monkeypatch.setattr(ib, "zs_auth", lambda: signed_in.append("zia"))
    held = run_state.RunLock()
    assert held.acquire()
    try:
        assert ib.IntelBridge().preflight() == 75
    finally:
        held.release()
    assert signed_in == []


def test_preflight_releases_the_lock(monkeypatch):
    preflight(monkeypatch)
    other = run_state.RunLock()
    assert other.acquire()
    other.release()


def test_preflight_leaves_state_as_it_was(monkeypatch, workdir):
    run_state.mark_started("CUSTOM_01", adds=["a.example.com"])
    run_state.record_trusted_pull(1000, 2500)
    before = {p.name: p.read_bytes() for p in (workdir / "state").iterdir() if p.name != "lock"}
    preflight(monkeypatch, status="PENDING")
    after = {p.name: p.read_bytes() for p in (workdir / "state").iterdir() if p.name != "lock"}
    assert after == before


def test_an_unwritable_logs_directory_fails(monkeypatch, caplog, workdir):
    import os
    os.chmod(workdir / "logs" / "rejected_log", 0o500)
    try:
        code, _ = preflight(monkeypatch)
    finally:
        os.chmod(workdir / "logs" / "rejected_log", 0o755)
    assert code == 1 and "FAIL logs/rejected_log/: missing or not writable" in caplog.text


def test_checks_that_raise_fail_without_stopping_the_others(monkeypatch, caplog):
    import requests

    def down(token):
        raise requests.exceptions.ConnectionError("connection reset")
    monkeypatch.setattr(ib, "get_remaining_quota", down)
    code, calls = preflight(monkeypatch)
    assert code == 1 and "FAIL URL quota: ConnectionError: connection reset" in caplog.text
    assert ("POST", "/urlLookup") in calls


def test_the_cli_runs_preflight_and_exits_with_its_status(monkeypatch):
    from test_cli import bridge_main
    import util.util as util
    monkeypatch.setattr(util, "start_log", lambda: None)
    monkeypatch.setattr(ib.IntelBridge, "preflight", lambda self: 1)
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().main(["--preflight"])
    assert exit_info.value.code == 1


# --- review round 1: sessions, the lock, and what a check can conclude ---------------------

def _preflight_with_status(monkeypatch, status):
    """preflight(), with /status answered by the callback `status`."""
    real = responses.RequestsMock.add

    def add(self, method=None, url=None, *a, **kw):
        if method == responses.GET and url == f"{API}/status":
            return self.add_callback(responses.GET, url, callback=status)
        return real(self, method, url, *a, **kw)
    monkeypatch.setattr(responses.RequestsMock, "add", add)
    return preflight(monkeypatch)


@pytest.mark.parametrize("refusal", [401, 412])
def test_a_refused_status_check_does_not_open_more_sessions(monkeypatch, refusal):
    code, calls = _preflight_with_status(monkeypatch, lambda r: (refusal, {}, "SESSION_NOT_VALID"))
    assert code == 1 and calls.count(("POST", "/authenticatedSession")) == 1, calls


def test_a_failing_status_check_is_sent_once(monkeypatch):
    code, calls = _preflight_with_status(monkeypatch, lambda r: (503, {}, "{}"))
    # Once for the check and once before logging out, each without retries (the
    # test config allows 2); with /status unreadable, it doesn't log out.
    assert calls.count(("GET", "/status")) == 2 and ("DELETE", "/authenticatedSession") not in calls, calls


def test_an_unreachable_zia_sign_in_is_tried_once(monkeypatch, no_sleep):
    import requests
    import auth.auth as auth
    from util.util import HttpSettings
    monkeypatch.setattr(auth, "http_settings", HttpSettings())        # the defaults: 5 retries
    monkeypatch.setattr(ib, "cs_auth", lambda: Falcon())
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(responses.POST, f"{API}/authenticatedSession",
                 body=requests.exceptions.ConnectionError("Name or service not known"))
        code = ib.IntelBridge().preflight()
        attempts = len(rsps.calls)
    assert code == 1 and attempts == 1 and sum(no_sleep) == 0
    assert auth.http_settings == HttpSettings(), "the run's settings are restored"


def test_preflight_does_not_sign_in_without_the_lock(monkeypatch, workdir, caplog):
    import os
    state = workdir / "state"
    state.mkdir(mode=0o700)
    os.chmod(state, 0o500)                                  # no lock can be made here
    try:
        code, calls = preflight(monkeypatch)
    finally:
        os.chmod(state, 0o700)
    assert code == 1 and ("POST", "/authenticatedSession") not in calls
    assert "FAIL state/" in caplog.text


def test_preflight_does_not_log_out_right_after_a_run_stopped(monkeypatch, no_sleep):
    # /status lags a run's last write by a few seconds.
    run_state.mark_started("CUSTOM_01", adds=["a.example.com"])
    reads = []

    def lagging(request):
        reads.append(1)
        return 200, {}, json.dumps({"status": "ACTIVE" if len(reads) == 1 else "PENDING"})
    code, calls = _preflight_with_status(monkeypatch, lagging)
    assert ("DELETE", "/authenticatedSession") not in calls, calls


def test_preflight_does_not_log_out_onto_changes_made_while_it_checked(monkeypatch):
    reads = []

    def someone_starts_editing(request):
        reads.append(1)
        return 200, {}, json.dumps({"status": "ACTIVE" if len(reads) == 1 else "PENDING"})
    code, calls = _preflight_with_status(monkeypatch, someone_starts_editing)
    assert ("DELETE", "/authenticatedSession") not in calls and len(reads) >= 2


@pytest.mark.parametrize("lookup", [429, 503])
def test_a_rate_limited_or_unavailable_lookup_warns(monkeypatch, caplog, lookup):
    code, _ = preflight(monkeypatch, lookup=lookup)
    assert code == 0 and f"WARN URL lookup: POST /urlLookup answered HTTP {lookup}" in caplog.text


def test_a_role_reply_without_permission_fields_is_not_a_pass(monkeypatch, caplog):
    caplog.set_level("INFO")
    code, _ = preflight(monkeypatch, admins=(200, [{**ADMIN, "isAuditor": None}]),
                        roles=(200, [{"id": 3, "name": "Bridge"}]))
    assert "PASS ZIA admin role" not in caplog.text
    assert "SKIP ZIA admin role: the role Bridge is found, but the reply doesn't show its permissions" in caplog.text


def test_preflight_waits_for_a_lagging_status_before_logging_out(monkeypatch, no_sleep):
    # A run stopped seconds ago: /status still shows ACTIVE at the check and just
    # before logging out, and PENDING only after the 30 s a run waits for it.
    run_state.mark_started("CUSTOM_01", adds=["a.example.com"])
    reads = []

    def lagging(request):
        reads.append(1)
        return 200, {}, json.dumps({"status": "ACTIVE" if len(reads) <= 2 else "PENDING"})
    code, calls = _preflight_with_status(monkeypatch, lagging)
    assert ib.STATUS_LAG_SECONDS in no_sleep and len(reads) == 3
    assert ("DELETE", "/authenticatedSession") not in calls
