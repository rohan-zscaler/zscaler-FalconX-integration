"""ZIA sign-in through ZIdentity and the OneAPI gateway ([ZSCALER] auth_method = zidentity).

What matters, per the live probes in scripts/FINDINGS.md ("OneAPI and activation
scope"):
- the config names exactly what is missing or wrong, and legacy stays the default;
- a token comes from the ZIdentity tenant's token endpoint with the client's ID and
  secret, and neither ever reaches the log;
- every ZIA request goes to the OneAPI base with the bearer token and no cookie;
  a 401 gets one new token;
- there is no session: nothing is ever logged out of;
- a whole run, a queued activation and --preflight work as with legacy sign-in.
"""
import configparser
import logging

import pytest
import requests
import responses

import auth.auth as auth
import intelbridge as ib
import zscaler.zscaler as zs
import test_preflight
import test_update
from fake_zia import FakeZia

TOKEN_URL = "https://acme.zslogin.net/oauth2/v1/token"
ONEAPI = "https://api.zsapi.net/zia/api/v1"
CLIENT_ID = "bridge-client-0123456789"
SECRET = "s3cr%t-value-9876"
SETTINGS = ("auth_method", "HAS_SESSION", "zs_hostname", "zs_username", "zs_password", "zs_api_key",
            "zid_client_id", "zid_client_secret", "zid_token_url", "zia_api_base", "zia_host")


def parsed(zscaler="", zidentity=None):
    """A config.ini as configparser reads it, with only the sections auth.configure reads."""
    cfg = configparser.ConfigParser(interpolation=None)
    text = f"[ZSCALER]\n{zscaler}\n"
    if zidentity is not None:
        text += f"[ZIDENTITY]\n{zidentity}\n"
    cfg.read_string(text)
    return cfg


ONEAPI_CONFIG = dict(zscaler="auth_method = zidentity",
                     zidentity=f"vanity_domain = acme\nclient_id = {CLIENT_ID}\nclient_secret = {SECRET}\n")


@pytest.fixture
def oneapi():
    """Run the test with auth_method = zidentity, as auth.configure reads it from config.ini."""
    saved = {k: getattr(auth, k) for k in SETTINGS}
    auth.configure(parsed(**ONEAPI_CONFIG))
    yield
    for k, v in saved.items():
        setattr(auth, k, v)


def token_endpoint(rsps, *tokens):
    """Queue token replies handing out the given access tokens, in order."""
    for t in tokens:
        rsps.add(responses.POST, TOKEN_URL, json={"access_token": t, "token_type": "Bearer", "expires_in": 86399})


def bearer(call):
    return call.request.headers.get("Authorization")


# --- config -------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [None, "", "  ", "legacy", "LEGACY"])
def test_legacy_sign_in_is_the_default(value):
    section = {} if value is None else {"auth_method": value}
    assert auth._auth_method(section) == "legacy"


def test_auth_method_is_read_case_insensitively():
    assert auth._auth_method({"auth_method": " ZIdentity "}) == "zidentity"


def test_an_unknown_auth_method_stops_startup_naming_the_setting():
    with pytest.raises(ValueError, match=r"\[ZSCALER\] auth_method must be legacy or zidentity; got 'oauth'"):
        auth._auth_method({"auth_method": "oauth"})


def test_the_token_and_api_addresses_follow_the_vanity_domain_and_cloud():
    restore = {k: getattr(auth, k) for k in SETTINGS}
    try:
        auth.configure(parsed(**ONEAPI_CONFIG))
        assert (auth.zid_token_url, auth.zia_api_base, auth.zia_host) == (TOKEN_URL, ONEAPI, "api.zsapi.net")
        assert not auth.HAS_SESSION and auth.zs_username is None and auth.zid_client_secret == SECRET
        beta = dict(ONEAPI_CONFIG, zidentity=ONEAPI_CONFIG["zidentity"] + "cloud = Beta\n")
        auth.configure(parsed(**beta))
        assert auth.zid_token_url == "https://acme.zsloginbeta.net/oauth2/v1/token"
        assert auth.zia_api_base == "https://api.beta.zsapi.net/zia/api/v1"
        overridden = dict(ONEAPI_CONFIG, zidentity=ONEAPI_CONFIG["zidentity"]
                          + "token_url = https://login.example.net/token/\napi_base = https://gw.example.net/\n")
        auth.configure(parsed(**overridden))
        assert (auth.zid_token_url, auth.zia_api_base) == ("https://login.example.net/token",
                                                           "https://gw.example.net/zia/api/v1")
    finally:
        for k, v in restore.items():
            setattr(auth, k, v)


@pytest.mark.parametrize("zidentity, message", [
    (None, r"needs a \[ZIDENTITY\] section"),
    ("vanity_domain = acme\nclient_id = x", r"\[ZIDENTITY\] client_secret must be set"),
    ("client_secret = s", r"\[ZIDENTITY\] vanity_domain, client_id must be set"),
    ("vanity_domain = https://acme.zslogin.net\nclient_id = x\nclient_secret = s",
     r"vanity_domain must be the first part of your ZIdentity sign-in address"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\ncloud = beta.evil.example",
     r"cloud must be production \(the default\) or beta: it is the ZIdentity cloud"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\ncloud = zscalertwo",
     r"cloud must be production \(the default\) or beta: it is the ZIdentity cloud, not your ZIA cloud"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\napi_base = https://api.zsapi.net/zia/api/v1",
     r"api_base must be an https:// address with nothing after the host"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\ntoken_url = https://u:p@acme.zslogin.net/t",
     r"token_url must be an https:// URL \(no query, fragment or credentials\)"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\napi_base = https://api.zsapi.net?x=1",
     r"api_base must be an https:// address"),
    ("vanity_domain = acmeK\nclient_id = x\nclient_secret = s",
     r"vanity_domain must be the first part"),
    ("vanity_domain = acme\nclient_id = x\nclient_secret = s\ntoken_url = http://acme.zslogin.net/t",
     r"token_url must be an https:// URL"),
])
def test_a_missing_or_wrong_zidentity_setting_stops_startup_naming_it(zidentity, message):
    restore = {k: getattr(auth, k) for k in SETTINGS}
    try:
        with pytest.raises(ValueError, match=message):
            auth.configure(parsed(zscaler="auth_method = zidentity", zidentity=zidentity))
        assert {k: getattr(auth, k) for k in SETTINGS} == restore, "a bad config changes nothing"
    finally:
        for k, v in restore.items():
            setattr(auth, k, v)


@pytest.mark.parametrize("hostname, base, host", [
    ("https://zsapi.example.net/", "https://zsapi.example.net/api/v1", "zsapi.example.net"),
    ("zsapi.example.net", "zsapi.example.net/api/v1", "zsapi.example.net"),   # no scheme: still named in logs
])
def test_a_legacy_hostname_gives_one_api_base_and_a_host_for_the_logs(hostname, base, host):
    restore = {k: getattr(auth, k) for k in SETTINGS}
    try:
        auth.configure(parsed(zscaler=f"hostname = {hostname}\nusername = u\npassword = p\ntoken = abcdefghijklmnop"))
        assert (auth.zia_api_base, auth.zia_host, auth.HAS_SESSION) == (base, host, True)
    finally:
        for k, v in restore.items():
            setattr(auth, k, v)


def test_legacy_sign_in_names_a_missing_credential():
    with pytest.raises(ValueError, match=r"\[ZSCALER\] password must be set for legacy sign-in"):
        auth.configure(parsed(zscaler="hostname = https://zsapi.example.net\nusername = u\ntoken = k"))


# --- the token ------------------------------------------------------------------------------
@responses.activate
def test_a_token_is_requested_with_the_client_credentials_and_the_oneapi_audience(oneapi):
    token_endpoint(responses, "tok-1")
    assert auth.zs_auth() == "tok-1"
    sent = responses.calls[0].request
    assert sent.url == TOKEN_URL
    assert sent.headers["Content-Type"] == "application/x-www-form-urlencoded"
    form = dict(pair.split("=", 1) for pair in sent.body.split("&"))
    assert form == {"grant_type": "client_credentials", "client_id": CLIENT_ID,
                    "client_secret": requests.utils.quote(SECRET, safe=""),
                    "audience": requests.utils.quote(auth.ONEAPI_AUDIENCE, safe="")}


@responses.activate
def test_a_refused_client_fails_at_once_and_logs_neither_its_id_nor_its_secret(oneapi, caplog):
    caplog.set_level(logging.INFO)
    responses.add(responses.POST, TOKEN_URL, status=401,
                  json={"error": "invalid_client", "error_description": "Client authentication failed"})
    with pytest.raises(requests.exceptions.HTTPError):
        auth.zs_auth()
    assert len(responses.calls) == 1
    assert "invalid_client" in caplog.text
    assert SECRET not in caplog.text and requests.utils.quote(SECRET, safe="") not in caplog.text
    assert CLIENT_ID not in caplog.text and "****6789" in caplog.text


@pytest.mark.parametrize("failure", [requests.exceptions.ConnectionError("reset"),
                                     requests.exceptions.ReadTimeout("slow")])
@responses.activate
def test_a_token_request_that_fails_in_transit_is_retried(oneapi, failure):
    # A read timeout too: a token opens no session, so a request that reached
    # ZIdentity leaves nothing behind (unlike a legacy sign-in).
    responses.add(responses.POST, TOKEN_URL, body=failure)
    token_endpoint(responses, "tok-2")
    assert auth.zs_auth() == "tok-2"


@responses.activate
def test_a_rate_limited_or_failing_token_endpoint_is_waited_out(oneapi, no_sleep):
    responses.add(responses.POST, TOKEN_URL, status=429, headers={"Retry-After": "7"})
    responses.add(responses.POST, TOKEN_URL, status=503)
    token_endpoint(responses, "tok-3")
    assert auth.zs_auth() == "tok-3"
    assert 8 in no_sleep


@pytest.mark.parametrize("reply", [{"token_type": "Bearer"}, {"access_token": ""}, ["not", "a", "dict"]])
@responses.activate
def test_a_reply_without_a_token_is_an_error(oneapi, reply):
    responses.add(responses.POST, TOKEN_URL, json=reply)
    with pytest.raises(RuntimeError, match="access_token"):
        auth.zs_auth()


# --- requests ---------------------------------------------------------------------------------
@responses.activate
def test_zia_requests_go_to_oneapi_with_the_bearer_token_and_no_cookie(oneapi):
    responses.add(responses.GET, f"{ONEAPI}/status", json={"status": "ACTIVE"})
    responses.add(responses.GET, f"{ONEAPI}/urlCategories/urlQuota", json={"remainingUrlsQuota": 5})
    assert zs.get_status("tok-1") == ("ACTIVE", "tok-1")
    assert zs.get_remaining_quota("tok-1")[0] == 5
    for call in responses.calls:
        assert bearer(call) == "Bearer tok-1" and "cookie" not in call.request.headers


@responses.activate
def test_an_expired_token_gets_one_new_token_and_the_request_carries_it(oneapi):
    responses.add(responses.GET, f"{ONEAPI}/status", status=401, json={"detail": "unauthorized"})
    token_endpoint(responses, "tok-new")
    responses.add(responses.GET, f"{ONEAPI}/status", json={"status": "PENDING"})
    assert zs.get_status("tok-old") == ("PENDING", "tok-new")
    assert [c.request.url for c in responses.calls] == [f"{ONEAPI}/status", TOKEN_URL, f"{ONEAPI}/status"]
    assert bearer(responses.calls[2]) == "Bearer tok-new"


@responses.activate
def test_there_is_no_session_to_log_out_of(oneapi):
    responses.add(responses.GET, f"{ONEAPI}/status", json={"status": "PENDING"})
    responses.add(responses.POST, f"{ONEAPI}/status/activate", json={"status": "ACTIVE"})
    assert auth.zs_logout("tok-1") is None
    assert zs.save_changes("tok-1") == ({"status": "ACTIVE"}, "tok-1", "ACTIVE")
    assert [c.request.method for c in responses.calls] == ["GET", "POST"], "no DELETE /authenticatedSession"


# --- a whole run ----------------------------------------------------------------------------------
def oneapi_run(monkeypatch, current, feed, **kwargs):
    tenant, code = test_update.run(monkeypatch, current, feed, api=ONEAPI, zs_token=None,
                                   sign_in=lambda rsps: token_endpoint(rsps, "tok-run"), **kwargs)
    return tenant, code


def test_a_run_syncs_through_oneapi_with_one_token_and_never_logs_out(monkeypatch, oneapi):
    current = test_update.urls(300, "old")
    feed = test_update.urls(50, "new") + current[:250]
    tenant, code = oneapi_run(monkeypatch, current, feed)
    assert code == 0
    assert tenant.actions() == ["ADD", "REMOVE", "ACTIVATE"]
    zia_calls = [c for c in tenant.calls if c.request.url.startswith(ONEAPI)]
    assert zia_calls and all(bearer(c) == "Bearer tok-run" and "cookie" not in c.request.headers
                             for c in zia_calls)
    assert [c.request.url for c in tenant.calls].count(TOKEN_URL) == 1
    assert ("DELETE", "/zia/api/v1/authenticatedSession") not in tenant.requests
    assert tenant.fake.stored == set(feed) | {zs.SEED_URL}


def test_a_run_with_nothing_to_change_neither_activates_nor_logs_out(monkeypatch, oneapi):
    current = test_update.urls(100, "same")
    tenant, code = oneapi_run(monkeypatch, current, current)
    assert code == 0 and tenant.actions() == []
    assert not any(method == "DELETE" for method, _ in tenant.requests)


def test_a_queued_activation_is_reported_as_not_live(monkeypatch, oneapi, caplog):
    current = test_update.urls(100, "old")
    feed = test_update.urls(10, "new") + current
    tenant, code = oneapi_run(monkeypatch, current, feed, hold=float("inf"))
    assert code == 1
    assert "ZIA queued the activation behind other admins' pending changes" in caplog.text
    assert not any(method == "DELETE" for method, _ in tenant.requests)


def test_someone_elses_pending_changes_stop_the_run_and_the_message_fits_oneapi(monkeypatch, oneapi, caplog):
    current = test_update.urls(100, "old")
    tenant, code = oneapi_run(monkeypatch, current, current, pending_at_start=True)
    assert code == 1 and tenant.actions() == []
    assert "Give the bridge its own API client" in caplog.text
    assert "this run's own session will expire" not in caplog.text


# --- preflight ----------------------------------------------------------------------------------------
def test_preflight_names_the_api_client_and_skips_the_admin_role(monkeypatch, oneapi, caplog):
    caplog.set_level(logging.INFO)
    code, calls = test_preflight.preflight(monkeypatch, api=ONEAPI,
                                           mock_sign_in=lambda rsps: token_endpoint(rsps, "tok-pre"))
    assert code == 0
    assert "PASS ZIA sign-in: API client ****6789 (token from acme.zslogin.net) at api.zsapi.net" in caplog.text
    assert "SKIP ZIA admin role: not checked for a ZIdentity API client" in caplog.text
    assert "Whether this API client may edit URL categories and activate" in caplog.text
    assert "this admin" not in caplog.text
    assert not any(path in ("/adminUsers", "/adminRoles/lite") for _, path in calls)
    assert not any(method == "DELETE" for method, _ in calls), "no session to end"
    assert CLIENT_ID not in caplog.text and SECRET not in caplog.text


# --- every request path ------------------------------------------------------------------------------------
def only_bearer(calls, token):
    """Every ZIA call carried the bearer token and no cookie."""
    zia = [c for c in calls if c.request.url.startswith(ONEAPI)]
    assert zia, "no ZIA calls"
    for c in zia:
        assert bearer(c) == f"Bearer {token}" and "cookie" not in c.request.headers, c.request.url


@responses.activate
def test_preflight_checks_category_lookup_create_and_replace_all_carry_the_bearer_token(oneapi):
    # _send_once (preflight's checks and the full replace), the category list, creating it.
    responses.add(responses.POST, f"{ONEAPI}/urlLookup", json=[{"url": zs.SEED_URL}])
    responses.add(responses.GET, f"{ONEAPI}/urlCategories/lite", json=[])
    responses.add(responses.POST, f"{ONEAPI}/urlCategories", json={"id": "CUSTOM_01", "urls": [zs.SEED_URL]})
    category = {"id": "CUSTOM_01", "configuredName": "CrowdStrike", "urls": [zs.SEED_URL, "a.example.com"]}
    responses.add(responses.GET, f"{ONEAPI}/urlCategories/CUSTOM_01", json=category)
    responses.add(responses.PUT, f"{ONEAPI}/urlCategories/CUSTOM_01", json={**category, "urls": [zs.SEED_URL]})
    assert zs.check_lookup("tok-1") == 200
    created, _ = zs.validate_category("tok-1")
    assert created["id"] == "CUSTOM_01" and created["content"]["created"]
    assert zs.replace_without("tok-1", "CUSTOM_01", ["a.example.com"])["taken"] == ["a.example.com"]
    assert [c.request.method for c in responses.calls] == ["POST", "GET", "POST", "GET", "PUT"]
    only_bearer(responses.calls, "tok-1")


@responses.activate
def test_legacy_requests_carry_the_cookie_and_no_bearer_token():
    responses.add(responses.GET, f"{test_update.API}/status", json={"status": "ACTIVE"})
    zs.get_status("sess-1")
    assert responses.calls[0].request.headers["cookie"] == "JSESSIONID=sess-1"
    assert "Authorization" not in responses.calls[0].request.headers


@pytest.mark.parametrize("check", ["status", "lookup"])     # _send, and _send_once
@responses.activate
def test_a_netrc_entry_does_not_replace_the_bearer_token(oneapi, tmp_path, monkeypatch, check):
    # Without auth=, requests sends ~/.netrc credentials as Basic auth in place of
    # the Authorization header, and to Zscaler.
    netrc = tmp_path / "netrc"
    netrc.write_text("default login someone password hunter2\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    token_endpoint(responses, "tok-n")
    responses.add(responses.GET, f"{ONEAPI}/status", json={"status": "ACTIVE"})
    responses.add(responses.POST, f"{ONEAPI}/urlLookup", json=[])
    token = auth.zs_auth()
    zs.get_status(token) if check == "status" else zs.check_lookup(token)
    assert bearer(responses.calls[1]) == "Bearer tok-n"
    assert "Authorization" not in responses.calls[0].request.headers


@responses.activate
def test_a_refused_zia_request_is_logged_without_any_bearer_token(oneapi, caplog):
    # A 401 that new tokens don't clear ends with the whole exchange in the log.
    caplog.set_level(logging.INFO)
    responses.add(responses.GET, f"{ONEAPI}/status", status=401, json={"detail": "unauthorized"})
    token_endpoint(responses, *(f"tok-secret-{i}" for i in range(zs.MAX_AUTH_RETRIES)))
    with pytest.raises(RuntimeError, match="new tokens; giving up"):
        zs.get_status("tok-secret-start")
    assert "HTTP related failure" in caplog.text and "Authorization: [REDACTED]" in caplog.text
    assert "tok-secret" not in caplog.text
    assert "token refused" in caplog.text and "session ended" not in caplog.text


# --- the token request's bounds -------------------------------------------------------------------------------
def test_the_token_request_has_a_timeout_no_redirects_and_keeps_its_headers(oneapi, monkeypatch):
    seen = {}

    def fake(method, url, **kwargs):
        seen.update(kwargs)
        reply = requests.Response()
        reply.status_code, reply._content = 200, b'{"access_token": "t"}'
        return reply
    monkeypatch.setattr(auth.requests, "request", fake)
    assert auth.zs_auth() == "t"
    assert seen["timeout"] == auth.http_settings.timeout and seen["allow_redirects"] is False
    assert seen["auth"] is auth.keep_headers
    assert seen["data"]["audience"] == "https://api.zscaler.com"


@pytest.mark.parametrize("reply", [requests.exceptions.ConnectionError("down"), 500, 503])
@responses.activate
def test_a_token_endpoint_that_stays_down_gives_up_after_max_retries(oneapi, reply):
    if isinstance(reply, int):
        responses.add(responses.POST, TOKEN_URL, status=reply)
    else:
        responses.add(responses.POST, TOKEN_URL, body=reply)
    with pytest.raises((requests.exceptions.ConnectionError, requests.exceptions.HTTPError)):
        auth.zs_auth()
    assert len(responses.calls) == auth.http_settings.max_retries + 1


@responses.activate
def test_a_token_endpoint_that_stays_rate_limited_gives_up(oneapi, no_sleep):
    responses.add(responses.POST, TOKEN_URL, status=429, headers={"Retry-After": "250"})
    with pytest.raises(requests.exceptions.HTTPError):
        auth.zs_auth()
    assert sum(no_sleep) <= auth.MAX_AUTH_RATE_LIMIT_WAIT_SECONDS and len(responses.calls) == 3


@pytest.mark.parametrize("cloud", ["production", "PRODUCTION", " Production "])
def test_cloud_production_is_the_default_cloud(cloud):
    restore = {k: getattr(auth, k) for k in SETTINGS}
    try:
        auth.configure(parsed(**dict(ONEAPI_CONFIG, zidentity=ONEAPI_CONFIG["zidentity"] + f"cloud = {cloud}\n")))
        assert (auth.zid_token_url, auth.zia_api_base) == (TOKEN_URL, ONEAPI)
    finally:
        for k, v in restore.items():
            setattr(auth, k, v)


def test_a_filled_in_zidentity_section_without_auth_method_says_how_to_use_it():
    with pytest.raises(ValueError, match=r"set \[ZSCALER\] auth_method = zidentity"):
        auth.configure(parsed(zscaler="", zidentity=ONEAPI_CONFIG["zidentity"]))


# --- runs ---------------------------------------------------------------------------------------------
def test_a_401_mid_push_gets_one_new_token_and_the_rest_of_the_push_carries_it(monkeypatch, oneapi):
    refused = []

    def first_put_refused(request):
        if not refused:
            refused.append(request)
            return 401, {}, '{"detail": "unauthorized"}'
        return None
    current = test_update.urls(100, "old")
    feed = test_update.urls(20, "new") + current[:80]
    tenant, code = test_update.run(monkeypatch, current, feed, api=ONEAPI, zs_token=None,
                                   before_put=first_put_refused,
                                   sign_in=lambda rsps: token_endpoint(rsps, "tok-a", "tok-b"))
    assert code == 0 and tenant.fake.stored == set(feed) | {zs.SEED_URL}
    assert [c.request.url for c in tenant.calls].count(TOKEN_URL) == 2
    after = tenant.calls[[c.request.url for c in tenant.calls].index(TOKEN_URL, 1) + 1:]
    only_bearer(after, "tok-b")


def status_reads(calls):
    return sum(1 for c in calls if c.request.method == "GET" and c.request.url.endswith("/status"))


def test_a_run_with_nothing_to_change_skips_the_status_read_made_only_to_decide_a_logout(monkeypatch):
    current = test_update.urls(50, "same")
    legacy, _ = test_update.run(monkeypatch, current, current)
    saved = {k: getattr(auth, k) for k in SETTINGS}
    auth.configure(parsed(**ONEAPI_CONFIG))
    try:
        oneapi_tenant, code = oneapi_run(monkeypatch, current, current)
    finally:
        for k, v in saved.items():
            setattr(auth, k, v)
    assert code == 0 and status_reads(oneapi_tenant.calls) == status_reads(legacy.calls) - 1


def test_a_oneapi_dry_run_writes_nothing_never_logs_out_and_uses_one_token(monkeypatch, oneapi, caplog):
    import test_dry_run
    caplog.set_level(logging.INFO)
    current = test_update.urls(300, "old")
    feed = test_update.urls(50, "new") + current[:250]
    tenant, code = test_dry_run.dry(monkeypatch, current, feed, api=ONEAPI,
                                    sign_in=lambda rsps: token_endpoint(rsps, "tok-dry"))
    assert code == 0 and test_dry_run.changes(tenant) == []
    sent = {(c.request.method, c.request.url.split("?")[0]) for c in tenant.calls}
    assert sent <= {("POST", TOKEN_URL), ("POST", f"{ONEAPI}/urlLookup"), ("GET", f"{ONEAPI}/status"),
                    ("GET", f"{ONEAPI}/urlCategories/lite"), ("GET", f"{ONEAPI}/urlCategories/CUSTOM_01"),
                    ("GET", f"{ONEAPI}/urlCategories/urlQuota")}, sent
    assert [c.request.url for c in tenant.calls].count(TOKEN_URL) == 1
    only_bearer(tenant.calls, "tok-dry")
    assert "A real run would: add 50, remove 50" in caplog.text


def test_a_oneapi_dry_run_still_rechecks_status_before_reporting_its_plan(monkeypatch, oneapi, caplog):
    # Someone starts editing during the lookups: a real run would stop before its
    # first write, and the dry run must say so in both sign-in modes.
    import test_dry_run
    caplog.set_level(logging.INFO)
    tenants = []

    class Watched(test_update.Tenant):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            tenants.append(self)
    monkeypatch.setattr(test_dry_run, "Tenant", Watched)
    real_lookup = ib.look_up_indicators

    def lookup(*args, **kwargs):
        out = real_lookup(*args, **kwargs)
        tenants[-1].pending = True
        return out
    monkeypatch.setattr(ib, "look_up_indicators", lookup)
    current = test_update.urls(100, "old")
    tenant, code = test_dry_run.dry(monkeypatch, current, current[:90] + test_update.urls(10, "new"), api=ONEAPI,
                                    sign_in=lambda rsps: token_endpoint(rsps, "tok-dry"))
    assert code == 1 and "stop before its first write" in caplog.text


def test_preflight_skips_the_status_read_made_only_to_decide_a_logout(monkeypatch):
    legacy_code, legacy_calls = test_preflight.preflight(monkeypatch)
    saved = {k: getattr(auth, k) for k in SETTINGS}
    auth.configure(parsed(**ONEAPI_CONFIG))
    try:
        code, calls = test_preflight.preflight(monkeypatch, api=ONEAPI,
                                               mock_sign_in=lambda rsps: token_endpoint(rsps, "tok-pre"))
    finally:
        for k, v in saved.items():
            setattr(auth, k, v)
    reads = lambda cs: cs.count(("GET", "/status"))     # noqa: E731
    assert legacy_code == code == 0 and reads(calls) == reads(legacy_calls) - 1
