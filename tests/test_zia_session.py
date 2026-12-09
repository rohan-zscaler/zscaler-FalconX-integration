"""ZIA request handling: one session per run, signing in again only after it ended.

Every request after a re-auth must carry the new cookie, and nothing may sign
in more often than it has to: an extra live session that is later abandoned
expires and, per the probes in scripts/FINDINGS.md, activates pending changes.
"""
import json
import logging

import pytest
import requests
import responses

import auth.auth as auth
import zscaler.zscaler as zs
from conftest import ZIA
from util.util import HttpSettings

AUTH = f"{ZIA}/api/v1/authenticatedSession"
STATUS = f"{ZIA}/api/v1/status"
ACTIVATE = f"{ZIA}/api/v1/status/activate"
LOOKUP = f"{ZIA}/api/v1/urlLookup"
CATEGORY_PUT = f"{ZIA}/api/v1/urlCategories/CUSTOM_01"


def login(rsps, *tokens):
    """Queue sign-ins that hand out the given JSESSIONIDs, in order."""
    for t in tokens:
        rsps.add(responses.POST, AUTH, json={"authType": "ADMIN_LOGIN"},
                 headers={"Set-Cookie": f"JSESSIONID={t}; Path=/; Secure; HttpOnly"})


def cookie(call):
    return call.request.headers.get("cookie")


def sign_ins():
    return [c for c in responses.calls if c.request.method == "POST" and c.request.url == AUTH]


@responses.activate
def test_activation_runs_in_the_session_that_made_the_changes():
    responses.add(responses.GET, STATUS, json={"status": "PENDING"})
    responses.add(responses.POST, ACTIVATE, json={"status": "ACTIVE"})
    responses.add(responses.DELETE, AUTH, status=200)
    zs.save_changes("live")
    assert [c.request.method for c in responses.calls] == ["GET", "POST", "DELETE"]
    assert all(cookie(c) == "JSESSIONID=live" for c in responses.calls)


@responses.activate
def test_activation_with_an_ended_session_signs_in_once_and_uses_it_for_everything():
    responses.add(responses.GET, STATUS, status=401, body="SESSION_NOT_VALID")
    login(responses, "fresh")
    responses.add(responses.GET, STATUS, json={"status": "PENDING"})
    responses.add(responses.POST, ACTIVATE, json={"status": "ACTIVE"})
    responses.add(responses.DELETE, AUTH, status=200)
    assert zs.save_changes("expired") == ({"status": "ACTIVE"}, "fresh", "ACTIVE")
    assert len(sign_ins()) == 1
    after = [c for c in responses.calls[2:]]
    assert [c.request.method for c in after] == ["GET", "POST", "DELETE"]
    assert all(cookie(c) == "JSESSIONID=fresh" for c in after)


@responses.activate
def test_lookup_hands_back_the_token_it_ended_with():
    responses.add(responses.POST, LOOKUP, status=401, body="SESSION_NOT_VALID")
    login(responses, "fresh")
    responses.add(responses.POST, LOOKUP, json=[{"url": "a.example.com", "urlClassifications": ["OTHER"],
                                                 "urlClassificationsWithSecurityAlert": []}])
    ingestable, rejected, token = zs.look_up_indicators(["a.example.com"], "expired")
    assert token == "fresh"
    assert cookie(responses.calls[-1]) == "JSESSIONID=fresh"


@responses.activate
def test_push_threads_the_new_token_into_every_later_chunk():
    put = f"{CATEGORY_PUT}?action=ADD_TO_LIST"
    responses.add(responses.PUT, put, json={"id": "CUSTOM_01"})
    responses.add(responses.PUT, put, status=401, body="SESSION_NOT_VALID")
    login(responses, "fresh")
    responses.add(responses.PUT, put, json={"id": "CUSTOM_01"})
    urls = [f"u{i}.example.com" for i in range(15000)]  # 3 chunks
    _, token = zs.push_indicators("live", "CUSTOM_01", {"urls": urls}, False)[:2]
    assert token == "fresh"
    puts = [c for c in responses.calls if c.request.method == "PUT"]
    assert cookie(puts[0]) == "JSESSIONID=live"
    assert all(cookie(c) == "JSESSIONID=fresh" for c in puts[2:])
    assert len(sign_ins()) == 1


@responses.activate
def test_a_session_that_keeps_being_refused_gives_up_after_max_auth_retries():
    for _ in range(zs.MAX_AUTH_RETRIES + 1):
        responses.add(responses.POST, LOOKUP, status=401, body="SESSION_NOT_VALID")
    login(responses, *[f"t{i}" for i in range(zs.MAX_AUTH_RETRIES)])
    with pytest.raises(RuntimeError, match="new sessions"):
        zs.look_up_indicators(["a.example.com"], "expired")
    assert len(sign_ins()) == zs.MAX_AUTH_RETRIES


@responses.activate
def test_412_also_signs_in_again():
    responses.add(responses.POST, LOOKUP, status=412)
    login(responses, "fresh")
    responses.add(responses.POST, LOOKUP, json=[])
    assert zs.look_up_indicators(["a.example.com"], "live")[2] == "fresh"


@responses.activate
def test_429_waits_for_retry_after(no_sleep):
    responses.add(responses.POST, LOOKUP, status=429, headers={"Retry-After": "1"},
                  json={"message": "Rate Limit (1/SECOND) exceeded", "Retry-After": "1 seconds"})
    responses.add(responses.POST, LOOKUP, json=[])
    zs.look_up_indicators(["a.example.com"], "live")
    assert no_sleep[0] == 2  # Retry-After + 1


@responses.activate
def test_429_that_never_clears_stops_the_run(no_sleep):
    for _ in range(5):
        responses.add(responses.POST, LOOKUP, status=429, headers={"Retry-After": "3000"})
    with pytest.raises(RuntimeError, match="rate limited"):
        zs.look_up_indicators(["a.example.com"], "live")
    assert sum(no_sleep) <= zs.MAX_RATE_LIMIT_WAIT_SECONDS


@responses.activate
def test_409_is_retried_every_10s_even_when_http_retries_are_disabled(monkeypatch, no_sleep):
    monkeypatch.setattr(zs, "http_settings", HttpSettings(max_retries=0, retry_backoff=0))
    for _ in range(3):
        responses.add(responses.POST, LOOKUP, status=409)
    responses.add(responses.POST, LOOKUP, json=[])
    zs.look_up_indicators(["a.example.com"], "live")
    assert no_sleep[:3] == [10, 10, 10]


@responses.activate
def test_409_that_never_clears_stops_the_run():
    for _ in range(zs.MAX_CONFLICT_RETRIES + 2):
        responses.add(responses.POST, LOOKUP, status=409)
    with pytest.raises(requests.exceptions.HTTPError, match="409"):
        zs.look_up_indicators(["a.example.com"], "live")
    assert len(responses.calls) == zs.MAX_CONFLICT_RETRIES + 1


@responses.activate
def test_server_errors_use_the_http_backoff(monkeypatch, no_sleep):
    monkeypatch.setattr(zs, "http_settings", HttpSettings(max_retries=3, retry_backoff=30))
    responses.add(responses.POST, LOOKUP, status=503)
    responses.add(responses.POST, LOOKUP, status=502)
    responses.add(responses.POST, LOOKUP, json=[])
    zs.look_up_indicators(["a.example.com"], "live")
    assert no_sleep[:2] == [30, 60]


@pytest.mark.parametrize("error", [requests.exceptions.ConnectionError("reset"),
                                   requests.exceptions.ChunkedEncodingError("truncated")])
@responses.activate
def test_connection_errors_and_truncated_bodies_are_retried(error):
    responses.add(responses.PUT, f"{CATEGORY_PUT}?action=ADD_TO_LIST", body=error)
    responses.add(responses.PUT, f"{CATEGORY_PUT}?action=ADD_TO_LIST", json={"id": "CUSTOM_01"})
    zs.push_indicators("live", "CUSTOM_01", {"urls": ["a.example.com"]}, False)
    assert len(responses.calls) == 2


@responses.activate
def test_redirects_are_not_followed():
    responses.add(responses.GET, STATUS, status=302, headers={"Location": "https://login.example.net/"})
    response, token = zs._send("GET", STATUS, {}, "live")
    assert response.status_code == 302 and len(responses.calls) == 1


@responses.activate
def test_sign_in_retries_server_errors_and_connection_failures():
    responses.add(responses.POST, AUTH, status=503)
    responses.add(responses.POST, AUTH, body=requests.exceptions.ConnectionError("refused"))
    login(responses, "ok")
    assert auth.zs_auth() == "ok"
    assert len(responses.calls) == 3


@responses.activate
def test_sign_in_waits_for_429_retry_after(no_sleep):
    responses.add(responses.POST, AUTH, status=429, headers={"Retry-After": "1"})
    login(responses, "ok")
    assert auth.zs_auth() == "ok"
    assert no_sleep == [2]


@responses.activate
def test_sign_in_is_not_retried_after_a_read_timeout():
    # The first request may have created a session; a second sign-in would orphan it.
    responses.add(responses.POST, AUTH, body=requests.exceptions.ReadTimeout("no reply"))
    login(responses, "second")
    with pytest.raises(requests.exceptions.ReadTimeout):
        auth.zs_auth()
    assert len(responses.calls) == 1


@responses.activate
def test_sign_in_with_wrong_credentials_fails_at_once_and_the_error_dump_has_no_credentials(caplog):
    responses.add(responses.POST, AUTH, status=401, json={"code": "AUTHENTICATION_FAILED"})
    with caplog.at_level(logging.INFO):
        with pytest.raises(requests.exceptions.HTTPError):
            auth.zs_auth()
    assert len(responses.calls) == 1
    dump = [r.getMessage() for r in caplog.records if "HTTP related failure" in r.getMessage()]
    assert dump and all("api-admin@example.com" not in d and "pa%ss" not in d for d in dump)


@responses.activate
def test_category_calls_hand_back_the_token():
    responses.add(responses.GET, f"{ZIA}/api/v1/urlCategories/lite", status=401)
    login(responses, "fresh")
    responses.add(responses.GET, f"{ZIA}/api/v1/urlCategories/lite",
                  json=[{"id": "CUSTOM_01", "configuredName": "CrowdStrike"}])
    responses.add(responses.GET, f"{ZIA}/api/v1/urlCategories/CUSTOM_01",
                  json={"id": "CUSTOM_01", "urls": [zs.SEED_URL, "a.example.com"], "dbCategorizedUrls": []})
    category, token = zs.validate_category("expired")
    assert token == "fresh" and category["id"] == "CUSTOM_01"
    assert all(cookie(c) == "JSESSIONID=fresh" for c in responses.calls[2:])
