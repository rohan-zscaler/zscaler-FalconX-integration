"""Pulling indicator IDs from Falcon (indicators.get_all_indicators)."""
import urllib.parse

import pytest

import indicators.indicators as ind
from util.util import HttpSettings

MARKER = "179664878655452bc7cefc79c4b78cdd0386f2c606"
FILTER = f"type:'url'+malicious_confidence:'high'+_marker:<'{MARKER}'"


def page(ids, total, next_page=None, status=200, errors=None):
    """A falconpy-style response for QueryIntelIndicatorIds."""
    headers = {"Next-Page": next_page} if next_page else {}
    body = {"meta": {"pagination": {"total": total}}, "resources": ids, "errors": errors or []}
    return {"status_code": status, "headers": headers, "body": body}


def next_page(filter_value=FILTER, encode_plus=True):
    flt = urllib.parse.quote(filter_value, safe="'" if encode_plus else "'+")
    return f"/intel/queries/indicators/v1?filter={flt}&limit=1000&sort=_marker.desc"


class FakeFalcon:
    """Returns the queued responses in order and records each call's parameters."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def command(self, action, parameters=None, **kwargs):
        assert action == "QueryIntelIndicatorIds"
        self.calls.append(dict(parameters or kwargs))
        return self.responses.pop(0)


@pytest.mark.parametrize("encode_plus", [True, False], ids=["plus-as-%2B", "literal-plus"])
def test_follows_next_page_verbatim(monkeypatch, encode_plus):
    monkeypatch.setattr(ind, "limit", 2000)
    falcon = FakeFalcon([
        page([f"url_a{i}" for i in range(1000)], 5000, next_page(encode_plus=encode_plus)),
        page([f"url_b{i}" for i in range(1000)], 4000),
    ])
    ids = ind.get_all_indicators(falcon)
    assert len(ids) == 2000
    # The full marker from Next-Page, "+" intact: not truncated to 10 characters, not turned into spaces.
    assert falcon.calls[1]["filter"] == FILTER
    assert falcon.calls[1]["sort"] == "_marker.desc"


def test_returns_exactly_limit_and_dedupes(monkeypatch):
    monkeypatch.setattr(ind, "limit", 1500)
    falcon = FakeFalcon([
        page([f"url_a{i}" for i in range(1000)], 5000, next_page()),
        page([f"url_a{i}" for i in range(10)] + [f"url_b{i}" for i in range(990)], 4000, next_page()),
    ])
    ids = ind.get_all_indicators(falcon)
    assert len(ids) == 1500 and len(set(ids)) == 1500
    assert falcon.calls[1]["limit"] == 500  # only asks for what is still needed


def test_stops_when_no_next_page(monkeypatch):
    monkeypatch.setattr(ind, "limit", 5000)
    falcon = FakeFalcon([page(["url_x1", "url_x2"], 2)])
    assert ind.get_all_indicators(falcon) == ["url_x1", "url_x2"]
    assert len(falcon.calls) == 1


def test_stops_when_a_page_brings_nothing_new(monkeypatch):
    monkeypatch.setattr(ind, "limit", 5000)
    falcon = FakeFalcon([page(["url_x1"], 9, next_page()), page(["url_x1"], 9, next_page())])
    assert ind.get_all_indicators(falcon) == ["url_x1"]
    assert len(falcon.calls) == 2


def test_permanent_error_raises_instead_of_looping(monkeypatch):
    monkeypatch.setattr(ind, "limit", 5000)
    falcon = FakeFalcon([page([], 0, status=403, errors=[{"code": 403, "message": "access denied"}])])
    with pytest.raises(RuntimeError, match="HTTP 403"):
        ind.get_all_indicators(falcon)
    assert len(falcon.calls) == 1


def test_transient_errors_back_off_then_succeed(monkeypatch, no_sleep):
    monkeypatch.setattr(ind, "limit", 2)
    monkeypatch.setattr(ind, "http_settings", HttpSettings(max_retries=3, retry_backoff=30))
    falcon = FakeFalcon([page([], 0, status=429), page([], 0, status=503), page(["url_ok1", "url_ok2"], 2)])
    assert ind.get_all_indicators(falcon) == ["url_ok1", "url_ok2"]
    assert no_sleep == [30, 60]  # the [HTTP] backoff doubles


def test_transient_errors_give_up_after_max_retries(monkeypatch):
    monkeypatch.setattr(ind, "limit", 2)
    monkeypatch.setattr(ind, "http_settings", HttpSettings(max_retries=2, retry_backoff=0))
    falcon = FakeFalcon([page([], 0, status=500)] * 5)
    with pytest.raises(RuntimeError, match="HTTP 500"):
        ind.get_all_indicators(falcon)
    assert len(falcon.calls) == 3  # first try + 2 retries


def test_failure_count_resets_after_a_good_page(monkeypatch):
    monkeypatch.setattr(ind, "limit", 3000)
    monkeypatch.setattr(ind, "http_settings", HttpSettings(max_retries=2, retry_backoff=0))
    falcon = FakeFalcon([
        page([], 0, status=500), page([], 0, status=500), page([f"url_a{i}" for i in range(1000)], 9, next_page()),
        page([], 0, status=500), page([], 0, status=500), page([f"url_b{i}" for i in range(1000)], 9, next_page()),
        page([f"url_c{i}" for i in range(1000)], 9),
    ])
    assert len(ind.get_all_indicators(falcon)) == 3000
