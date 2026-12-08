"""Finding or creating the CrowdStrike URL category, and the status and quota reads."""
import json

import responses

import zscaler.zscaler as zs
from conftest import ZIA

CATEGORIES = f"{ZIA}/api/v1/urlCategories"
LITE = [{"id": "CUSTOM_02", "configuredName": "Other"}, {"id": "CUSTOM_01", "configuredName": "CrowdStrike"}]


@responses.activate
def test_missing_category_is_created_without_an_id():
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_02", "configuredName": "Other"}])
    responses.add(responses.POST, CATEGORIES, json={"id": "CUSTOM_09", "urls": [zs.SEED_URL],
                                                    "dbCategorizedUrls": []})
    category, token = zs.validate_category("live")
    assert token == "live" and category["id"] == "CUSTOM_09"
    assert category["content"] == {"urls": [], "dbCategorizedUrls": [], "has_seed": True, "created": True}
    sent = json.loads(responses.calls[1].request.body)
    assert "id" not in sent and sent["configuredName"] == "CrowdStrike"


@responses.activate
def test_existing_category_is_read_by_id_not_by_listing_every_category():
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=LITE)
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_01", json={
        "id": "CUSTOM_01", "dbCategorizedUrls": [], "urls": ["first.example.com", zs.SEED_URL, "third.example.com"]})
    category, _ = zs.validate_category("live")
    assert category == {"id": "CUSTOM_01", "content": {"urls": ["first.example.com", "third.example.com"],
                                                       "dbCategorizedUrls": [], "has_seed": True}}
    assert [c.request.url for c in responses.calls] == [f"{CATEGORIES}/lite", f"{CATEGORIES}/CUSTOM_01"]


@responses.activate
def test_validate_category_reports_a_missing_seed():
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=LITE)
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_01", json={"id": "CUSTOM_01", "urls": ["first.example.com"]})
    category, _ = zs.validate_category("live")
    assert category["content"]["has_seed"] is False


@responses.activate
def test_status_and_quota_reads():
    responses.add(responses.GET, f"{ZIA}/api/v1/status", json={"status": "PENDING"})
    responses.add(responses.GET, f"{CATEGORIES}/urlQuota", json={"uniqueUrlsProvisioned": 449,
                                                                 "remainingUrlsQuota": 24551})
    assert zs.get_status("live") == ("PENDING", "live")
    assert zs.get_remaining_quota("live") == (24551, "live")


@responses.activate
def test_unreadable_quota_is_none_not_an_error():
    responses.add(responses.GET, f"{CATEGORIES}/urlQuota", status=403, json={"message": "no permission"})
    assert zs.get_remaining_quota("live") == (None, "live")


@responses.activate
def test_a_non_json_quota_reply_is_none_not_an_error():
    responses.add(responses.GET, f"{CATEGORIES}/urlQuota", status=200, body="<html>maintenance</html>")
    assert zs.get_remaining_quota("live") == (None, "live")


@responses.activate
def test_a_missing_category_is_not_created_when_creating_is_not_allowed():
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_02", "configuredName": "Other"}])
    assert zs.validate_category("live", create=False) == (None, "live")
    assert len(responses.calls) == 1


@responses.activate
def test_creating_the_category_records_it_as_this_runs_change(workdir):
    from zscaler import run_state
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[])
    responses.add(responses.POST, CATEGORIES, json={"id": "CUSTOM_09", "urls": [zs.SEED_URL]})
    zs.validate_category("live")
    assert run_state.unfinished("CUSTOM_09")["category"] == "CUSTOM_09"


@responses.activate
def test_a_refused_create_leaves_no_record():
    import pytest
    import requests
    from zscaler import run_state
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[])
    responses.add(responses.POST, CATEGORIES, status=400, json={"message": "Request body is invalid."})
    with pytest.raises(requests.exceptions.HTTPError):
        zs.validate_category("live")
    assert run_state.unfinished() is None


@responses.activate
def test_a_failed_status_read_stops_the_run():
    import pytest
    import requests
    responses.add(responses.GET, f"{ZIA}/api/v1/status", status=403, json={"message": "no permission"})
    with pytest.raises(requests.exceptions.HTTPError):
        zs.get_status("live")
