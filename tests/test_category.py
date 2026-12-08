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


# --- [ZSCALER] category_name ------------------------------------------------------------

import pytest  # noqa: E402


@pytest.mark.parametrize("raw, name", [(None, "CrowdStrike"), ("", "CrowdStrike"), ("   ", "CrowdStrike"),
                                       ("Falcon Intel", "Falcon Intel"), ("  Falcon Intel  ", "Falcon Intel")])
def test_the_category_name_comes_from_config_and_defaults_to_crowdstrike(raw, name):
    section = {} if raw is None else {"category_name": raw}
    assert zs._category_name(section) == name


@responses.activate
def test_a_configured_name_is_the_one_found_created_and_written(monkeypatch):
    monkeypatch.setattr(zs, "zs_url_category", "Falcon Intel")
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=LITE)      # only "CrowdStrike" and "Other"
    responses.add(responses.POST, CATEGORIES, json={"id": "CUSTOM_09", "urls": [zs.SEED_URL]})
    category, token = zs.validate_category("live")
    assert category["id"] == "CUSTOM_09"
    assert json.loads(responses.calls[1].request.body)["configuredName"] == "Falcon Intel"
    responses.add(responses.PUT, f"{CATEGORIES}/CUSTOM_09", json={"id": "CUSTOM_09"})
    zs.push_indicators("live", "CUSTOM_09", {"urls": ["a.example.com"]}, False)
    assert json.loads(responses.calls[-1].request.body)["configuredName"] == "Falcon Intel"


@responses.activate
def test_a_configured_name_adopts_a_category_the_bridge_made(monkeypatch):
    monkeypatch.setattr(zs, "zs_url_category", "Falcon Intel")
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_05", "configuredName": "Falcon Intel"}])
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_05", json={"id": "CUSTOM_05", "urls": [zs.SEED_URL, "a.example.com"]})
    category, _ = zs.validate_category("live")
    assert category["id"] == "CUSTOM_05" and category["content"]["urls"] == ["a.example.com"]


@responses.activate
def test_a_configured_name_refuses_an_existing_category_without_the_seed_even_if_empty(monkeypatch):
    # Made in the portal, with a keyword so ZIA accepts it without URLs. A run would
    # fill it without the seed (the seed comes back only before a removal), and
    # every later run would then refuse it as someone else's. Refused from the start,
    # with the way out in the message.
    monkeypatch.setattr(zs, "zs_url_category", "Falcon Intel")
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_05", "configuredName": "Falcon Intel"}])
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_05", json={"id": "CUSTOM_05", "urls": [], "keywords": ["x"]})
    with pytest.raises(RuntimeError, match=f"add {zs.SEED_URL} to it"):
        zs.validate_category("live")



@responses.activate
def test_a_configured_name_never_takes_over_someone_elses_category(monkeypatch):
    # The bridge replaces a category's URLs with the feed: pointed at an admin's own
    # block list, the first trusted pull would remove every entry in it.
    monkeypatch.setattr(zs, "zs_url_category", "Blocked Sites")
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_07", "configuredName": "Blocked Sites"}])
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_07", json={"id": "CUSTOM_07", "urls": ["mine.example.com"]})
    with pytest.raises(RuntimeError, match=r"category_name.*Blocked Sites.*didn't create"):
        zs.validate_category("live")
    assert all(c.request.method == "GET" for c in responses.calls)


@responses.activate
def test_the_default_name_still_adopts_a_category_without_the_seed():
    # Older versions could lose the seed; their "CrowdStrike" category is still the bridge's.
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=LITE)
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_01", json={"id": "CUSTOM_01", "urls": ["first.example.com"]})
    category, _ = zs.validate_category("live")
    assert category["id"] == "CUSTOM_01"


@responses.activate
def test_a_configured_name_refuses_a_category_holding_only_urls_that_keep_their_parent(monkeypatch):
    # Its urls list is empty; dbCategorizedUrls still makes it someone's category
    # (an allow rule's, say), and the bridge's URLs added to it would be allowed.
    monkeypatch.setattr(zs, "zs_url_category", "Partner Allow")
    responses.add(responses.GET, f"{CATEGORIES}/lite", json=[{"id": "CUSTOM_07", "configuredName": "Partner Allow"}])
    responses.add(responses.GET, f"{CATEGORIES}/CUSTOM_07",
                  json={"id": "CUSTOM_07", "urls": [], "dbCategorizedUrls": ["partner.example.com"]})
    with pytest.raises(RuntimeError, match="category_name"):
        zs.validate_category("live")
