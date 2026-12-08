"""PUT handling: a URL that ZIA refuses costs that URL, not its chunk."""
import json

import pytest
import responses

import zscaler.zscaler as zs
from conftest import ZIA
from fake_zia import FakeZia

PUT = f"{ZIA}/api/v1/urlCategories/CUSTOM_01"


def good(n, tag="g"):
    return [f"{tag}{i}.example.com/x" for i in range(n)]


def push(urls, fake, remove=False):
    with responses.RequestsMock() as rsps:
        rsps.add_callback(responses.PUT, PUT, callback=fake)
        counts, _ = zs.push_indicators("live", "CUSTOM_01", {"urls": urls}, remove)
    return counts


def test_named_invalid_urls_are_set_aside_and_the_rest_resent(rejected_log):
    fake = FakeZia()
    bad = ["invalid.example.com\\a", "http://scheme.example.com/x"]
    counts = push(good(9000) + bad, fake)
    assert counts == {"pushed": 9000, "rejected": 2, "unisolated": 0, "quota_skipped": 0,
                      "rejected_urls": [bad[1], bad[0]], "skipped_urls": []}
    assert fake.stored == set(good(9000))
    assert fake.calls == [("ADD_TO_LIST", 5000), ("ADD_TO_LIST", 4002), ("ADD_TO_LIST", 4000)]
    assert "rejected by ZIA" in rejected_log() and "invalid.example.com\\a" in rejected_log()


def test_a_named_url_that_contains_comma_space_does_not_take_good_urls_with_it():
    fake = FakeZia()
    tricky = "http://a.example.com/x, b.example.com"  # invalid (scheme); contains ", "
    counts = push(["b.example.com", "a.example.com/x", tricky], fake)
    assert fake.stored == {"b.example.com", "a.example.com/x"}
    assert counts["rejected"] == 1


def test_html_content_error_is_halved_down_to_the_offender():
    fake = FakeZia()
    counts = push(good(4999) + ["entity.example.com/a?b=1&amp;c=2"], fake)
    assert counts["pushed"] == 4999 and counts["rejected"] == 1 and counts["unisolated"] == 0
    assert len(fake.calls) <= 2 * 13 + 1


def test_html_content_masks_named_errors_and_both_are_still_found():
    fake = FakeZia()
    counts = push(good(500) + ["e.example.com/&lt;", "invalid.example.com\\a"], fake)
    assert counts["pushed"] == 500 and counts["rejected"] == 2 and counts["unisolated"] == 0


def test_waf_406_budget_stops_halving_and_marks_the_chunks_unisolated(monkeypatch):
    monkeypatch.setattr(zs, "MAX_WAF_REJECTIONS", 3)
    fake = FakeZia()
    urls = []
    for c in range(4):  # one trigger in each of 4 chunks
        urls += good(4999, tag=f"c{c}-") + [f"w{c}.example.com/?onerror=1"]
    counts = push(urls, fake)
    assert counts["pushed"] + counts["rejected"] == 20000
    assert counts["unisolated"] > 0
    assert sum(1 for a, n in fake.calls) < 40
    assert counts["rejected"] >= 4    # every trigger is set aside


def test_unnamed_budget_exhaustion_is_reported_as_unisolated(monkeypatch):
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 5)
    fake = FakeZia()
    urls = good(4990) + [f"e{i}.example.com/&amp;" for i in range(10)]
    counts = push(urls, fake)
    assert counts["unisolated"] > 0
    assert counts["pushed"] + counts["rejected"] == 5000


def test_every_put_is_followed_by_the_write_interval(no_sleep):
    fake = FakeZia()
    push(good(9000) + ["invalid.example.com\\a"], fake)
    assert no_sleep.count(zs.PUT_INTERVAL_SECONDS) == len(fake.calls) == 3


def test_quota_counts_other_categories_and_fills_what_still_fits(rejected_log):
    fake = FakeZia(quota=25000, used_elsewhere=24000)
    counts = push(good(3000), fake)
    assert counts["pushed"] == 1000 and counts["quota_skipped"] == 2000
    assert counts["skipped_urls"] == good(3000)[1000:], "skipped URLs are returned, for a retry"
    assert len(fake.stored) == 1000
    assert "custom URL quota full" in rejected_log()


def test_quota_full_with_no_room_skips_without_retrying():
    fake = FakeZia(quota=25000, used_elsewhere=25000)
    counts = push(good(12000), fake)
    assert counts["pushed"] == 0 and counts["quota_skipped"] == 12000
    assert len(fake.calls) == 1


def test_remove_removes_and_reports_entries_it_cannot_remove(rejected_log):
    stored = set(good(10)) | {"legacy.example.com/&amp;x"}
    fake = FakeZia(stored=stored)
    counts = push(sorted(stored), fake, remove=True)
    assert fake.calls[0][0] == "REMOVE_FROM_LIST"
    assert fake.stored == {"legacy.example.com/&amp;x"}
    assert counts["pushed"] == 10 and counts["rejected"] == 1
    assert "could not remove (still in the category)" in rejected_log()


@responses.activate
def test_a_2xx_without_a_json_body_is_not_counted_as_accepted():
    responses.add(responses.PUT, f"{PUT}?action=ADD_TO_LIST", status=200, body="<html>maintenance</html>")
    with pytest.raises(RuntimeError, match="without a JSON body"):
        zs.push_indicators("live", "CUSTOM_01", {"urls": good(3)}, False)


@responses.activate
def test_unexpected_errors_still_stop_the_run():
    responses.add(responses.PUT, f"{PUT}?action=ADD_TO_LIST", status=404, json={"message": "not found"})
    with pytest.raises(Exception, match="404"):
        zs.push_indicators("live", "CUSTOM_01", {"urls": good(3)}, False)


def test_named_parsing():
    msg = "Invalid urls [a.example.com, b.example.com/x, y]"
    assert sorted(zs._named_invalid_urls(msg, ["a.example.com", "b.example.com/x", "c.example.com"])) == \
        ["a.example.com", "b.example.com/x"]
    assert zs._named_invalid_urls("URLs must not contain HTML content", ["a.example.com"]) == []
    assert zs._named_invalid_urls(json.loads(json.dumps({"m": "Invalid urls [a\\b]"}))["m"], ["a\\b"]) == ["a\\b"]


def test_quota_room_parsing():
    msg = ("Exceeded the overall url limit of 25000. With the addition of 5000 new urls, "
           "the url count would become 25451.")
    assert zs._quota_room(msg) == 4549
    assert zs._quota_room("something else") is None


def test_halving_uses_the_whole_unnamed_budget_before_giving_up(monkeypatch):
    # One offender among 8 URLs needs 4 unnamed rejections (8, 4, 2, 1 URLs).
    # With a budget of 3 the last split still happens, so the offender is isolated.
    monkeypatch.setattr(zs, "PUT_CHUNK_SIZE", 8)
    monkeypatch.setattr(zs, "MAX_UNNAMED_REJECTIONS", 3)
    fake = FakeZia()
    counts = push(good(7) + ["e.example.com/&amp;"], fake)
    assert counts == {"pushed": 7, "rejected": 1, "unisolated": 0, "quota_skipped": 0,
                      "rejected_urls": ["e.example.com/&amp;"], "skipped_urls": []}


def test_the_firewall_budget_isolates_an_offender_in_a_full_chunk(no_sleep):
    # One script-like URL among 5,000 takes about 14 refusals to isolate; the
    # default budget must allow that, or innocent URLs are set aside with it.
    fake = FakeZia()
    counts = push(good(4999) + ["w.example.com/?onerror=1"], fake)
    assert counts["unisolated"] == 0
    assert counts["rejected_urls"] == ["w.example.com/?onerror=1"] and counts["pushed"] == 4999
