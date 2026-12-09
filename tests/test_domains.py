"""[CROWDSTRIKE] type = domain or url,domain: the pull asks Falcon for those types (both in
one query), and a run pushes a domain as its bare host, the way it pushes a URL
indicator that has no path. A URL and a domain for one host become one entry."""
import re

import pytest

import intelbridge as ib
import indicators.indicators as ind
import zscaler.zscaler as zs
from test_dry_run import changes, dry
from test_falcon_pull import FakeFalcon, page
from test_preflight import Falcon, preflight
from test_update import run

FEED = ["domain_new1.example.com", "domain_NEW2.example.com.", "domain_kept.example.com",
        "domain_flagged.example.com", "domain_199.187.25.100", "domain_10.0.0.7", "domain_my_host.example.com",
        "url_http://new1.example.com/"]
PUSHED = {"new1.example.com", "new2.example.com", "kept.example.com", "199.187.25.100"}


def test_the_pull_asks_for_the_configured_type(monkeypatch):
    monkeypatch.setattr(ind, "limit", 3)
    for kind in ("url", "domain"):
        monkeypatch.setattr(ind, "cs_indicator_types", (kind,))
        falcon = FakeFalcon([page([f"{kind}_a{i}.example.com" for i in range(3)], 3)])
        pulled, complete = ind.get_all_indicators(falcon)
        assert re.fullmatch(rf"_marker:<='[0-9.]+'\+type:'{kind}'\+malicious_confidence:'high'",
                            falcon.calls[0]["filter"]), falcon.calls[0]["filter"]
        assert pulled == [f"{kind}_a{i}.example.com" for i in range(3)] and complete


def test_the_preflight_counts_domain_indicators(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "cs_indicator_types", ("domain",))
    falcon = Falcon(total=812345)
    code, _ = preflight(monkeypatch, falcon=falcon)
    assert code == 0
    assert falcon.calls[0] == ("QueryIntelIndicatorIds",
                               {"limit": 1, "filter": "type:'domain'+malicious_confidence:'high'"})
    assert "indicator type domain" in caplog.text
    assert "PASS Falcon API: the API client may read indicators; 812345 high-confidence domain indicators" \
        in caplog.text


def test_a_run_pushes_domains_as_bare_hosts_and_a_second_run_changes_nothing(monkeypatch, rejected_log):
    monkeypatch.setattr(ind, "cs_indicator_types", ("domain",))
    current = ["kept.example.com", "stale.example.com"]
    tenant, code = run(monkeypatch, current, feed_ids=FEED, flagged={"flagged.example.com"})
    assert code == 0 and tenant.actions() == ["ADD", "REMOVE", "ACTIVATE"]
    assert tenant.live == PUSHED | {zs.SEED_URL}
    assert "not pushed: not a public IP address" in rejected_log()
    assert "not pushed: invalid hostname" in rejected_log()
    # The next run finds the category as the first left it: nothing to add, remove or activate.
    tenant, code = run(monkeypatch, sorted(PUSHED), feed_ids=FEED, flagged={"flagged.example.com"})
    assert code == 0 and tenant.actions() == []


def test_a_dry_run_of_a_domain_feed_plans_and_changes_nothing(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "cs_indicator_types", ("domain",))
    tenant, code = dry(monkeypatch, ["kept.example.com", "stale.example.com"], feed_ids=FEED,
                       flagged={"flagged.example.com"})
    assert code == 0 and changes(tenant) == []
    for line in ("Kept: 1;", "New: 4 (1 already flagged by Zscaler, skipped; 3 would be added);", "Stale: 1;"):
        assert line in caplog.text, line


@pytest.mark.parametrize("raw, types", [
    (None, ("url",)), ("", ("url",)), ("url", ("url",)), ("domain", ("domain",)),
    ("url,domain", ("url", "domain")), (" Domain , URL ", ("url", "domain")), ("domain,url,domain", ("url", "domain")),
])
def test_type_takes_url_domain_or_both(raw, types):
    assert ind.indicator_types(raw) == types


@pytest.mark.parametrize("raw", ["ip_address", "url,ip_address", "url;domain", "urls"])
def test_a_type_the_bridge_cannot_push_stops_startup_and_names_the_setting(raw):
    with pytest.raises(ValueError, match=r"\[CROWDSTRIKE\] type must be url, domain or url,domain"):
        ind.indicator_types(raw)


def test_one_type_keeps_its_filter_and_both_use_the_list_form():
    assert ind.type_filter(("url",)) == "type:'url'"
    assert ind.type_filter(("domain",)) == "type:'domain'"
    assert ind.type_filter(("url", "domain")) == "type:['url','domain']"


def test_both_types_are_pulled_in_one_query_and_counted_by_type(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "limit", 4)
    monkeypatch.setattr(ind, "cs_indicator_types", ("url", "domain"))
    feed = ["url_http://a.example.com/x", "domain_b.example.com", "url_http://c.example.com/", "domain_d.example.com"]
    falcon = FakeFalcon([page(feed, 4)])
    pulled, complete = ind.get_all_indicators(falcon)
    assert pulled == feed and complete and len(falcon.calls) == 1
    assert re.fullmatch(r"_marker:<='[0-9.]+'\+type:\['url','domain'\]\+malicious_confidence:'high'",
                        falcon.calls[0]["filter"]), falcon.calls[0]["filter"]
    assert "Total indicators retrieved: 4 (2 url, 2 domain)" in caplog.text


def test_one_type_logs_no_breakdown(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "limit", 2)
    monkeypatch.setattr(ind, "cs_indicator_types", ("url",))
    ind.get_all_indicators(FakeFalcon([page(["url_a.example.com", "url_b.example.com"], 2)]))
    assert re.search(r"Total indicators retrieved: 2$", caplog.text, re.M), caplog.text


def test_the_preflight_counts_both_types_in_one_query(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "cs_indicator_types", ("url", "domain"))
    falcon = Falcon(total=1939355)
    code, _ = preflight(monkeypatch, falcon=falcon)
    assert code == 0
    assert falcon.calls[0] == ("QueryIntelIndicatorIds",
                               {"limit": 1, "filter": "type:['url','domain']+malicious_confidence:'high'"})
    assert "indicator type url, domain" in caplog.text
    assert "1939355 high-confidence url and domain indicators" in caplog.text


def test_a_run_of_both_types_fills_one_category_and_a_second_run_changes_nothing(monkeypatch):
    monkeypatch.setattr(ind, "cs_indicator_types", ("url", "domain"))
    feed = ["url_http://u1.example.com/a", "domain_d1.example.com", "url_http://d1.example.com/",
            "domain_d2.example.com", "url_https://u2.example.com/b?q=1"]
    pushed = {"u1.example.com/a", "d1.example.com", "d2.example.com", "u2.example.com/b?q=1"}
    tenant, code = run(monkeypatch, ["stale.example.com/x"], feed_ids=feed)
    assert code == 0 and tenant.actions() == ["ADD", "REMOVE", "ACTIVATE"]
    assert tenant.live == pushed | {zs.SEED_URL}
    tenant, code = run(monkeypatch, sorted(pushed), feed_ids=feed)
    assert code == 0 and tenant.actions() == []
