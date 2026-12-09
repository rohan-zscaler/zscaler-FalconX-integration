"""[CROWDSTRIKE] type = domain: the pull asks Falcon for domain indicators, and a run
pushes each as its bare host, the way it pushes a URL indicator that has no path."""
import re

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
        monkeypatch.setattr(ind, "cs_indicator_type", kind)
        falcon = FakeFalcon([page([f"{kind}_a{i}.example.com" for i in range(3)], 3)])
        pulled, complete = ind.get_all_indicators(falcon)
        assert re.fullmatch(rf"_marker:<='[0-9.]+'\+type:'{kind}'\+malicious_confidence:'high'",
                            falcon.calls[0]["filter"]), falcon.calls[0]["filter"]
        assert pulled == [f"{kind}_a{i}.example.com" for i in range(3)] and complete


def test_the_preflight_counts_domain_indicators(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(ind, "cs_indicator_type", "domain")
    falcon = Falcon(total=812345)
    code, _ = preflight(monkeypatch, falcon=falcon)
    assert code == 0
    assert falcon.calls[0] == ("QueryIntelIndicatorIds",
                               {"limit": 1, "filter": "type:'domain'+malicious_confidence:'high'"})
    assert "indicator type domain" in caplog.text
    assert "PASS Falcon API: the API client may read indicators; 812345 high-confidence domain indicators" \
        in caplog.text


def test_a_run_pushes_domains_as_bare_hosts_and_a_second_run_changes_nothing(monkeypatch, rejected_log):
    monkeypatch.setattr(ind, "cs_indicator_type", "domain")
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
    monkeypatch.setattr(ind, "cs_indicator_type", "domain")
    tenant, code = dry(monkeypatch, ["kept.example.com", "stale.example.com"], feed_ids=FEED,
                       flagged={"flagged.example.com"})
    assert code == 0 and changes(tenant) == []
    for line in ("Kept: 1;", "New: 4 (1 already flagged by Zscaler, skipped; 3 would be added);", "Stale: 1;"):
        assert line in caplog.text, line
