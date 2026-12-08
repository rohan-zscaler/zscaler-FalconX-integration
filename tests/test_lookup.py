"""URL lookups: paced, and no lookup outcome may make indicators disappear."""
import os
import subprocess
import sys
import textwrap

import pytest
import responses

import zscaler.zscaler as zs
from conftest import REPO, ZIA

LOOKUP = f"{ZIA}/api/v1/urlLookup"


def item(url, alert=False):
    return {"url": url, "urlClassifications": ["OTHER"],
            "urlClassificationsWithSecurityAlert": ["MALWARE_SITE"] if alert else []}


@responses.activate
def test_lookups_are_paced_between_calls_not_after_the_last(no_sleep):
    for _ in range(3):
        responses.add(responses.POST, LOOKUP, json=[])
    zs.look_up_indicators([f"u{i}.example.com" for i in range(250)], "live")  # 3 chunks of up to 100
    assert no_sleep == [zs.LOOKUP_INTERVAL_SECONDS] * 2
    assert zs.LOOKUP_INTERVAL_SECONDS == zs.DEFAULT_LOOKUP_INTERVAL_SECONDS == 10.0


def test_lookup_interval_from_config_is_used(tmp_path):
    """A [ZSCALER] lookup_interval in config.ini reaches LOOKUP_INTERVAL_SECONDS (fresh interpreter)."""
    (tmp_path / "config.ini").write_text(textwrap.dedent(f"""
        [CROWDSTRIKE]
        client=c
        secret=s
        base_url=https://api.example.com
        limit=10
        [ZSCALER]
        hostname={ZIA}
        username=u
        password=p
        token=abcdefghijklmnop
        lookup_interval=2.5
        [CHRON]
        disable_loop=1
        [LOG]
        log_indicators=0
        """))
    code = "import zscaler.zscaler as zs; print(zs.LOOKUP_INTERVAL_SECONDS)"
    out = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": str(REPO / "intelbridge")})
    assert out.stdout.strip() == "2.5", out.stderr


@pytest.mark.parametrize("raw, ok", [("", True), ("0", True), ("12", True), ("-1", False), ("soon", False),
                                     ("inf", False), ("nan", False)])
def test_lookup_interval_must_be_a_finite_non_negative_number(raw, ok):
    if ok:
        zs._lookup_interval({"lookup_interval": raw})
    else:
        with pytest.raises(ValueError, match="lookup_interval"):
            zs._lookup_interval({"lookup_interval": raw})


def test_verdicts_flag_only_security_alerts_and_never_drop_a_sent_url():
    verdicts = zs.lookup_verdicts([
        item("clean.example.com"),
        {"url": "no-alert-key.example.com", "urlClassifications": ["MISCELLANEOUS_OR_UNKNOWN"]},
        {"url": "no-keys.example.com"},
        item("flagged.example.com", alert=True),
        {"urlClassifications": ["OTHER"]},
    ], ["clean.example.com", "no-alert-key.example.com", "no-keys.example.com", "flagged.example.com",
        "missing.example.com"])
    assert verdicts == {"clean.example.com": False, "no-alert-key.example.com": False, "no-keys.example.com": False,
                        "flagged.example.com": True, "missing.example.com": False}


def test_verdicts_match_urls_the_way_lookup_echoes_them():
    # Live /urlLookup returns technoseal.co for technoseal.co/ and lower-cases.
    verdicts = zs.lookup_verdicts([item("technoseal.co"), item("flagged.example.com/x", alert=True)],
                                  ["technoseal.co/", "Flagged.example.com/x/"])
    assert verdicts == {"technoseal.co/": False, "Flagged.example.com/x/": True}


@responses.activate
def test_flagged_urls_are_skipped_and_the_rest_pushed_in_order():
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com"), item("b.example.com", alert=True),
                                                item("c.example.com")])
    ingestable, skipped, _ = zs.look_up_indicators(["a.example.com", "b.example.com", "c.example.com"], "live")
    assert ingestable == {"urls": ["a.example.com", "c.example.com"]} and skipped == 1


@responses.activate
def test_a_non_list_response_pushes_the_chunk():
    responses.add(responses.POST, LOOKUP, json={"code": "UNEXPECTED"})
    ingestable, _, _ = zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    assert ingestable == {"urls": ["a.example.com", "b.example.com"]}


@responses.activate
def test_a_lookup_400_pushes_the_chunk_instead_of_dropping_it():
    responses.add(responses.POST, LOOKUP, status=400, json={"code": "INVALID_INPUT_ARGUMENT"})
    ingestable, _, _ = zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    assert ingestable == {"urls": ["a.example.com", "b.example.com"]}


@responses.activate
def test_verdicts_are_cached_and_not_looked_up_again(workdir):
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com"), item("b.example.com", alert=True)])
    zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    assert len(responses.calls) == 1
    ingestable, skipped, _ = zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    assert len(responses.calls) == 1  # both from the cache
    assert ingestable == {"urls": ["a.example.com"]} and skipped == 1
    cache_file = workdir / "state" / "lookup_cache.json"
    assert oct(cache_file.stat().st_mode & 0o777) == "0o600"


@responses.activate
def test_only_uncached_urls_are_looked_up():
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com")])
    zs.look_up_indicators(["a.example.com"], "live")
    responses.add(responses.POST, LOOKUP, json=[item("b.example.com")])
    zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    import json
    assert json.loads(responses.calls[-1].request.body) == ["b.example.com"]


@responses.activate
def test_a_refused_lookup_is_not_cached():
    responses.add(responses.POST, LOOKUP, status=400, json={})
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com")])
    zs.look_up_indicators(["a.example.com"], "live")
    zs.look_up_indicators(["a.example.com"], "live")
    assert len(responses.calls) == 2


def test_expired_and_malformed_cache_entries_are_ignored(workdir):
    import json
    from zscaler import lookup_cache
    (workdir / "state").mkdir()
    (workdir / "state" / "lookup_cache.json").write_text(json.dumps({
        "fresh.example.com": {"flagged": True, "checked": 1_000_000},
        "old.example.com": {"flagged": True, "checked": 1_000_000 - 8 * 86400},
        "bad.example.com": {"flagged": "yes", "checked": 1_000_000},
    }))
    assert lookup_cache.load(7, now=1_000_000 + 60) == {"fresh.example.com": {"flagged": True, "checked": 1_000_000}}


def test_an_unreadable_cache_is_treated_as_empty(workdir, caplog):
    from zscaler import lookup_cache
    (workdir / "state").mkdir()
    (workdir / "state" / "lookup_cache.json").write_text("{not json")
    assert lookup_cache.load(7) == {}
    assert "Ignoring unreadable lookup cache" in caplog.text


@responses.activate
def test_cache_disabled_with_zero_days(monkeypatch, workdir):
    monkeypatch.setattr(zs, "LOOKUP_CACHE_DAYS", 0)
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com")])
    zs.look_up_indicators(["a.example.com"], "live")
    zs.look_up_indicators(["a.example.com"], "live")
    assert len(responses.calls) == 2
    assert not (workdir / "state" / "lookup_cache.json").exists()


@responses.activate
def test_skip_zscaler_flagged_false_makes_no_lookups(monkeypatch):
    monkeypatch.setattr(zs, "SKIP_ZSCALER_FLAGGED", False)
    ingestable, skipped, _ = zs.look_up_indicators(["a.example.com", "b.example.com"], "live")
    assert ingestable == {"urls": ["a.example.com", "b.example.com"]} and skipped == 0
    assert len(responses.calls) == 0


@pytest.mark.parametrize("raw, ok", [("", True), ("0", True), ("30", True), ("-1", False), ("week", False)])
def test_lookup_cache_days_must_be_a_whole_number(raw, ok):
    from zscaler import lookup_cache
    if ok:
        lookup_cache.ttl_days({"lookup_cache_days": raw})
    else:
        with pytest.raises(ValueError, match="lookup_cache_days"):
            lookup_cache.ttl_days({"lookup_cache_days": raw})


@responses.activate
def test_a_disabled_cache_is_not_read_even_if_a_file_exists(monkeypatch, workdir):
    import json
    (workdir / "state").mkdir()
    import time
    (workdir / "state" / "lookup_cache.json").write_text(json.dumps(
        {"a.example.com": {"flagged": True, "checked": int(time.time()) + 60}}))   # valid if read
    monkeypatch.setattr(zs, "LOOKUP_CACHE_DAYS", 0)
    responses.add(responses.POST, LOOKUP, json=[item("a.example.com")])
    ingestable, skipped, _ = zs.look_up_indicators(["a.example.com"], "live")
    assert len(responses.calls) == 1 and ingestable == {"urls": ["a.example.com"]}
