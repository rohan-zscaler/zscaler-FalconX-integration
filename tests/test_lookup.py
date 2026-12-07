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


def test_flagged_urls_are_skipped_and_everything_else_pushed():
    modeled, skipped = zs.model_chunk([
        item("clean.example.com"),
        {"url": "no-alert-key.example.com", "urlClassifications": ["MISCELLANEOUS_OR_UNKNOWN"]},
        {"url": "no-keys.example.com"},
        item("flagged.example.com", alert=True),
        {"urlClassifications": ["OTHER"]},
    ], ["clean.example.com", "no-alert-key.example.com", "no-keys.example.com", "flagged.example.com"])
    assert modeled == {"urls": ["clean.example.com", "no-alert-key.example.com", "no-keys.example.com"]}
    assert skipped == 1


def test_urls_missing_from_the_response_are_pushed():
    sent = ["a.example.com", "b.example.com", "B.example.com", "c.example.com"]
    modeled, _ = zs.model_chunk([item("a.example.com"), item("b.example.com")], sent)
    assert modeled == {"urls": ["a.example.com", "b.example.com", "c.example.com"]}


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


def test_urls_are_matched_the_way_lookup_echoes_them():
    # Live /urlLookup returns technoseal.co for technoseal.co/ (trailing slash dropped).
    sent = ["technoseal.co/", "Flagged.example.com/", "kept.example.com/a"]
    modeled, skipped = zs.model_chunk([item("technoseal.co"), item("flagged.example.com", alert=True),
                                       item("kept.example.com/a")], sent)
    assert modeled == {"urls": ["technoseal.co", "kept.example.com/a"]}
    assert skipped == 1  # the flagged URL is not pushed back as "missing"
