"""
recon.py
Read-only reconnaissance against the live Falcon and ZIA tenants.

Nothing here writes to either tenant. On the ZIA side it only issues GETs,
plus the session login and logout in legacy mode. The logout is skipped when
/status shows pending changes, so this run never activates anyone's work.

Falcon side:
  - Pulls indicator IDs twice from the same starting marker: once with the
    integration's current pagination (Next-Page marker truncated to 10
    characters) and once following the Next-Page filter verbatim. Compares the
    two for skipped and repeated IDs.
  - Measures duplicates after the current normalization and after a
    scheme/port-aware draft canonicalization, and counts the URL features
    that matter to ZIA's validator.
  - Saves the raw IDs as a local corpus in scripts/out/ (git-excluded).

ZIA side, with the configured auth method (or --auth legacy|zidentity|both):
  - Reads /status, /urlCategories/urlQuota, /advancedSettings (session
    timeout), /urlCategories/lite, the target category and the full
    custom-category listing that the integration uses today. Records timings,
    sizes and the shapes of the responses.

Credentials are read from config.ini at the repo root (see scripts/_common.py).

Usage (from the repo root):
  .venv/bin/python scripts/recon.py                      # lists the hosts, sends nothing
  .venv/bin/python scripts/recon.py --confirm-host <h> ...
"""
import argparse
import collections
import datetime
import ipaddress
import math
import re
import sys
import time
import urllib.parse
from typing import Any, Optional

import _common as c

# --- Replica of the current (fork tip 3d6dbf1) indicators.filter() --------------
FILE_RE = r"^url_file:"
PREFIX_RE = r"^.*?_"
HTTP_RE = r"(?<=//).*"
FINAL_RE = r"(?!.*[-_.]$)^(https?:\/\/)*[a-z0-9-]+(\.[a-z0-9-]+)+([\/\?][^\s<>\"']*)?$"
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def legacy_normalize(indicator_id: str) -> tuple[Optional[str], str]:
    """Apply the fork-tip filter() to one indicator ID.

    Returns:
        (normalized value or None, outcome label)
    """
    if re.search(FILE_RE, indicator_id):
        return None, "url_file_skipped"
    i = re.sub(PREFIX_RE, "", indicator_id)
    m = re.search(HTTP_RE, i)
    if m:
        i = m.group()
    i = i.split(":", 1)[0]
    try:
        i.encode("ascii")
    except UnicodeEncodeError:
        return None, "non_ascii"
    if not re.search(FINAL_RE, i, re.IGNORECASE):
        return None, "regex"
    host = i.split("/", 1)[0]
    try:
        if any(ipaddress.ip_address(host) in n for n in PRIVATE):
            return None, "rfc1918"
    except ValueError:
        pass
    return i, "prepared"


# --- Draft canonicalization (for comparison only; the real one lands in PR 3) ----
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
ENTITY_RE = re.compile(r"&(#\d+|#x[0-9a-f]+|[a-z]{2,8});", re.IGNORECASE)


def strip_type_prefix(indicator_id: str) -> str:
    """Remove the Falcon '<type>_' prefix from an indicator ID."""
    return indicator_id.split("_", 1)[1] if "_" in indicator_id else indicator_id


def draft_canonical(value: str) -> Optional[str]:
    """host[/path][?query], lower-case host, no scheme/port/fragment; None if unparseable."""
    try:
        parts = urllib.parse.urlsplit(value if SCHEME_RE.match(value) else "http://" + value)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return None
    if not host:
        return None
    out = host + parts.path
    if parts.query:
        out += "?" + parts.query
    return out


def features(value: str) -> list[str]:
    """Feature labels for one raw indicator value (type prefix already removed)."""
    f = []
    has_scheme = bool(SCHEME_RE.match(value))
    try:
        parts = urllib.parse.urlsplit(value if has_scheme else "http://" + value)
        port = parts.port
    except ValueError:
        return ["unparseable"]
    if has_scheme:
        f.append("scheme_" + value.split(":", 1)[0].lower())
    if port is not None:
        f.append("port")
        if parts.path not in ("", "/") or parts.query:
            f.append("port_with_path")  # current split(':') drops the whole path
    if parts.query:
        f.append("query")
        if "//" in parts.query:
            f.append("double_slash_in_query")
        if ":" in parts.query:
            f.append("colon_in_query")  # current split(':') truncates here
    if parts.fragment:
        f.append("fragment")
    if "@" in parts.netloc:
        f.append("userinfo")
    if parts.netloc.startswith("["):
        f.append("ipv6")
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
        f.append("ip_host")
    except ValueError:
        pass
    netloc_host = parts.netloc.rsplit("@", 1)[-1].split(":", 1)[0]
    if netloc_host != netloc_host.lower():
        f.append("uppercase_host")
    if ENTITY_RE.search(value):
        f.append("html_entity")
    if any(ch in value for ch in "[]()"):
        f.append("brackets_parens")
    if any(ch in value for ch in "<>\"'"):
        f.append("angle_or_quote")
    if re.search(r"\s", value):
        f.append("whitespace")
    if "%" in value:
        f.append("percent_encoded")
    if not value.isascii():
        f.append("non_ascii")
    if re.search(r"\.html?$", parts.path, re.IGNORECASE):
        f.append("html_path")
    if parts.path == "/" and not parts.query:
        f.append("trailing_slash_only")
    if len(value) > 1024:
        f.append("len_gt_1024")
    elif len(value) > 255:
        f.append("len_gt_255")
    return f


def duplicate_count(values: list) -> int:
    """How many entries are repeats of an earlier entry."""
    return len(values) - len(set(values))


# --- Falcon ------------------------------------------------------------------------
def _pull(falcon, limit: int, ind_type: str, start_marker: str, verbatim: bool) -> dict[str, Any]:
    """Page through QueryIntelIndicatorIds the current way or following Next-Page verbatim."""
    params = {"limit": 1000, "sort": "_marker.desc",
              "filter": f"_marker:<='{start_marker}'+type:'{ind_type}'+malicious_confidence:'high'"}
    ids: list[str] = []
    pages: list[dict[str, Any]] = []
    max_pages = math.ceil(limit / 1000) + 5
    while len(ids) < limit and len(pages) < max_pages:
        started = time.monotonic()
        r = falcon.command("QueryIntelIndicatorIds", parameters=params)
        resources = (r.get("body") or {}).get("resources") or []
        page: dict[str, Any] = {"status": r["status_code"], "n": len(resources),
                                "elapsed_s": round(time.monotonic() - started, 2)}
        pages.append(page)
        if r["status_code"] != 200:
            # The integration's loop never exits here (it sets total=0 and keeps
            # calling); recon stops so it cannot hammer the API.
            page["errors"] = (r.get("body") or {}).get("errors")
            break
        ids.extend(resources)
        page["total"] = r["body"]["meta"].get("pagination", {}).get("total")
        nxt = (r.get("headers") or {}).get("Next-Page")
        if not nxt:
            page["next_page"] = None
            break
        if len(pages) <= 2:
            page["next_page_unquoted"] = urllib.parse.unquote(nxt)
        if verbatim:
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(nxt).query))
        else:
            try:
                marker = urllib.parse.unquote(nxt).split("+")[2].split("'")[1][:10]
            except IndexError as err:
                page["marker_parse_error"] = str(err)
                break
            page["marker_out"] = marker
            params = {"limit": 1000, "sort": "_marker.desc",
                      "filter": f"_marker:<='{marker}'+type:'{ind_type}'+malicious_confidence:'high'"}
    return {"ids": ids, "pages": pages}


def falcon_recon(limit: int, ind_type: str) -> dict[str, Any]:
    """Run both pulls from one starting marker and analyze the results."""
    start_marker = str(datetime.datetime.now().timestamp())
    result: dict[str, Any] = {"start_marker": start_marker, "limit": limit, "type": ind_type}
    falcon = c.falcon_client()
    current = _pull(falcon, limit, ind_type, start_marker, verbatim=False)
    verbatim = _pull(falcon, limit, ind_type, start_marker, verbatim=True)
    cur_ids, ver_ids = current["ids"], verbatim["ids"]
    result["current"] = {"pages": current["pages"], "n": len(cur_ids),
                         "duplicate_ids": duplicate_count(cur_ids)}
    result["verbatim"] = {"pages": verbatim["pages"], "n": len(ver_ids),
                          "duplicate_ids": duplicate_count(ver_ids)}
    result["only_in_current"] = len(set(cur_ids) - set(ver_ids))
    result["only_in_verbatim"] = len(set(ver_ids) - set(cur_ids))

    # Normalization analysis on the current pull (what the integration would see).
    outcomes = collections.Counter()
    prepared = []
    for i in cur_ids:
        value, outcome = legacy_normalize(i)
        outcomes[outcome] += 1
        if value is not None:
            prepared.append(value)
    raw_values = [strip_type_prefix(i) for i in cur_ids if not re.search(FILE_RE, i)]
    canon = [v for v in (draft_canonical(x) for x in raw_values) if v is not None]
    feats = collections.Counter(f for v in raw_values for f in features(v))
    # Cases where the current normalization shortens the URL beyond scheme/port.
    truncated = 0
    for i in cur_ids:
        value, _ = legacy_normalize(i)
        dc = draft_canonical(strip_type_prefix(i))
        if value is not None and dc is not None and len(value) < len(dc) and dc.startswith(value.lower()):
            truncated += 1
    lengths = sorted(len(v) for v in raw_values) or [0]
    result["normalization"] = {
        "legacy_outcomes": dict(outcomes),
        "legacy_prepared": len(prepared),
        "legacy_prepared_duplicates": duplicate_count(prepared),
        "legacy_truncated_vs_draft": truncated,
        "draft_canonical": len(canon),
        "draft_canonical_duplicates": duplicate_count(canon),
        "draft_unparseable": len(raw_values) - len(canon),
        "features": dict(feats.most_common()),
        "length_max": lengths[-1],
        "length_p99": lengths[int(len(lengths) * 0.99) - 1] if len(lengths) > 1 else lengths[0],
    }
    corpus = c.write_out("falcon-corpus", {"current": cur_ids, "verbatim": ver_ids})
    result["corpus_file"] = str(corpus.relative_to(c.REPO))
    return result


# --- ZIA ---------------------------------------------------------------------------
def _json(resp) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def zia_recon(mode: str, category: str) -> dict[str, Any]:
    """Read-only pass over the ZIA endpoints the integration depends on."""
    z = c.ZiaClient(mode)
    out: dict[str, Any] = {"mode": mode, "api_base_host": c.host_of(z.base)}
    login = z.login()
    out["login"] = login
    if login["status"] != 200:
        out["log"] = z.log
        return out

    resp, _ = z.request("GET", "/status")
    out["status_before"] = _json(resp)

    resp, _ = z.request("GET", "/urlCategories/urlQuota")
    out["url_quota"] = _json(resp) if resp.ok else None

    resp, _ = z.request("GET", "/advancedSettings")
    adv = _json(resp) if resp.ok else None
    if isinstance(adv, dict):
        out["advanced_settings"] = {
            "n_keys": len(adv),
            "session_or_timeout_keys": {k: v for k, v in adv.items()
                                        if re.search(r"session|timeout", k, re.IGNORECASE)},
        }

    resp, _ = z.request("GET", "/urlCategories/lite")
    lite = _json(resp) if resp.ok else None
    target = None
    if isinstance(lite, list):
        custom = [x for x in lite if x.get("customCategory") or str(x.get("id", "")).startswith("CUSTOM_")]
        out["lite"] = {"n_total": len(lite), "item_keys": sorted(lite[0]) if lite else [],
                       "custom": [{k: x.get(k) for k in ("id", "configuredName", "type", "superCategory")}
                                  for x in custom]}
        target = next((x for x in custom if x.get("configuredName") == category), None)

    if target:
        resp, _ = z.request("GET", f"/urlCategories/{target['id']}")
        detail = _json(resp) if resp.ok else None
        if isinstance(detail, dict):
            urls = detail.get("urls") or []
            out["target_category"] = {
                "id": target["id"], "keys": sorted(detail),
                "n_urls": len(urls), "n_db_categorized": len(detail.get("dbCategorizedUrls") or []),
                "first_url": urls[0] if urls else None,
                "url_features": dict(collections.Counter(f for u in urls for f in features(u)).most_common()),
                "duplicates": duplicate_count(urls),
                "other_fields": {k: detail.get(k) for k in ("type", "superCategory", "customCategory",
                                                           "editable", "customUrlsCount",
                                                           "urlsRetainingParentCategoryCount")
                                 if k in detail},
            }
            saved = c.write_out(f"zia-{mode}-category", {"id": target["id"], "urls": urls,
                                                          "dbCategorizedUrls": detail.get("dbCategorizedUrls")})
            out["target_category"]["urls_file"] = str(saved.relative_to(c.REPO))
    else:
        out["target_category"] = None

    # The integration's current way of finding its category: every custom category, with every URL.
    resp, info = z.request("GET", "/urlCategories?customOnly=true")
    out["custom_only_listing"] = {"status": info["status"], "bytes": info["bytes"],
                                  "elapsed_s": info["elapsed_s"],
                                  "n": len(_json(resp) or []) if resp.ok else None}

    resp, _ = z.request("GET", "/status")
    out["status_after"] = _json(resp)

    if mode == "legacy":
        state = (out["status_after"] or {}).get("status")
        if state == "ACTIVE":
            out["logout"] = z.logout()
        else:
            out["logout"] = f"skipped: /status is {state!r}; logging out could activate pending changes"
    out["log"] = z.log
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--confirm-host", action="append", default=[], help="host the operator approved")
    parser.add_argument("--config", help="config.ini to read (default: run/config.ini, then config.ini)")
    parser.add_argument("--auth", choices=("configured", "legacy", "zidentity", "both"), default="configured",
                        help="ZIA auth method(s) to check (default: [ZSCALER] auth_method)")
    parser.add_argument("--falcon-limit", type=int, default=10000)
    parser.add_argument("--type", default="url", help="Falcon indicator type (default url)")
    parser.add_argument("--category", default="CrowdStrike")
    parser.add_argument("--skip-falcon", action="store_true")
    args = parser.parse_args()

    config_path = c.load_credentials(args.config)
    print(f"Config: {config_path}   [ZSCALER] auth_method = {c.auth_method()}")
    methods = {"configured": [c.auth_method()], "both": list(c.AUTH_METHODS)}.get(args.auth, [args.auth])
    plan: dict[str, bool] = {}
    targets: dict[str, str] = {}
    gaps = c.missing(*c.FALCON_REQUIRED)
    plan["falcon"] = not args.skip_falcon and not gaps
    if not args.skip_falcon and gaps:
        print(f"[falcon] skipped: {', '.join(gaps)} empty")
    for mode in c.AUTH_METHODS:
        gaps = c.missing(*c.AUTH_REQUIRED[mode])
        plan[mode] = mode in methods and not gaps
        if mode in methods and gaps:
            print(f"[{mode}] skipped: {', '.join(gaps)} empty")
    if plan["falcon"]:
        targets["Falcon API"] = c.host_of(c.env("FALCON_BASE_URL", "https://api.crowdstrike.com"))
    for mode in c.AUTH_METHODS:
        if plan[mode]:
            targets.update(c.ZiaClient(mode).hosts())
    if not targets:
        print("Nothing to do.")
        return 1
    c.confirm_hosts(targets, args.confirm_host)

    report: dict[str, Any] = {"started": c.utc_now(), "targets": targets,
                              "configured_auth_method": c.auth_method()}
    if plan["falcon"]:
        print("\n[falcon] pulling indicators (current pagination, then verbatim Next-Page) ...")
        report["falcon"] = falcon_recon(args.falcon_limit, args.type)
    for mode in c.AUTH_METHODS:
        if plan[mode]:
            print(f"\n[{mode}] read-only ZIA pass ...")
            try:
                report[mode] = zia_recon(mode, args.category)
            except Exception as err:  # keep the rest of the report
                report[mode] = {"error": c.scrub(f"{type(err).__name__}: {err}")}
    report["finished"] = c.utc_now()
    path = c.write_out("recon", report)
    print_summary(report)
    print(f"\nFull report: {path.relative_to(c.REPO)}")
    return 0


def print_summary(r: dict[str, Any]) -> None:
    """Print the headline numbers from a recon report."""
    f = r.get("falcon")
    if f:
        print("\n== Falcon ==")
        for k in ("current", "verbatim"):
            pages = f[k]["pages"]
            bad = [p for p in pages if p["status"] != 200]
            print(f"  {k:<9} ids={f[k]['n']:<7} dup_ids={f[k]['duplicate_ids']:<5} pages={len(pages)}"
                  f"{'  NON-200: ' + str(bad[0]) if bad else ''}")
        print(f"  only_in_current={f['only_in_current']}  only_in_verbatim={f['only_in_verbatim']}")
        n = f["normalization"]
        print(f"  legacy filter: {n['legacy_outcomes']}")
        print(f"  legacy prepared={n['legacy_prepared']} duplicates_after_normalization="
              f"{n['legacy_prepared_duplicates']} truncated_vs_draft={n['legacy_truncated_vs_draft']}")
        print(f"  draft canonical={n['draft_canonical']} duplicates={n['draft_canonical_duplicates']}"
              f" unparseable={n['draft_unparseable']}")
        print(f"  features: {n['features']}")
        print(f"  length max={n['length_max']} p99={n['length_p99']}  corpus: {f['corpus_file']}")
    for mode in c.AUTH_METHODS:
        z = r.get(mode)
        if not z:
            continue
        print(f"\n== ZIA {mode} ==")
        if "error" in z:
            print(f"  ERROR: {z['error']}")
            continue
        login = z["login"]
        print(f"  login: HTTP {login['status']} in {login['elapsed_s']}s"
              + (f"  expires_in={login.get('expires_in')}" if mode == "zidentity" else "")
              + (f"  set-cookie={login.get('set_cookie')}" if mode == "legacy" else "")
              + (f"  body={login.get('body')}" if login["status"] != 200 else ""))
        if login["status"] != 200:
            continue
        print(f"  status before/after: {z.get('status_before')} / {z.get('status_after')}")
        print(f"  url quota: {z.get('url_quota')}")
        print(f"  advanced settings: {z.get('advanced_settings', 'not readable')}")
        lite = z.get("lite") or {}
        print(f"  custom categories: {[x['configuredName'] for x in lite.get('custom', [])]}")
        t = z.get("target_category")
        if t:
            print(f"  target: id={t['id']} urls={t['n_urls']} db_categorized={t['n_db_categorized']} "
                  f"dups={t['duplicates']} first_url={t['first_url']!r}")
            print(f"  target url features: {t['url_features']}")
            print(f"  target other fields: {t['other_fields']}")
        else:
            print("  target category: not found")
        print(f"  customOnly listing (current code path): {z.get('custom_only_listing')}")
        print(f"  logout: {z.get('logout')}")
        non2xx = [e for e in z.get("log", []) if not 200 <= e.get("status", 0) < 300]
        for e in non2xx:
            print(f"  non-2xx: {e.get('path')} -> {e.get('status')} {e.get('body', '')[:200]}")


if __name__ == "__main__":
    sys.exit(main())
