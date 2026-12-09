"""
probe_falcon_types.py
Read-only: can one Falcon query pull URL and domain indicators together, and
what is the mix? For the combined mode (URLs and domains in one run).

Only QueryIntelIndicatorIds is sent, with the bridge's own filter and paging
(newest first by _marker, Next-Page followed verbatim). Nothing is written
anywhere but scripts/out/.

1. Counts: the high-confidence total for type:'url', type:'domain' and each
   combined form tried below. A combined form works if its total is the sum.
2. Combined pull: up to --limit IDs with the first combined form that works,
   page by page. Checks: no repeated IDs, only url_ and domain_ IDs, the
   Next-Page filter on page 2+ still names both types, and how many of the
   newest N are domains, for several N.
3. Consistency: the newest N of each type pulled on its own. If the combined
   order is the same newest-first order, the combined newest N are all in the
   union of the two single-type newest-N lists.

Usage (from the tooling worktree):
  .venv/bin/python scripts/probe_falcon_types.py --config <config.ini> --confirm-host <falcon host> \
      [--limit 10000]
"""
import argparse
import sys
import time
import urllib.parse

import _common as c

COMBINED_FORMS = ["type:['url','domain']", "(type:'url',type:'domain')"]
HIGH = "malicious_confidence:'high'"
CUTS = (100, 500, 1000, 2000, 5000, 10000, 25000)


def say(msg):
    print(msg, flush=True)


def next_page_params(next_page):
    """The bridge's parsing of Next-Page (indicators._next_page_params): split on &, unquote."""
    params = {}
    for pair in urllib.parse.urlsplit(next_page).query.split("&"):
        if pair:
            key, _, value = pair.partition("=")
            params[urllib.parse.unquote(key)] = urllib.parse.unquote(value)
    return params


def count(falcon, type_filter):
    r = falcon.command("QueryIntelIndicatorIds", parameters={"limit": 1, "filter": f"{type_filter}+{HIGH}"})
    body = r.get("body") or {}
    total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
    errors = [e.get("message") for e in body.get("errors") or [] if isinstance(e, dict)]
    return {"filter": type_filter, "status": r.get("status_code"), "total": total, "errors": errors}


def pull(falcon, type_filter, limit):
    """The bridge's loop (indicators.get_all_indicators), recording each page."""
    params = {"limit": 1000, "sort": "_marker.desc",
              "filter": f"_marker:<='{time.time()}'+{type_filter}+{HIGH}"}
    ids, seen, pages, repeats = [], set(), [], 0
    while len(ids) < limit:
        params["limit"] = min(1000, limit - len(ids))
        r = falcon.command("QueryIntelIndicatorIds", parameters=params)
        body = r.get("body") or {}
        resources = body.get("resources") or []
        new = [i for i in resources if i not in seen]
        repeats += len(resources) - len(new)
        seen.update(new)
        ids.extend(new)
        next_page = (r.get("headers") or {}).get("Next-Page")
        pages.append({"status": r.get("status_code"), "filter_sent": params.get("filter"),
                      "returned": len(resources), "new": len(new),
                      "total": ((body.get("meta") or {}).get("pagination") or {}).get("total"),
                      "next_page_filter": next_page_params(next_page).get("filter") if next_page else None})
        if r.get("status_code") != 200 or not new or not next_page:
            break
        params = next_page_params(next_page)
    return ids[:limit], pages, repeats


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config")
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--limit", type=int, default=10000)
    args = p.parse_args()
    c.load_credentials(args.config)
    if c.missing(*c.FALCON_REQUIRED):
        sys.exit(f"Missing: {', '.join(c.missing(*c.FALCON_REQUIRED))}")
    c.confirm_hosts({"Falcon API": c.host_of(c.env("FALCON_BASE_URL", "https://api.crowdstrike.com"))},
                    args.confirm_host)
    falcon = c.falcon_client()
    out = {"started": c.utc_now(), "limit": args.limit}

    say("\n== 1. counts ==")
    counts = {t: count(falcon, f"type:'{t}'") for t in ("url", "domain")}
    for form in COMBINED_FORMS:
        counts[form] = count(falcon, form)
    for name, r in counts.items():
        say(f"  {name:<32} HTTP {r['status']}  total {r['total']}  {'; '.join(map(str, r['errors']))}")
    out["counts"] = counts
    both = (counts["url"]["total"] or 0) + (counts["domain"]["total"] or 0)
    working = [f for f in COMBINED_FORMS if counts[f]["status"] == 200 and counts[f]["total"] == both]
    say(f"  url + domain = {both}; combined forms whose total matches: {working or 'none'}")
    out["working_forms"] = working
    if not working:
        out["finished"] = c.utc_now()
        say(f"\nNo combined form matched. Full result: {c.write_out('probe-falcon-types', out)}")
        return 1

    form = working[0]
    say(f"\n== 2. combined pull with {form}, up to {args.limit} ==")
    ids, pages, repeats = pull(falcon, form, args.limit)
    kinds = {}
    for i in ids:
        kinds[i.split("_", 1)[0]] = kinds.get(i.split("_", 1)[0], 0) + 1
    later = [pg["filter_sent"] for pg in pages[1:]]
    both_named = all(("url" in f and "domain" in f) for f in later)
    say(f"  pages: {len(pages)}, IDs: {len(ids)}, repeated across pages: {repeats}, prefixes: {kinds}")
    say(f"  page 2+ filters still name both types: {both_named if later else 'n/a (one page)'}")
    if later:
        say(f"  page 2 filter as sent: {later[0][:160]}")
    mix = {}
    for n in CUTS:
        if n <= len(ids):
            d = sum(1 for i in ids[:n] if i.startswith("domain_"))
            mix[n] = {"domain": d, "url": n - d}
            say(f"  newest {n:>6}: {d:>6} domain ({100 * d / n:5.1f}%), {n - d:>6} url")
    out.update(combined={"form": form, "pages": pages, "repeats": repeats, "prefixes": kinds,
                         "later_filters_name_both": both_named, "mix": mix})

    n = min(len(ids), 2000)
    say(f"\n== 3. consistency: the combined newest {n} against each type's newest {n} ==")
    url_ids, _, _ = pull(falcon, "type:'url'", n)
    dom_ids, _, _ = pull(falcon, "type:'domain'", n)
    outside = [i for i in ids[:n] if i not in set(url_ids) | set(dom_ids)]
    say(f"  combined newest {n} outside the union: {len(outside)} (0 means the same newest-first order)")
    out["consistency"] = {"n": n, "outside_union": len(outside), "examples": outside[:5]}

    out["finished"] = c.utc_now()
    say(f"\nFull result: {c.write_out('probe-falcon-types', out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
