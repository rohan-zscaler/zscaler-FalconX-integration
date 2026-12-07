"""
probe_batch2.py
Close the remaining validator and scale unknowns raised by the adversarial review.
Error bodies are recorded in full here, not cut at 600 characters.

1. Multi-bad batches: does a 400 name every bad URL, and which error wins when
   the failure types are mixed?
2. Does REMOVE validate? REMOVE_FROM_LIST of absent URLs that ADD would reject.
3. Full-replace PUT (no action) as a removal fallback.
4. ADD/REMOVE latency and response size against a 20K-URL category.
5. Lowercase entries: stored and removable as sent.

Writes only to ProbeTest-* categories and deletes them at the end.

Usage: .venv/bin/python scripts/probe_batch2.py --confirm-host <zia host>
"""
import argparse
import json
import sys
import time

import _common as c
import zia_probe as zp


def put(z, cat, urls, action=None, full=False):
    """PUT one batch and return a summary with the scrubbed body in full."""
    zp.pace_write()
    path = f"/urlCategories/{cat['id']}" + (f"?action={action}" if action else "")
    payload = zp.put_payload(cat["configuredName"], urls)
    if full:
        payload = {**payload, "id": cat["id"]}
    started = time.monotonic()
    resp, info = z.request("PUT", path, data=json.dumps(payload))
    return {"status": resp.status_code, "elapsed_s": round(time.monotonic() - started, 2),
            "bytes": len(resp.content or b""), "body": c.scrub(resp.text or "") if not resp.ok else None}


def named(body, urls):
    """The URLs from ``urls`` that appear verbatim in the error body."""
    return [u for u in urls if body and u in body]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--config")
    args = p.parse_args()
    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    out = {}
    z = c.ZiaClient("legacy", "batch2")
    z.login()
    z, cat = zp.ensure_probe_category(z, "batch2")

    print("== 1. multi-bad batches")
    goods = [f"good{i}.probe-b2.example.com/x" for i in range(7)]
    bad_named = ["http://scheme.probe-b2.example.com/x", "bs.probe-b2.example.com\\a",
                 "long.probe-b2.example.com/" + "a" * 1100]
    bad_entity = ["ent.probe-b2.example.com/a?b=1&amp;c=2"]
    cases = {
        "3 named-type bad + 7 good": goods + bad_named,
        "entity + 2 named-type bad + 7 good": goods + bad_entity + bad_named[:2],
        "entity only + 7 good": goods + bad_entity,
    }
    out["multi_bad"] = {}
    for label, batch in cases.items():
        z = zp.fresh(z)
        r = put(z, cat, batch, "ADD_TO_LIST")
        bad = [u for u in batch if u not in goods]
        r["bad_sent"] = bad
        r["bad_named_verbatim"] = named(r["body"], bad)
        out["multi_bad"][label] = r
        print(f"  {label:<38} {r['status']} named {len(r['bad_named_verbatim'])}/{len(bad)}  body={r['body'][:300] if r['body'] else ''}")

    print("== 2. does REMOVE validate? (all URLs absent from the category)")
    out["remove_validation"] = {}
    for label, u in {"scheme": "http://absent.probe-b2.example.com/x", "entity": "absent.probe-b2.example.com/?a&amp;b",
                     "backslash": "absent.probe-b2.example.com\\x", "valid": "absent-valid.probe-b2.example.com/x"}.items():
        z = zp.fresh(z)
        r = put(z, cat, [u], "REMOVE_FROM_LIST")
        out["remove_validation"][label] = r
        print(f"  REMOVE absent {label:<10} {r['status']} {r['body'][:200] if r['body'] else ''}")

    print("== 3. full-replace PUT as a removal fallback")
    z = zp.fresh(z)
    put(z, cat, ["keep.probe-b2.example.com", "drop.probe-b2.example.com"], "ADD_TO_LIST")
    before = sorted(zp.get_category(z, cat["id"]).get("urls") or [])
    z = zp.fresh(z)
    r = put(z, cat, [zp.SEED, "keep.probe-b2.example.com"], full=True)
    after = sorted(zp.get_category(z, cat["id"]).get("urls") or [])
    out["full_replace"] = {"put": r, "before": before, "after": after}
    print(f"  full PUT {r['status']}: before={before} after={after}")

    print("== 4. latency and response size against a 20K category")
    z = zp.fresh(z)
    z, big = zp.ensure_probe_category(z, "batch2-scale")
    base = [f"b{i}.probe-b2s.example.com/p" for i in range(20000)]
    for part in (base[:10000], base[10000:]):
        z = zp.fresh(z, max_age=120)
        put(z, big, part, "ADD_TO_LIST")
    out["scale"] = []
    for n in (100, 1000, 5000):
        extra = [f"x{n}-{i}.probe-b2s.example.com/q" for i in range(n)]
        z = zp.fresh(z, max_age=120)
        add = put(z, big, extra, "ADD_TO_LIST")
        z = zp.fresh(z, max_age=120)
        rem = put(z, big, extra, "REMOVE_FROM_LIST")
        row = {"n": n, "add_s": add["elapsed_s"], "add_status": add["status"], "add_response_bytes": add["bytes"],
               "remove_s": rem["elapsed_s"], "remove_status": rem["status"], "remove_response_bytes": rem["bytes"]}
        out["scale"].append(row)
        print(f"  into 20K: n={n:<5} ADD {add['status']} {add['elapsed_s']}s {add['bytes']}B | "
              f"REMOVE {rem['status']} {rem['elapsed_s']}s {rem['bytes']}B")

    print("== 5. lowercase entries")
    z = zp.fresh(z)
    lc = ["lc.probe-b2.example.com/abc/def", "203.0.113.90"]
    a = put(z, cat, lc, "ADD_TO_LIST")
    stored = zp.get_category(z, cat["id"]).get("urls") or []
    z = zp.fresh(z)
    rm = put(z, cat, lc, "REMOVE_FROM_LIST")
    stored_after = zp.get_category(z, cat["id"]).get("urls") or []
    out["lowercase"] = {"add": a["status"], "stored_present": all(u in stored for u in lc),
                        "remove": rm["status"], "gone_after_remove": not any(u in stored_after for u in lc)}
    print(f"  {out['lowercase']}")

    print("== cleanup")
    for x in (big, cat):
        z = zp.fresh(z, max_age=120)
        zp.pace_write()
        _, di = z.request("DELETE", f"/urlCategories/{x['id']}")
        print(f"  delete {x['configuredName']}: {di['status']}")
    zp.pace_write()
    z.request("POST", "/status/activate")
    resp, _ = z.request("GET", "/urlCategories/urlQuota")
    print("  quota:", resp.json(), " status:", zp.status(z)[1])
    z.logout()
    path = c.write_out("probe-batch2-legacy", {**out, "log": z.log})
    print(f"\nFull result: {path.relative_to(c.REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
