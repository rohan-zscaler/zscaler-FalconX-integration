"""
probe_prefilter.py
Which of the forms the PR 0 prefilter drops does ZIA actually reject?

Sends one URL per PUT (paced at 1 s) to a throwaway ProbeTest-* category, then
deletes the category and activates. The WAF-like cases run last and stop at the
first 406 streak, so the API firewall isn't hammered.

Usage: .venv/bin/python scripts/probe_prefilter.py --confirm-host <zia host>
"""
import argparse
import json
import sys

import _common as c
import zia_probe as zp

CASES = [
    # entity-like forms (HTML_ENTITY_RE)
    ("entity_copy_query", "pf1.probe-pf.example.com/a?x=1&copy;2"),
    ("entity_like_act", "pf2.probe-pf.example.com/?mod&act;id=3"),
    ("entity_numeric_semicolon_less", "pf3.probe-pf.example.com/a&#47b"),
    ("amp_then_semicolon_far", "pf4.probe-pf.example.com/?a=1&b=2;c=3"),
    ("unescaped_entity_target", "pf5.probe-pf.example.com/a?b=1&c=2"),
    # event-handler forms (WAF_TRIGGER_RE); onerror is known to 406
    ("onload", "pf6.probe-pf.example.com/?onload=cb"),
    ("onclick", "pf7.probe-pf.example.com/?onclick=1"),
    ("onmouseover", "pf8.probe-pf.example.com/?onmouseover=1"),
    ("onfocus", "pf9.probe-pf.example.com/?onfocus=1"),
    ("onsubmit", "pf10.probe-pf.example.com/?onsubmit=1"),
    ("onabort", "pf11.probe-pf.example.com/?onabort=1"),
    ("once_not_handler", "pf12.probe-pf.example.com/?once=1"),
    ("javascript_colon", "pf13.probe-pf.example.com/?u=javascript:alert(1)"),
]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--config")
    args = p.parse_args()
    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    z = c.ZiaClient("legacy", "prefilter")
    z.login()
    if zp.status(z)[1] != "ACTIVE":
        print("tenant not ACTIVE at start; aborting")
        return 1
    z, cat = zp.ensure_probe_category(z, "prefilter")
    results = []
    consecutive_406 = 0
    for label, url in CASES:
        if consecutive_406 >= 3:
            results.append({"label": label, "url": url, "status": "skipped (406 streak)"})
            continue
        z = zp.fresh(z)
        zp.pace_write()
        resp, info = z.request("PUT", f"/urlCategories/{cat['id']}?action=ADD_TO_LIST",
                               data=json.dumps(zp.put_payload(cat["configuredName"], [url])))
        consecutive_406 = consecutive_406 + 1 if resp.status_code == 406 else 0
        body = c.scrub(resp.text)[:200] if not resp.ok else ""
        results.append({"label": label, "url": url, "status": resp.status_code, "body": body})
        print(f"  {label:<30} {resp.status_code} {body}")
    z = zp.fresh(z)
    stored = zp.get_category(z, cat["id"]).get("urls") or []
    print("stored:", [u for u in stored if "probe-pf" in u])
    zp.pace_write(); _, di = z.request("DELETE", f"/urlCategories/{cat['id']}")
    zp.pace_write(); z.request("POST", "/status/activate")
    print("cleanup:", di["status"], zp.status(z)[1])
    z.logout()
    c.write_out("probe-prefilter-legacy", {"results": results, "stored": stored, "log": z.log})
    return 0


if __name__ == "__main__":
    sys.exit(main())
