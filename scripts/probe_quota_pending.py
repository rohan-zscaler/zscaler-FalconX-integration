"""
probe_quota_pending.py
Do pending (not yet activated) removals still count against the custom URL quota?

Steps, all in one throwaway ProbeTest-* category and one session:
1. ADD N URLs, then activate.
2. REMOVE all N; status is PENDING.
3. Record urlQuota, then ADD N different URLs.
   - If this returns 403 quota-full, pending removals still hold their slots, so a
     remove-then-add run can't refill the category before activation.
   - If it succeeds, removals free quota immediately.
4. Clean up: delete the category, then activate.

N is chosen so that 2N exceeds the remaining quota but N alone fits.

Usage: .venv/bin/python scripts/probe_quota_pending.py --confirm-host <zia host>
"""
import argparse
import json
import sys
import time

import _common as c
import zia_probe as zp


def quota(z):
    resp, _ = z.request("GET", "/urlCategories/urlQuota")
    return resp.json()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--config")
    args = p.parse_args()
    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    z = c.ZiaClient("legacy", "quota-pending")
    z.login()
    if zp.status(z)[1] != "ACTIVE":
        print("tenant not ACTIVE at start; aborting")
        return 1
    q0 = quota(z)
    remaining = int(q0["remainingUrlsQuota"])
    n = (remaining // 2) + 1000          # 2n > remaining, n < remaining
    n = min(n, remaining - 500)
    print(f"quota at start: {q0}; N = {n}")
    z, cat = zp.ensure_probe_category(z, "quota-pending")
    first = [f"q1-{i}.probe-quota.example.com" for i in range(n)]
    second = [f"q2-{i}.probe-quota.example.com" for i in range(n)]

    def put_all(urls, action):
        results = []
        for i in range(0, len(urls), 5000):
            zp.pace_write()
            payload = zp.put_payload(cat["configuredName"], urls[i:i + 5000])
            resp, info = z.request("PUT", f"/urlCategories/{cat['id']}?action={action}", data=json.dumps(payload))
            results.append((resp.status_code, c.scrub(resp.text)[:300] if not resp.ok else ""))
            if not resp.ok:
                break
        return results

    print("1. ADD first set:", put_all(first, "ADD_TO_LIST")[-1])
    zp.pace_write(); z.request("POST", "/status/activate")
    print("   after activate:", quota(z), zp.status(z)[1])
    print("2. REMOVE first set:", put_all(first, "REMOVE_FROM_LIST")[-1])
    print("   status:", zp.status(z)[1], " quota with removals pending:", quota(z))
    r = put_all(second, "ADD_TO_LIST")
    verdict = ("PENDING REMOVALS STILL COUNT against the quota" if any(s == 403 for s, _ in r)
               else "removals free quota immediately (before activation)")
    print("3. ADD second set:", r)
    print("   VERDICT:", verdict)
    print("   quota now:", quota(z), zp.status(z)[1])
    zp.pace_write(); _, di = z.request("DELETE", f"/urlCategories/{cat['id']}")
    zp.pace_write(); z.request("POST", "/status/activate")
    print("4. cleanup: delete", di["status"], " quota:", quota(z), " status:", zp.status(z)[1])
    z.logout()
    c.write_out("probe-quota-pending-legacy", {"n": n, "add_second": r, "verdict": verdict, "log": z.log})
    return 0


if __name__ == "__main__":
    sys.exit(main())
