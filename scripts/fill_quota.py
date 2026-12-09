"""
fill_quota.py
Fill the tenant's custom URL quota, so that a bridge run meets a full quota.
For the scale test's second part.

1. Signs in (the config's auth_method, or --auth) and checks that nothing is
   pending.
2. Reads the free quota, creates the throwaway category "ProbeTest-<date>-fill"
   and adds placeholder URLs (f<i>.fill-<date>.probe.example.com) until only
   --leave slots are free, in PUTs of at most 10,000. It then activates, so the
   filler is live and isn't a pending change: a bridge run started meanwhile
   doesn't stop for it.
3. Waits for the stop file (or --max-minutes), reading /status every 60 s.
4. Deletes the category, activates, and signs out.

Usage (from the tooling worktree):
  .venv/bin/python scripts/fill_quota.py --config <config.ini> --confirm-host <host> [...] \
      --stop-file <path> [--leave 100] [--max-minutes 60]
"""
import argparse
import json
import pathlib
import sys
import time

import _common as c
import zia_probe as zp

PUT_MAX = 10000


def say(event, **fields):
    print(json.dumps({"at": c.utc_now(), "event": event, **fields}), flush=True)


def remaining(z):
    resp, info = z.request("GET", "/urlCategories/urlQuota")
    body = zp.out_json(resp)
    return (body or {}).get("remainingUrlsQuota") if isinstance(body, dict) else None


def activate(z):
    zp.pace_write()
    _, info = z.request("POST", "/status/activate")
    for _ in range(10):
        _, state, _ = zp.status(z)
        if state == "ACTIVE":
            return info["status"], state
        time.sleep(3)
    return info["status"], state


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config")
    p.add_argument("--auth", choices=("configured",) + c.AUTH_METHODS, default="configured")
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--stop-file", required=True)
    p.add_argument("--leave", type=int, default=100, help="free slots to leave (default 100)")
    p.add_argument("--max-minutes", type=float, default=60)
    args = p.parse_args()
    c.load_credentials(args.config)
    mode = c.auth_method() if args.auth == "configured" else args.auth
    c.confirm_hosts(c.ZiaClient(mode).hosts(), args.confirm_host)
    stop = pathlib.Path(args.stop_file)
    stop.unlink(missing_ok=True)
    z = c.ZiaClient(mode, "fill-quota")
    if z.login()["status"] != 200:
        say("login_failed")
        return 1
    _, state, _ = zp.status(z)
    if state != "ACTIVE":
        say("not_active_at_start", status=state, note="nothing created; wait for it to clear and retry")
        return 1
    free = remaining(z)
    if not isinstance(free, int):
        say("quota_unreadable")
        return 1
    fill = free - args.leave - 1          # the category's seed takes one slot
    say("quota_before", remaining=free, fill=max(fill, 0), leave=args.leave)
    if fill <= 0:
        say("nothing_to_fill")
        return 1
    name = f"{zp.PREFIX}{zp.DATE}-fill"
    if zp.find_category(z, name):
        say("category_exists", category=name, note="run zia_probe.py cleanup first")
        return 1
    body, info = zp.create_category(z, name)
    if info["status"] != 200 or not isinstance(body, dict) or "id" not in body:
        say("create_failed", status=info["status"])
        return 1
    cat_id = body["id"]
    added = 0
    try:
        while added < fill:
            n = min(PUT_MAX, fill - added)
            urls = [f"f{i}.fill-{zp.DATE}.probe.example.com" for i in range(added, added + n)]
            z = zp.fresh(z)
            _, info = zp.put_urls(z, cat_id, name, urls, "ADD_TO_LIST")
            say("added", http=info["status"], urls=n, total=added + n)
            if info["status"] != 200:
                break
            added += n
        code, state = activate(z)
        say("filled", added=added, activate=code, status=state, remaining=remaining(z))
        print("\n>>> Run the bridge now. When you're done, create the stop file:\n"
              f">>>   touch {stop}\n", flush=True)
        started = time.monotonic()
        while not stop.exists():
            if time.monotonic() - started > args.max_minutes * 60:
                say("max_minutes_reached")
                break
            time.sleep(5)
            if int(time.monotonic() - started) % 60 < 5:
                z = zp.fresh(z)
                code, state, _ = zp.status(z)
                say("status", http=code, status=state)
    finally:
        z = zp.fresh(z)
        zp.pace_write()
        _, deleted = z.request("DELETE", f"/urlCategories/{cat_id}")
        code, state = activate(z)
        say("cleaned_up", deleted=deleted["status"], activate=code, status=state, remaining=remaining(z))
        if state == "ACTIVE":
            z.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
