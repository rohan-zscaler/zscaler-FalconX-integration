"""
hold_pending.py
Hold one pending (not activated) change in ZIA, as the bridge's own admin, until a
stop file appears. For PR 1's live acceptance: a bridge run started meanwhile
must stop without changing or activating anything.

1. Signs in with the bridge's credentials (run/config.ini) and checks that
   nothing is pending.
2. Creates a throwaway category "ProbeTest-<date>-acceptance-<time>" holding one
   example.com URL, and does not activate it: that is the pending change.
3. Reads /status every 20 s, so this session never idles out. (An expiring session
   makes ZIA activate the other live sessions' pending changes.)
4. When the stop file appears, or after --max-minutes, it deletes the category,
   activates (so nothing it made stays pending) and signs out.

Usage (from the repo root):
  .venv/bin/python scripts/hold_pending.py --config run/config.ini --confirm-host <host> \
      --stop-file /tmp/hold.STOP
"""
import argparse
import json
import pathlib
import sys
import time

import _common as c
import zia_probe as zp


def say(event, **fields):
    print(json.dumps({"at": c.utc_now(), "event": event, **fields}), flush=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--config")
    p.add_argument("--stop-file", required=True)
    p.add_argument("--max-minutes", type=float, default=30)
    args = p.parse_args()
    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    stop = pathlib.Path(args.stop_file)
    stop.unlink(missing_ok=True)
    z = c.ZiaClient("legacy", "hold-pending")
    if z.login()["status"] != 200:
        say("login_failed")
        return 1
    _, status, _ = zp.status(z)
    if status != "ACTIVE":
        # Something else is pending. Signing out would activate it, so leave it alone.
        say("not_active_at_start", status=status, note="nothing created; wait for it to clear and retry")
        return 1
    name = f"{zp.PREFIX}{zp.DATE}-acceptance-{time.strftime('%H%M%S', time.gmtime())}"
    body, info = zp.create_category(z, name)
    if info["status"] != 200 or not isinstance(body, dict) or "id" not in body:
        say("create_failed", status=info["status"])
        return 1
    cat_id = body["id"]
    _, status, _ = zp.status(z)
    say("pending_change_held", category=name, id=cat_id, status=status)
    print("\n>>> Run the bridge now. When it has finished, create the stop file:\n"
          f">>>   touch {stop}\n", flush=True)
    started = time.monotonic()
    while not stop.exists():
        if time.monotonic() - started > args.max_minutes * 60:
            say("max_minutes_reached")
            break
        time.sleep(20)
        code, status, _ = zp.status(z)
        say("status", http=code, status=status)
        if code == 401:
            say("session_lost", note=f"category {name} may be left behind; delete it in the portal")
            return 1
    zp.pace_write()
    _, deleted = z.request("DELETE", f"/urlCategories/{cat_id}")
    zp.pace_write()
    _, activated = z.request("POST", "/status/activate")
    _, status, _ = zp.status(z)
    say("cleaned_up", deleted=deleted["status"], activated=activated["status"], status=status)
    z.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
