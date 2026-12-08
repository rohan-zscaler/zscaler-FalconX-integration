"""
observe.py
Watch a ZIA tenant's activation state while another process (for example a
baseline run of the integration) makes changes.

Polls GET /status every --interval seconds and the target category's URL count
every --count-every polls, from one long-lived legacy session. Each poll also
keeps the session from going idle. Records every PENDING <-> ACTIVE
transition. Read-only: the session is never logged out while watching,
because a live session's logout activates every live session's pending changes
(scripts/FINDINGS.md). It logs out only after the stop file appears and
/status is ACTIVE, or when --max-minutes elapses (then it leaves the session to
expire, which activates nothing).

Usage (from the repo root):
  .venv/bin/python scripts/observe.py --category CrowdStrike --stop-file run/baseline/STOP \
      --confirm-host <host>
"""
import argparse
import json
import pathlib
import sys
import time

import _common as c


def _json(resp):
    """The JSON body of a successful response, or None (an empty or non-JSON 2xx was seen live)."""
    if not resp.ok:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


def category_count(z: c.ZiaClient, name: str):
    resp, _ = z.request("GET", "/urlCategories/lite")
    for x in _json(resp) or []:
        if x.get("configuredName") == name:
            r2, _ = z.request("GET", f"/urlCategories/{x['id']}")
            d = _json(r2)
            if isinstance(d, dict):
                return x["id"], d.get("customUrlsCount", len(d.get("urls") or []))
    return None, None


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--config")
    p.add_argument("--category", default="CrowdStrike")
    p.add_argument("--interval", type=float, default=20)
    p.add_argument("--count-every", type=int, default=3)
    p.add_argument("--stop-file", required=True)
    p.add_argument("--max-minutes", type=float, default=120)
    p.add_argument("--out", help="JSONL file to append events to")
    args = p.parse_args()

    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    stop = pathlib.Path(args.stop_file)
    out = open(args.out, "a") if args.out else None

    def emit(event: dict) -> None:
        event = {"at": c.utc_now(), **event}
        line = json.dumps(event)
        print(line, flush=True)
        if out:
            out.write(line + "\n")
            out.flush()

    z = c.ZiaClient("legacy", "observer")
    info = z.login()
    if info["status"] != 200:
        emit({"event": "login_failed", "status": info["status"]})
        return 1
    started = time.monotonic()
    last_state = None
    n = 0
    while time.monotonic() - started < args.max_minutes * 60:
        resp, info = z.request("GET", "/status")
        if resp.status_code == 401:
            emit({"event": "observer_session_lost", "body": info.get("body")})
            z = c.ZiaClient("legacy", "observer")
            z.login()
            continue
        body = _json(resp)
        state = body.get("status") if isinstance(body, dict) else f"HTTP {resp.status_code}"
        if state != last_state:
            emit({"event": "status_change", "from": last_state, "to": state})
            last_state = state
        if n % args.count_every == 0:
            cat_id, count = category_count(z, args.category)
            emit({"event": "category", "id": cat_id, "custom_urls_count": count, "status": state})
        n += 1
        if stop.exists() and state == "ACTIVE":
            emit({"event": "stop_file_seen"})
            z.logout()
            return 0
        time.sleep(args.interval)
    emit({"event": "max_minutes_reached", "note": "session left to expire (no activation)"})
    return 0


if __name__ == "__main__":
    sys.exit(main())
