"""
probe_oneapi.py
How ZIA behaves through OneAPI (a ZIdentity API client's bearer token), and how its
pending changes interact with the legacy API admin's. For PR 2 (auth_method = zidentity).

Two identities on the same tenant:
  L  the legacy API admin ([ZSCALER]): one observer session, never left idle for more
     than KEEPALIVE_S seconds, so it never expires mid-probe
  Z  the ZIdentity API client ([ZIDENTITY]): one bearer token

Every write goes to throwaway categories "ProbeTest-<date>-oneapi-*", which no policy
references. Nothing is written unless L and Z both read /status ACTIVE first. Cleanup
runs on any exit, Ctrl-C included: delete the categories, activate from Z and from L,
and log L out only when its /status is ACTIVE. It activates only as an identity it
wrote as, so it never activates changes that were pending before it started. After
a hard kill, run `zia_probe.py cleanup` with each auth method.

Phases:
  1 idle        Z creates a category. Both read /status, and L looks for the category.
                Z then sends nothing for --idle seconds (past the 300 s
                apiSessionTimeout) while L reads /status every POLL_S seconds. Then Z
                reads /status: PENDING means a OneAPI change has no session to expire.
  2 logout      With Z's change pending, a second legacy session signs in, reads
                /status and logs out. Does that activate Z's change?
  3 L activates With Z's change pending, L POSTs /status/activate.
  4 Z activates L creates its own category (L pending). Z, with nothing pending of its
                own, POSTs /status/activate.
  5 both        L and Z each add a URL to their own category; Z activates.
  6 writes      The bridge's write paths through the gateway, on Z's category: ADD
                1,000 and 5,000 URLs, REMOVE 5,000, REMOVE of an absent URL, a
                full-replace PUT, the 400 and 406 rejections, /urlLookup, a /status
                burst (429), a bad token (401); then activate.
  7 quota       Fill a category to the quota and add 50 more, for the 403 body; then
                delete it. Skipped with --skip-quota.

Usage (from the root of a tooling checkout):
  .venv/bin/python scripts/probe_oneapi.py --config run/config.ini \\
      --confirm-host <legacy host> --confirm-host <ZIdentity host> --confirm-host <OneAPI host>
"""
import argparse
import json
import sys
import time
from typing import Any, Optional

import requests

import _common as c
import zia_probe as zp

KEEPALIVE_S = 120   # L reads /status when it has been idle this long
POLL_S = 20         # L's /status interval while Z is idle
WATCH_S = 30        # how long an owner's /status is watched after another identity acts
DOMAIN = "oneapi.probe.example.com"

T0 = time.monotonic()
steps: list[dict[str, Any]] = []
cats: dict[str, dict[str, str]] = {}   # "Z", "L", "Q" -> {"id", "name", "owner"}
clients: dict[str, Any] = {}           # "L", "Z", and any later legacy sessions
wrote: set[str] = set()                # labels of the identities this probe wrote as


def step(label: str, /, **kw) -> dict[str, Any]:
    """Record one observation, and keep L alive."""
    kw = {**kw, "step": label, "t_s": round(time.monotonic() - T0, 1), "at": c.utc_now()}
    steps.append(kw)
    shown = {k: v for k, v in kw.items() if k not in ("step", "t_s", "at")}
    print(f"  [{kw['t_s']:7.1f}s] {label}: {json.dumps(shown, default=str)[:500]}", flush=True)
    keepalive()
    return kw


def track(z: c.ZiaClient) -> c.ZiaClient:
    """Stamp z.last with the time of z's latest request."""
    send = z.request

    def request(*args, **kwargs):
        try:
            return send(*args, **kwargs)
        finally:
            z.last = time.monotonic()

    z.request = request
    z.last = time.monotonic()
    return z


def keepalive() -> None:
    lz = clients.get("L")
    if lz is not None and lz.authenticated_at is not None and time.monotonic() - lz.last > KEEPALIVE_S:
        zp.status(lz)


def state(z: c.ZiaClient) -> str:
    code, st, _ = zp.status(z)
    return st if code == 200 and st else f"HTTP {code}"


def watch(z: c.ZiaClient, seconds: float = WATCH_S, every: float = 5) -> list[str]:
    """z's /status every `every` s for up to `seconds`, stopping once ACTIVE."""
    seen, end = [], time.monotonic() + seconds
    while True:
        seen.append(state(z))
        if seen[-1] == "ACTIVE" or time.monotonic() >= end:
            return seen
        time.sleep(every)


def activate(z: c.ZiaClient) -> dict[str, Any]:
    wrote.add(z.label)
    zp.pace_write()
    resp, info = z.request("POST", "/status/activate")
    return {"http": info["status"], "body": zp.out_json(resp) if resp.ok else info.get("body"),
            "elapsed_s": info["elapsed_s"]}


def put(z: c.ZiaClient, key: str, urls: list[str], action: str) -> dict[str, Any]:
    cat = cats[key]
    wrote.add(z.label)
    _, info = zp.put_urls(z, cat["id"], cat["name"], urls, action)
    return {"http": info["status"], "n": len(urls), "elapsed_s": info["elapsed_s"], "bytes": info.get("bytes"),
            "rate_headers": info.get("rate_headers"), "body": info.get("body")}


def create(z: c.ZiaClient, key: str, suffix: str) -> dict[str, Any]:
    name = f"{zp.PREFIX}{zp.DATE}-{suffix}"
    wrote.add(z.label)
    body, info = zp.create_category(z, name)
    if info["status"] != 200 or not isinstance(body, dict) or "id" not in body:
        raise RuntimeError(f"creating {name} answered HTTP {info['status']}: {info.get('body')}")
    cats[key] = {"id": body["id"], "name": name, "owner": z.label}
    return {"http": info["status"], "id": body["id"], "name": name, "body_keys": sorted(body)}


def ensure_pending(z: c.ZiaClient, key: str, tag: str) -> str:
    """Make sure z has a change pending, adding one URL to its category if not."""
    st = state(z)
    if st != "PENDING":
        put(z, key, [f"{tag}.{DOMAIN}"], "ADD_TO_LIST")
        st = state(z)
    return st


# --- phases ------------------------------------------------------------------------------
def phase_idle(L, Z, idle_s: float) -> None:
    step("1_z_create", **create(Z, "Z", "oneapi-z"))
    step("1_status_after_z_create", z=state(Z), l=state(L),
         l_sees_z_category=zp.find_category(L, cats["Z"]["name"]) is not None)
    print(f"  Z sends nothing for {idle_s:.0f} s; L reads /status every {POLL_S} s ...", flush=True)
    started, polls = time.monotonic(), []
    while time.monotonic() - started < idle_s:
        time.sleep(min(POLL_S, max(0.0, idle_s - (time.monotonic() - started))))
        polls.append((round(time.monotonic() - started), state(L)))
        print(f"    +{polls[-1][0]:4d}s  L /status {polls[-1][1]}", flush=True)
    changes = [p for i, p in enumerate(polls) if i == 0 or p[1] != polls[i - 1][1]]
    step("1_l_status_while_z_idle", polls=len(polls), transitions=changes)
    step("1_z_status_after_idle", idle_s=round(time.monotonic() - started), z=state(Z))


def phase_logout(L, Z) -> None:
    step("2_z_pending", z=ensure_pending(Z, "Z", "p2"))
    l2 = c.ZiaClient("legacy", "L2")
    clients["L2"] = l2
    info = l2.login()
    if info["status"] != 200:
        raise RuntimeError(f"second legacy sign-in answered HTTP {info['status']}")
    step("2_l2_status", l2=state(l2))
    out = l2.logout()
    step("2_l2_logout", http=(out or {}).get("status"))
    step("2_after_l2_logout", z=watch(Z), l=state(L))


def phase_l_activates(L, Z) -> None:
    step("3_z_pending", z=ensure_pending(Z, "Z", "p3"), l=state(L))
    step("3_l_activate", **activate(L))
    step("3_after_l_activate", z=watch(Z), l=state(L))
    if state(Z) != "ACTIVE":
        step("3_z_activates_own", **activate(Z))
        step("3_after_z_activates_own", z=watch(Z, 60))


def phase_z_activates(L, Z) -> None:
    step("4_start", z=state(Z), l=state(L))
    step("4_l_create", **create(L, "L", "oneapi-l"))
    step("4_status_after_l_create", l=state(L), z=state(Z),
         z_sees_l_category=zp.find_category(Z, cats["L"]["name"]) is not None)
    step("4_z_activate", **activate(Z))
    step("4_after_z_activate", l=watch(L), z=state(Z))
    if state(L) != "ACTIVE":
        step("4_l_activates_own", **activate(L))
        step("4_after_l_activates_own", l=watch(L, 60))


def phase_both(L, Z) -> None:
    step("5_l_add", **put(L, "L", [f"both-l.{DOMAIN}"], "ADD_TO_LIST"))
    step("5_z_add", **put(Z, "Z", [f"both-z.{DOMAIN}"], "ADD_TO_LIST"))
    step("5_both_pending", l=state(L), z=state(Z))
    step("5_z_activate", **activate(Z))
    step("5_after_z_activate", l=watch(L), z=watch(Z))
    if state(L) != "ACTIVE":
        step("5_l_activates_own", **activate(L))
        step("5_after_l_activates_own", l=watch(L, 60))


def phase_writes(L, Z) -> None:
    urls = [f"w{n}.{DOMAIN}" for n in range(6000)]
    step("6_add_1000", **put(Z, "Z", urls[:1000], "ADD_TO_LIST"))
    step("6_add_5000", **put(Z, "Z", urls[1000:], "ADD_TO_LIST"))
    step("6_remove_5000", **put(Z, "Z", urls[1000:], "REMOVE_FROM_LIST"))
    step("6_remove_absent", **put(Z, "Z", [f"absent.{DOMAIN}"], "REMOVE_FROM_LIST"))

    # What replace_without() sends: the category as read, with only `urls` changed.
    before = zp.get_category(Z, cats["Z"]["id"])
    drop = set(urls[:990])
    n_before = len(before.get("urls") or [])
    keep = [u for u in before.get("urls") or [] if u not in drop]
    wrote.add(Z.label)
    zp.pace_write()
    resp, info = Z.request("PUT", f"/urlCategories/{cats['Z']['id']}", data=json.dumps({**before, "urls": keep}))
    after = zp.get_category(Z, cats["Z"]["id"]).get("urls") or []
    step("6_full_replace", http=info["status"], elapsed_s=info["elapsed_s"], body=info.get("body"),
         before=n_before, sent=len(keep), after=len(after), exact=set(after) == set(keep))

    for label, url in (("400_scheme", f"http://scheme.{DOMAIN}/x"),
                       ("400_entity", f"amp.{DOMAIN}/a?b=1&amp;c=2"),
                       ("406_waf", f"waf.{DOMAIN}/?q=<script>alert(1)</script>")):
        r = put(Z, "Z", [url], "ADD_TO_LIST")
        step(f"6_reject_{label}", http=r["http"], body=r["body"], names_url=zp.mentions(r["body"] or "", url),
             rate_headers=r["rate_headers"])

    resp, info = Z.request("POST", "/urlLookup", data=json.dumps(["example.com", urls[0]]))
    body = zp.out_json(resp)
    step("6_url_lookup", http=info["status"], rate_headers=info.get("rate_headers"), body=info.get("body"),
         item_keys=sorted(body[0]) if isinstance(body, list) and body and isinstance(body[0], dict) else None)

    burst = []
    for _ in range(8):
        _, info = Z.request("GET", "/status")
        burst.append({"http": info["status"], "rate_headers": info.get("rate_headers"), "body": info.get("body")})
        if info["status"] == 429:
            break
    step("6_status_burst", calls=len(burst), statuses=[b["http"] for b in burst], last=burst[-1])
    time.sleep(2)

    for label, headers in (("bad_token", {"Authorization": "Bearer not-a-real-token"}), ("no_token", {})):
        resp = requests.get(f"{Z.base}/status", headers={"User-Agent": c.USER_AGENT, **headers}, timeout=c.TIMEOUT)
        step(f"6_{label}", http=resp.status_code, body=c.scrub((resp.text or "")[:300]),
             www_authenticate=resp.headers.get("WWW-Authenticate"))

    step("6_z_activate", **activate(Z))
    step("6_after_z_activate", z=watch(Z, 60))


def phase_quota(L, Z) -> None:
    step("7_create", **create(Z, "Q", "oneapi-quota"))
    resp, _ = Z.request("GET", "/urlCategories/urlQuota")
    quota = zp.out_json(resp) or {}
    remaining = int(quota.get("remainingUrlsQuota") or 0)
    step("7_quota_before", quota=quota)
    fill, n = remaining - 10, 0
    while n < fill:
        chunk = [f"q{i}.{DOMAIN}" for i in range(n, min(n + 5000, fill))]
        r = put(Z, "Q", chunk, "ADD_TO_LIST")
        step("7_fill", upto=n + len(chunk), **{k: r[k] for k in ("http", "elapsed_s", "bytes", "body")})
        if r["http"] != 200:
            break
        n += len(chunk)
    r = put(Z, "Q", [f"over{i}.{DOMAIN}" for i in range(50)], "ADD_TO_LIST")
    step("7_over_quota", http=r["http"], body=r["body"])
    resp, _ = Z.request("GET", "/urlCategories/urlQuota")
    step("7_quota_full", quota=zp.out_json(resp))
    zp.pace_write()
    _, info = Z.request("DELETE", f"/urlCategories/{cats['Q']['id']}")
    step("7_delete", http=info["status"], body=info.get("body"))
    if info["status"] in (200, 204):
        cats.pop("Q")
    resp, _ = Z.request("GET", "/urlCategories/urlQuota")
    step("7_quota_after_delete_pending", quota=zp.out_json(resp))
    step("7_z_activate", **activate(Z))
    step("7_after_z_activate", z=watch(Z, 60))


# --- cleanup -----------------------------------------------------------------------------
def live_legacy() -> Optional[c.ZiaClient]:
    """L, or a new legacy session if L's has ended."""
    lz = clients.get("L")
    if lz is not None and lz.authenticated_at is not None and zp.status(lz)[0] == 200:
        return lz
    nz = track(c.ZiaClient("legacy", "L-cleanup"))
    clients["L-cleanup"] = nz
    return nz if nz.login()["status"] == 200 else None


def cleanup() -> None:
    print("\n  cleanup ...", flush=True)
    Z = clients.get("Z")
    L = live_legacy() if "L" in clients else None
    for key, owner in (("Q", Z), ("Z", Z), ("L", L)):
        if key in cats and owner is not None:
            zp.pace_write()
            _, info = owner.request("DELETE", f"/urlCategories/{cats[key]['id']}")
            step("cleanup_delete", category=cats[key]["name"], http=info["status"], body=info.get("body"))
            if info["status"] in (200, 204, 404):
                cats.pop(key)
    # Activate only as an identity that wrote: other pending changes aren't the probe's.
    for label, z in (("Z", Z), ("L", L)):
        if z is not None and (label in wrote or z.label in wrote) and state(z) != "ACTIVE":
            step(f"cleanup_{label}_activate", **activate(z))
            step(f"cleanup_{label}_after", status=watch(z, 60))
    final = {"z": state(Z) if Z else None, "l": state(L) if L else None}
    if L is not None and final["l"] == "ACTIVE":
        L.logout()
        final["l_logout"] = "done"
    elif L is not None:
        final["l_logout"] = "skipped: L's /status is not ACTIVE; logging out would activate it"
    step("cleanup_final", **final)


# --- summary -----------------------------------------------------------------------------
def find(name: str) -> dict[str, Any]:
    return next((s for s in steps if s["step"] == name), {})


def last(seen) -> Optional[str]:
    return seen[-1] if isinstance(seen, list) and seen else seen


def answers() -> dict[str, Any]:
    p1, p1b = find("1_status_after_z_create"), find("1_z_status_after_idle")
    p4 = find("4_status_after_l_create")
    return {
        "Z's change, with Z idle past the session timeout": p1b.get("z"),
        "L's /status while only Z had a change pending": p1.get("l"),
        "L sees Z's unactivated category": p1.get("l_sees_z_category"),
        "Z's /status while only L had a change pending": p4.get("z"),
        "Z sees L's unactivated category": p4.get("z_sees_l_category"),
        "Z's change after a legacy session's logout": last(find("2_after_l2_logout").get("z")),
        "Z's change after L's /status/activate": last(find("3_after_l_activate").get("z")),
        "L's change after Z's /status/activate": last(find("4_after_z_activate").get("l")),
        "L's change after Z activates its own (both pending)": last(find("5_after_z_activate").get("l")),
        "full-replace PUT exact": find("6_full_replace").get("exact"),
        "406 through the gateway": find("6_reject_406_waf").get("http"),
        "over quota": (find("7_over_quota").get("http"), find("7_over_quota").get("body")),
    }


def main() -> int:
    global T0
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config")
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--idle", type=float, default=420, help="seconds Z sends nothing in phase 1 (default 420)")
    p.add_argument("--skip-quota", action="store_true", help="skip phase 7")
    args = p.parse_args()
    config_path = c.load_credentials(args.config)
    print(f"Config: {config_path}")
    gaps = c.missing(*c.AUTH_REQUIRED["legacy"], *c.AUTH_REQUIRED["zidentity"])
    if gaps:
        print(f"Both auth methods must be configured: {', '.join(gaps)} empty")
        return 1
    c.confirm_hosts({**c.ZiaClient("legacy").hosts(), **c.ZiaClient("zidentity").hosts()}, args.confirm_host)
    T0 = time.monotonic()
    result: dict[str, Any] = {"started": c.utc_now(), "idle_s": args.idle}
    try:
        L = clients["L"] = track(c.ZiaClient("legacy", "L"))
        Z = clients["Z"] = track(c.ZiaClient("zidentity", "Z"))
        for label, z in (("L", L), ("Z", Z)):
            info = z.login()
            if info["status"] != 200:
                raise RuntimeError(f"{label} sign-in answered HTTP {info['status']}: {info.get('body')}")
        start = step("0_status_at_start", l=state(L), z=state(Z))
        if start["l"] != "ACTIVE" or start["z"] != "ACTIVE":
            raise RuntimeError("changes are pending before the probe; nothing written. Activate or wait, then re-run")
        phases = [("1", lambda: phase_idle(L, Z, args.idle)), ("2", lambda: phase_logout(L, Z)),
                  ("3", lambda: phase_l_activates(L, Z)), ("4", lambda: phase_z_activates(L, Z)),
                  ("5", lambda: phase_both(L, Z)), ("6", lambda: phase_writes(L, Z))]
        if not args.skip_quota:
            phases.append(("7", lambda: phase_quota(L, Z)))
        for number, run in phases:
            print(f"\n[phase {number}]", flush=True)
            run()
    except BaseException as err:  # noqa: BLE001 - recorded, then cleanup runs
        result["error"] = c.scrub(f"{type(err).__name__}: {err}")
        print(f"  ERROR: {result['error']}", flush=True)
    finally:
        if any(z.authenticated_at is not None for z in clients.values()) or cats:
            try:
                cleanup()
            except BaseException as err:  # noqa: BLE001
                result["cleanup_error"] = c.scrub(f"{type(err).__name__}: {err}")
                print(f"  CLEANUP ERROR: {result['cleanup_error']} - left: {cats}", flush=True)
    result.update({"finished": c.utc_now(), "answers": answers(), "left_behind": cats, "steps": steps,
                   "log": sorted((e for z in clients.values() for e in z.log), key=lambda e: e["at"])})
    path = c.write_out("probe-oneapi", result)
    print("\n== answers ==")
    for question, answer in result["answers"].items():
        print(f"  {question}: {answer}")
    if cats:
        print(f"\n  LEFT BEHIND: {cats}")
    print(f"\nFull result: {path.relative_to(c.REPO)}")
    return 0 if "error" not in result and "cleanup_error" not in result else 1


if __name__ == "__main__":
    sys.exit(main())
