"""
probe_activation_scope.py
What activates whose pending changes in ZIA. For the bridge's safety design: the
INPROGRESS fix and PR 2 (OneAPI). Designed from the re-check of probe_oneapi.py's
run (FINDINGS.md); see the outcome table there for what each leg distinguishes.

Identities. Only one legacy session is alive at a time, because one session's
expiry activates the admin's other live sessions' changes:
  L1..L4  sessions of the bridge's legacy API admin ([ZSCALER]), strictly in turn
  Z0      a token of the ZIdentity API client ([ZIDENTITY]); ZA and ZB are two more
  H       you, in the ZIA portal, signed in as an admin that is neither of these

Legs. Each starts only once L and Z both read /status ACTIVE twice, 15 s apart, and
ends by activating as every identity that wrote in it. A leg that can't get the
tenant ACTIVE again within 60 s marks the run contaminated and stops it.
  A  another admin (L) activates, then logs out, while the bridge (Z) is mid-sync
  D  a portal admin (H) clicks Activate while the bridge (Z) is mid-sync [--skip-portal]
  B  does an INPROGRESS answer resolve by itself, on the other admin's session
     expiry, or on a second activation call
  E  (optional, unattended) an idle OneAPI client's changes: Zscaler documents that an
     admin's saved changes are activated automatically after 30 minutes of inactivity
     (configurable in Advanced Settings) or on logout. Z writes, then no Z token sends
     anything for --leg-e-idle seconds while L watches /status.
  C  do OneAPI tokens behave like legacy sessions (an idle token's expiry activating
     another token's changes), and does another admin's session expiry push the
     bridge's partial changes
Then a read-only audit-log pass (to spot anyone else's activity) and cleanup.

Every write goes to throwaway "ProbeTest-<date>-scope-{l,z,h}" categories, which no
policy references. Nothing is written unless no bridge, observer or holder process is
running and the tenant reads ACTIVE. Cleanup runs on any exit, Ctrl-C included:
delete the categories, activate as Z, then as L, and log L out only when /status is
ACTIVE. It activates only as identities that wrote. After a hard kill, run
`zia_probe.py cleanup --auth zidentity`, then `--auth legacy`.

You are asked to act at P0 (before anything is sent), P1 (Leg A), D3 (Leg D), P2 (a
screenshot during Leg B) and before the final activation. Never use Force Activate.

Usage (from the root of a tooling checkout):
  .venv/bin/python scripts/probe_activation_scope.py --config run/config.ini \\
      --confirm-host <legacy host> --confirm-host <ZIdentity host> --confirm-host <OneAPI host>
"""
import argparse
import csv
import io
import json
import os
import select
import subprocess
import sys
import time
from typing import Any, Optional

import requests

import _common as c
import zia_probe as zp

KEEPALIVE_S = 120   # the live L session reads /status after this long without a request
CONFIRM_S = 15      # ACTIVE counts only when read again this much later
DOMAIN = "scope.probe.example.com"
ADD = "ADD_TO_LIST"

T0 = time.monotonic()
args: Any = None
T = 300             # apiSessionTimeout, read from the tenant at the start
UI_TIMEOUT = None   # uiSessionTimeout, read too (Zscaler documents a 30-minute inactivity activation)
steps: list[dict[str, Any]] = []
cats: dict[str, dict[str, str]] = {}   # "l", "z", "h" -> {"id", "name", "by"}
wrote: set[str] = set()                # identities ("L", "Z") the probe wrote or activated as
sessions: list[Any] = []               # every client, for the request log
live: dict[str, Any] = {"L": None}     # the one live legacy session, if any
cookie_names: set[str] = set()         # Set-Cookie names seen on OneAPI responses


class Contaminated(RuntimeError):
    """The tenant didn't return to ACTIVE after a leg: something else is pending."""


class SilentViolation(RuntimeError):
    """The probe tried to use a session that must stay idle (a bug in the probe)."""


# --- recording and clients ---------------------------------------------------------------
def step(label: str, /, **kw) -> dict[str, Any]:
    kw = {**kw, "step": label, "t_s": round(time.monotonic() - T0, 1), "at": c.utc_now()}
    steps.append(kw)
    shown = {k: v for k, v in kw.items() if k not in ("step", "t_s", "at")}
    print(f"  [{kw['t_s']:7.1f}s] {label}: {json.dumps(shown, default=str)[:600]}", flush=True)
    keepalive()
    return kw


def client(mode: str, label: str) -> c.ZiaClient:
    """A ZiaClient that records its last request, can be made silent, and, for OneAPI,
    sends no cookies (the bridge uses plain requests, with no cookie jar)."""
    z = c.ZiaClient(mode, label)
    z.silent, z.last = False, None
    send, sign_in = z.request, z.login

    def request(method, path, **kwargs):
        if z.silent:
            raise SilentViolation(f"{label} must stay idle, but the probe tried {method} {path}")
        if mode == "zidentity":
            z.http.cookies.clear()
        try:
            resp, info = send(method, path, **kwargs)
        finally:
            z.last = time.monotonic()
        if mode == "zidentity":
            names = [x["name"] for x in c.set_cookie_attributes(resp)]
            if names:
                info["set_cookie_names"] = names
                cookie_names.update(names)
        return resp, info

    def login():
        info = sign_in()
        z.last = time.monotonic()
        return info

    z.request, z.login = request, login
    sessions.append(z)
    return z


def ident(z: c.ZiaClient) -> str:
    return "L" if z.mode == "legacy" else "Z"


def keepalive() -> None:
    lz = live["L"]
    if (lz is not None and not lz.silent and lz.authenticated_at is not None
            and time.monotonic() - lz.last > KEEPALIVE_S):
        zp.status(lz)


def hold(seconds: float) -> None:
    """Sleep, keeping the live L session alive."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(min(5.0, max(0.0, end - time.monotonic())))
        keepalive()


def wait_for_enter(max_s: float) -> Optional[str]:
    """The line you type (Enter alone gives ""), or None after max_s; L is kept alive meanwhile."""
    end = time.monotonic() + max_s
    while time.monotonic() < end:
        ready, _, _ = select.select([sys.stdin], [], [], min(5.0, max(0.0, end - time.monotonic())))
        if ready:
            return sys.stdin.readline().strip()
        keepalive()
    return None


def human(tag: str, text: str, max_s: float) -> Optional[str]:
    if args.skip_portal:
        step(f"{tag}_skipped")
        return None
    bar = "=" * 78
    print(f"\n{bar}\n>>> {tag}: {text}\n>>> Press Enter when done (waiting up to {max_s / 60:.0f} min).\n{bar}",
          flush=True)
    line = wait_for_enter(max_s)
    step(tag, answered=line is not None, note=line or None)
    return line


# --- reads and writes --------------------------------------------------------------------
def state(z: c.ZiaClient) -> str:
    """/status as z reads it. A 429 (2 reads a second) or a dropped connection is retried, never
    taken for "not ACTIVE"; a read that keeps failing raises."""
    for attempt in range(5):
        try:
            code, st, _ = zp.status(z)
        except requests.exceptions.RequestException:
            if attempt == 4:
                raise
            time.sleep(5)
            continue
        if code != 429:
            break
        time.sleep(1.5)
    return st if code == 200 and st else f"HTTP {code}"


def watch(z: c.ZiaClient, seconds: float, every: float = 5) -> dict[str, Any]:
    """z's /status every `every` s for up to `seconds`; stops once ACTIVE is read twice, CONFIRM_S apart."""
    seen, start = [], time.monotonic()
    while True:
        st = state(z)
        t = round(time.monotonic() - start)
        seen.append(f"{t}s {st}")
        if st == "ACTIVE":
            time.sleep(CONFIRM_S)
            again = state(z)
            seen.append(f"{round(time.monotonic() - start)}s {again}")
            if again == "ACTIVE":
                return {"active": True, "at_s": t, "reads": seen}
        if time.monotonic() - start >= seconds:
            return {"active": False, "reads": seen}
        time.sleep(every)
        keepalive()


def wait_pending(z: c.ZiaClient, max_s: float = 30) -> dict[str, Any]:
    """After a write: wait until /status shows PENDING (a write can show ACTIVE for a few seconds)."""
    start = time.monotonic()
    while True:
        st = state(z)
        if st == "PENDING" or time.monotonic() - start >= max_s:
            return {"status": st, "after_s": round(time.monotonic() - start, 1)}
        time.sleep(3)


def tenant_active(lz: c.ZiaClient, zz: c.ZiaClient) -> bool:
    first = (state(lz), state(zz))
    if first != ("ACTIVE", "ACTIVE"):
        return False
    time.sleep(CONFIRM_S)
    return (state(lz), state(zz)) == ("ACTIVE", "ACTIVE")


def activate(z: c.ZiaClient) -> dict[str, Any]:
    wrote.add(ident(z))
    zp.pace_write()
    resp, info = z.request("POST", "/status/activate")
    return {"by": z.label, "http": info["status"], "elapsed_s": info["elapsed_s"],
            "answer": (zp.out_json(resp) or {}).get("status") if resp.ok else info.get("body")}


def put(z: c.ZiaClient, key: str, url: str) -> dict[str, Any]:
    cat = cats[key]
    wrote.add(ident(z))
    _, info = zp.put_urls(z, cat["id"], cat["name"], [url], ADD)
    if info["status"] != 200:
        raise RuntimeError(f"{z.label} adding to {cat['name']} answered HTTP {info['status']}: {info.get('body')}")
    return {"by": z.label, "category": key, "http": info["status"], "elapsed_s": info["elapsed_s"]}


def create(z: c.ZiaClient, key: str) -> dict[str, Any]:
    name = f"{zp.PREFIX}{zp.DATE}-scope-{key}"
    wrote.add(ident(z))
    body, info = zp.create_category(z, name)
    if info["status"] != 200 or not isinstance(body, dict) or "id" not in body:
        raise RuntimeError(f"creating {name} answered HTTP {info['status']}: {info.get('body')}")
    cats[key] = {"id": body["id"], "name": name, "by": ident(z)}
    return {"by": z.label, "category": name, "id": body["id"]}


def legacy() -> c.ZiaClient:
    """The live legacy session, or a new one once the previous one is gone (logged out or
    expired). A silent session is woken only here, when its experiment is over."""
    lz = live["L"]
    if lz is not None and lz.authenticated_at is not None:
        lz.silent = False
        code, _, _ = zp.status(lz)
        if code == 200:
            return lz
        step("legacy_session_gone", session=lz.label, http=code)
        lz.authenticated_at = None
    n = sum(1 for s in sessions if s.mode == "legacy") + 1
    nz = client("legacy", f"L{n}")
    info = nz.login()
    if info["status"] != 200:
        raise RuntimeError(f"L{n} sign-in answered HTTP {info['status']}: {info.get('body')}")
    live["L"] = nz
    return nz


def checkpoint_start(leg: str, zz: c.ZiaClient) -> bool:
    lz = legacy()
    deadline = time.monotonic() + 120
    while not tenant_active(lz, zz):
        if time.monotonic() > deadline:
            step(f"{leg}_skipped", reason="the tenant didn't read ACTIVE for 2 minutes before the leg")
            return False
        hold(15)
    step(f"{leg}_start", l=lz.label, z=zz.label)
    return True


def checkpoint_end(leg: str, zz: c.ZiaClient, writers: set[str]) -> None:
    """Activate as every identity that wrote in the leg, Z first; the tenant must read ACTIVE within 60 s."""
    if state(zz) != "ACTIVE" and "Z" in writers:
        step(f"{leg}_end_activate_z", **activate(zz))
    if state(zz) != "ACTIVE" and "L" in writers:
        step(f"{leg}_end_activate_l", **activate(legacy()))
    result = watch(zz, 60)
    step(f"{leg}_end", **result)
    if not result["active"]:
        raise Contaminated(f"after leg {leg} the tenant didn't return to ACTIVE within 60 s")


# --- legs ---------------------------------------------------------------------------------
def setup(z0: c.ZiaClient) -> None:
    global T, UI_TIMEOUT
    lz = legacy()
    resp, _ = lz.request("GET", "/advancedSettings")
    settings = zp.out_json(resp) or {}
    T = int(settings.get("apiSessionTimeout") or 300)
    UI_TIMEOUT = settings.get("uiSessionTimeout")
    if not tenant_active(lz, z0):
        raise RuntimeError("the tenant isn't ACTIVE at the start; nothing was written")
    step("S0_start", apiSessionTimeout=T, uiSessionTimeout=UI_TIMEOUT)
    step("S0_create_z", **create(z0, "z"))
    step("S0_create_h", **create(z0, "h"))
    step("S0_z_pending", **wait_pending(z0))
    step("S0_z_activate", **activate(z0))
    step("S0_z_settled", **watch(z0, 60))
    step("S0_create_l", **create(lz, "l"))
    step("S0_l_pending", **wait_pending(lz))
    step("S0_l_activate", **activate(lz))
    result = watch(z0, 60)
    step("S0_settled", **result)
    if not result["active"]:
        raise Contaminated("setup couldn't get the tenant ACTIVE")


def leg_a(zz: c.ZiaClient) -> None:
    if not checkpoint_start("A", zz):
        return
    lz = live["L"]
    step("A1_z_add", **put(zz, "z", f"a1.{DOMAIN}"))
    step("A1_pending", **wait_pending(zz))
    step("A2_l_add", **put(lz, "l", f"a2.{DOMAIN}"))
    step("A3_l_activate", **activate(lz))
    step("A4_watch", **watch(zz, 30))
    human("P1", "Screenshot the ZIA Activation menu now. Under My Activation Status, Currently Editing and Queued Activations, note where the bridge's legacy admin and the API client are listed, and whether anyone else is.", 180)
    out = lz.logout()
    live["L"] = None
    step("A6_l_logout", by=lz.label, http=(out or {}).get("status"))
    step("A6_watch", **watch(zz, 60))
    step("A7_z_activate", **activate(zz))
    step("A7_watch", **watch(zz, 30))
    checkpoint_end("A", zz, {"Z", "L"})


def leg_d(zz: c.ZiaClient) -> None:
    if args.skip_portal:
        step("D_skipped", reason="--skip-portal")
        return
    if not checkpoint_start("D", zz):
        return
    step("D2_z_add", **put(zz, "z", f"d2.{DOMAIN}"))
    step("D2_pending", **wait_pending(zz))
    human("D3", f"In the ZIA portal, signed in as YOURSELF (not the bridge's admin): open the URL category "
                f"{cats['h']['name']}, change only its description, and Save. Open the Activation menu and "
                f"check that Currently Editing lists only you and the API client. Click Activate (NOT Force "
                f"Activate). Then screenshot the Activation menu: is your status Activation queued?", 300)
    step("D4_watch", **watch(zz, 60))
    step("D5_z_activate", **activate(zz))
    step("D5_watch", **watch(zz, 30))
    checkpoint_end("D", zz, {"Z"})


def leg_b(zz: c.ZiaClient) -> None:
    if not checkpoint_start("B", zz):
        return
    lz = live["L"]
    step("B1_l_add", **put(lz, "l", f"b1.{DOMAIN}"))
    lz.silent = True          # L's last request: from here its session idles towards expiry
    l_last = lz.last
    step("B1_pending", **wait_pending(zz))
    step("B2_z_add", **put(zz, "z", f"b2.{DOMAIN}"))
    step("B3_z_activate", **activate(zz))
    t3 = time.monotonic()
    second_at = T + 120       # after L's expiry window and a stretch with nothing new
    p2_at = T + 80
    timeline, flip, second, prompted, prev = [], None, None, False, None
    while time.monotonic() - t3 < args.watch_b:
        time.sleep(15)
        st = state(zz)
        rel, rel_l = round(time.monotonic() - t3), round(time.monotonic() - l_last)
        timeline.append(f"{rel}s (L idle {rel_l}s) {st}")
        print(f"    +{rel:4d}s  L idle {rel_l:4d}s  Z /status {st}", flush=True)
        if st == "ACTIVE" and prev == "ACTIVE":
            flip = {"after_b3_s": rel - 15, "l_idle_s": rel_l - 15, "after_second_call": second is not None}
            break
        prev = st
        if not prompted and rel >= p2_at and not args.skip_portal:
            print("\n>>> P2: screenshot the ZIA Activation menu now (no need to press anything). Under My Activation Status, Currently Editing and Queued Activations, note where the bridge's legacy admin and the API client are listed, and whether anyone else is.\n",
                  flush=True)
            step("P2_prompted")
            prompted = True
        if second is None and rel >= second_at:
            second = step("B4_z_activates_again", **activate(zz))
    step("B4_timeline", flip=flip, reads=timeline)
    lz.silent = False
    code, st, _ = zp.status(lz)
    step("B6_l_session", session=lz.label, http=code, status=st)
    if code != 200:
        lz.authenticated_at = None
    nz = legacy()
    if state(zz) != "ACTIVE":
        step("B6_l_activate", **activate(nz))
        step("B6_watch", **watch(zz, 60))
    checkpoint_end("B", zz, {"Z", "L"})


def leg_c(z0: c.ZiaClient) -> None:
    if not checkpoint_start("C", z0):
        return
    lz = live["L"]
    za, zb = client("zidentity", "ZA"), client("zidentity", "ZB")
    step("C_tokens", a=za.login()["status"], b=zb.login()["status"])
    tc = time.monotonic()
    zp.status(lz)
    lz.silent = True          # t=0: L's last request
    step("C0_l_last", session=lz.label)
    step("C2_zb_add", **put(zb, "z", f"c2.{DOMAIN}"))
    step("C2_pending", **wait_pending(zb))
    windows = {"L": (T, T + 60), "ZA": (180 + T, 240 + T), "Z0": (360 + T, 420 + T)}
    events, timeline, flips = [], [], []
    next_z0, next_b, prev, za_done = tc + 60, time.monotonic() + 15, None, False
    while time.monotonic() - tc < args.leg_c_end:
        time.sleep(1)
        t = time.monotonic() - tc
        if not za_done and t >= 180:
            code = zp.status(za)[0]
            za.silent, za_done = True, True
            events.append({"t_s": round(t), "what": "ZA's last request (valid after ZB was issued?)", "http": code})
        if not z0.silent and time.monotonic() >= next_z0:
            code = zp.status(z0)[0]
            events.append({"t_s": round(t), "what": "Z0 read", "http": code})
            next_z0 += 60
            if next_z0 - tc > 360:
                z0.silent = True
        if time.monotonic() >= next_b:
            next_b += 15
            st = state(zb)
            timeline.append(f"{round(t)}s {st}")
            print(f"    t={round(t):4d}s  ZB /status {st}", flush=True)
            if st == "ACTIVE" and prev == "ACTIVE":
                at = round(t) - 15
                inside = [k for k, (lo, hi) in windows.items() if lo - 15 <= at <= hi + 15]
                flips.append({"t_s": at, "windows": inside})
                step("C_flip", flip_s=at, windows=inside)
                step("C_rearm", **put(zb, "z", f"c{at}.{DOMAIN}"))
                prev = None
                continue
            prev = st
    za.silent = z0.silent = False
    step("C_end_tokens", za=zp.status(za)[0], z0=zp.status(z0)[0], zb=zp.status(zb)[0])
    step("C_timeline", windows=windows, flips=flips, events=events, reads=timeline)
    checkpoint_end("C", zb, {"Z"})


def leg_e(z0: c.ZiaClient) -> None:
    if not checkpoint_start("E", z0):
        return
    lz = live["L"]
    ze = client("zidentity", "ZE")
    step("E_token", http=ze.login()["status"])
    step("E1_ze_add", **put(ze, "z", f"e1.{DOMAIN}"))
    step("E1_pending", **wait_pending(lz))
    ze.silent = z0.silent = True     # from here no Z token sends anything
    z_last = ze.last
    timeline, flip, prev = [], None, None
    while time.monotonic() - z_last < args.leg_e_idle:
        hold(60)
        st = state(lz)
        idle = round(time.monotonic() - z_last)
        timeline.append(f"Z idle {idle}s {st}")
        print(f"    Z idle {idle:5d}s  L /status {st}", flush=True)
        if st == "ACTIVE" and prev == "ACTIVE":
            flip = {"z_idle_s": idle - 60}
            break
        prev = st
    step("E2_timeline", flip=flip, reads=timeline, uiSessionTimeout=UI_TIMEOUT)
    ze.silent = z0.silent = False
    if state(ze) != "ACTIVE":
        step("E3_ze_activate", **activate(ze))
    checkpoint_end("E", ze, {"Z"})


# --- audit log ------------------------------------------------------------------------------
def audit(windows: list[tuple[str, int, int]]) -> None:
    """Read the admin audit log for each window; keep action, time, interface, result and who (L/Z/OTHER)."""
    lz = legacy()
    user = c.env("ZIA_USERNAME").lower()
    client_id = c.env("ZIDENTITY_CLIENT_ID").lower()
    for label, start_ms, end_ms in windows:
        zp.pace_write()
        _, info = lz.request("POST", "/auditlogEntryReport", data=json.dumps({"startTime": start_ms,
                                                                              "endTime": end_ms}))
        if info["status"] not in (200, 204):
            step("audit_unavailable", window=label, http=info["status"], body=info.get("body"))
            return
        done, body = None, {}
        for _ in range(60):
            time.sleep(3)
            resp, _ = lz.request("GET", "/auditlogEntryReport")
            body = zp.out_json(resp) or {}
            if str(body.get("status", "")).upper() in ("COMPLETE", "COMPLETED"):
                done = body
                break
        if done is None:
            step("audit_incomplete", window=label, last_status=body)   # report-progress fields, no log rows
            continue
        resp, info = lz.request("GET", "/auditlogEntryReport/download")
        rows = list(csv.reader(io.StringIO(resp.text or "")))
        header_i = next((i for i, r in enumerate(rows) if any(x.strip().lower() in ("time", "timestamp", "action")
                                                              for x in r)), None)
        if header_i is None:
            step("audit_unparsed", window=label, http=info["status"], rows=len(rows))
            continue
        header = [h.strip() for h in rows[header_i]]
        keep = [i for i, h in enumerate(header) if any(k in h.lower() for k in
                                                       ("time", "action", "category", "interface", "result"))]
        who = [i for i, h in enumerate(header) if "admin" in h.lower() or "user" in h.lower()]
        entries = []
        for r in rows[header_i + 1:]:
            if not r:
                continue
            names = " ".join(r[i] for i in who if i < len(r)).lower()
            label_who = "L" if user and user in names else "Z" if client_id and client_id in names else "OTHER"
            entries.append({**{header[i]: r[i] for i in keep if i < len(r)}, "who": label_who})
        step("audit", window=label, columns=[header[i] for i in keep], n=len(entries),
             other=sum(1 for e in entries if e["who"] == "OTHER"),
             other_entries=[e for e in entries if e["who"] == "OTHER"][:40],
             activations=[e for e in entries if "activ" in json.dumps(e).lower()])
        result_entries.setdefault(label, entries)


result_entries: dict[str, list] = {}


# --- cleanup ------------------------------------------------------------------------------
def cleanup(z0: Optional[c.ZiaClient]) -> dict[str, Any]:
    print("\n  cleanup ...", flush=True)
    for s in sessions:
        s.silent = False
    zz = z0
    if zz is None or zp.status(zz)[0] != 200:
        zz = client("zidentity", "Z-cleanup")
        if zz.login()["status"] != 200:
            zz = None
    lz = legacy() if ("L" in wrote or "l" in cats) else None
    for key in ("l", "z", "h"):
        if key not in cats:
            continue
        owner = lz if cats[key]["by"] == "L" else zz
        if owner is None:
            continue
        zp.pace_write()
        _, info = owner.request("DELETE", f"/urlCategories/{cats[key]['id']}")
        step("cleanup_delete", category=cats[key]["name"], by=owner.label, http=info["status"])
        if info["status"] in (200, 204, 404):
            cats.pop(key)
    if zz is not None and "Z" in wrote and state(zz) != "ACTIVE":
        step("cleanup_z_activate", **activate(zz))
        step("cleanup_z_watch", **watch(zz, 30))
    probe = zz or lz
    if lz is not None and "L" in wrote and probe is not None and state(probe) != "ACTIVE":
        line = human("CLEANUP", "Check the ZIA Activation menu: are only the bridge's admin and the API client "
                                "listed? Press Enter to activate as the legacy admin, or type 'skip' (and Enter) "
                                "to leave its changes pending. After 5 minutes it activates.", 300)
        if (line or "").lower() == "skip":
            step("cleanup_l_activate_skipped")
        else:
            lz = legacy()     # the prompt may have outlasted the session
            step("cleanup_l_activate", **activate(lz))
            step("cleanup_l_watch", **watch(probe, 60))
    if lz is None and live["L"] is not None and live["L"].authenticated_at is not None:
        lz = live["L"]        # signed in but never wrote: still log it out below once ACTIVE
    final = {"z": state(zz) if zz else None, "l": state(lz) if lz else None}
    if lz is not None and final["l"] == "ACTIVE":
        lz.logout()
        final["l_logout"] = "done"
    elif lz is not None:
        final["l_logout"] = "skipped: /status isn't ACTIVE; logging out could activate it"
    step("cleanup_final", **final)
    return final


# --- checks and main -----------------------------------------------------------------------
def other_users() -> list[str]:
    """Processes or cron entries that could use the same identities during the run."""
    found = []
    for pattern in ("intelbridge", "observe.py", "hold_pending.py", "probe_oneapi.py", "zia_probe.py"):
        out = subprocess.run(["pgrep", "-fl", pattern], capture_output=True, text=True).stdout
        found += [ln for ln in out.splitlines() if ln.split()[0] != str(os.getpid())]
    cron = subprocess.run(["crontab", "-l"], capture_output=True, text=True).stdout
    found += [f"crontab: {ln}" for ln in cron.splitlines() if "intelbridge" in ln and not ln.lstrip().startswith("#")]
    return found


def main() -> int:
    global args, T0
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config")
    p.add_argument("--confirm-host", action="append", default=[])
    p.add_argument("--skip-portal", action="store_true", help="no portal steps: skip Leg D and the P prompts")
    p.add_argument("--legs", default="ADBC",
                   help="which legs to run, in this order (default ADBC; add E for the 30-minute idle leg)")
    p.add_argument("--leg-e-idle", type=float, default=2100,
                   help="Leg E: seconds no Z token sends anything (default 2100, past a 30-minute timeout)")
    p.add_argument("--watch-b", type=float, default=600, help="Leg B: seconds to watch after Z's activation")
    p.add_argument("--leg-c-end", type=float, default=750, help="Leg C: seconds to watch ZB's change")
    p.add_argument("--no-audit", action="store_true")
    p.add_argument("--ignore-busy", action="store_true",
                   help="run even if a matching process is found (when it can't use these identities)")
    p.add_argument("--audit-extra", nargs=2, metavar=("START", "END"),
                   default=["2026-12-08T20:13:00+00:00", "2026-12-08T20:30:00+00:00"],
                   help="another UTC window to read the audit log for (default: the first OneAPI probe)")
    args = p.parse_args()
    config_path = c.load_credentials(args.config)
    print(f"Config: {config_path}")
    gaps = c.missing(*c.AUTH_REQUIRED["legacy"], *c.AUTH_REQUIRED["zidentity"])
    if gaps:
        print(f"Both auth methods must be configured: {', '.join(gaps)} empty")
        return 1
    busy = other_users()
    if busy and not args.ignore_busy:
        print("Something else may use these identities during the run; stop it first:\n  " + "\n  ".join(busy))
        return 1
    c.confirm_hosts({**c.ZiaClient("legacy").hosts(), **c.ZiaClient("zidentity").hosts()}, args.confirm_host)
    if not args.skip_portal:
        print("\n>>> P0: in the ZIA portal, signed in as yourself (not the bridge's admin), open the Activation "
              "menu and take a screenshot. In ZIdentity, note the ZIA role of the API client. Nothing has "
              "been sent to ZIA yet.\n>>> Press Enter to start.", flush=True)
        sys.stdin.readline()
    T0 = time.monotonic()
    started_ms = int(time.time() * 1000)
    result: dict[str, Any] = {"started": c.utc_now(), "legs": args.legs, "skip_portal": args.skip_portal}
    z0 = None
    try:
        z0 = client("zidentity", "Z0")
        info = z0.login()
        if info["status"] != 200:
            raise RuntimeError(f"Z0 token request answered HTTP {info['status']}: {info.get('body')}")
        if state(z0) != "ACTIVE":
            # Checked before the legacy admin signs in: a session left to expire on a
            # pending tenant could activate changes.
            raise RuntimeError("the tenant isn't ACTIVE at the start; nothing was written and the legacy "
                               "admin didn't sign in")
        setup(z0)
        for leg in args.legs.upper():
            print(f"\n[leg {leg}]", flush=True)
            {"A": leg_a, "D": leg_d, "B": leg_b, "C": leg_c, "E": leg_e}[leg](z0)
        if not args.no_audit:
            print("\n[audit log]", flush=True)
            to_ms = lambda s: int(__import__("datetime").datetime.fromisoformat(s).timestamp() * 1000)  # noqa: E731
            audit([("this run", started_ms - 60_000, int(time.time() * 1000)),
                   ("extra", to_ms(args.audit_extra[0]), to_ms(args.audit_extra[1]))])
    except BaseException as err:  # noqa: BLE001 - recorded, then cleanup runs
        result["error"] = c.scrub(f"{type(err).__name__}: {err}")
        print(f"  ERROR: {result['error']}", flush=True)
    finally:
        if wrote or cats:
            try:
                final = cleanup(z0)
                if "ACTIVE" not in (final.get("z"), final.get("l")):
                    result["pending_at_end"] = ("the tenant isn't ACTIVE after cleanup: someone else's pending "
                                                "changes can hold the probe's activations; see the Activation menu")
            except BaseException as err:  # noqa: BLE001
                result["cleanup_error"] = c.scrub(f"{type(err).__name__}: {err}")
                print(f"  CLEANUP ERROR: {result['cleanup_error']} - left: {cats}", flush=True)
        elif live["L"] is not None and live["L"].authenticated_at is not None:
            if zp.status(live["L"])[1] == "ACTIVE":
                live["L"].logout()
    result.update({"finished": c.utc_now(), "apiSessionTimeout": T, "left_behind": cats,
                   "oneapi_set_cookie_names": sorted(cookie_names), "steps": steps,
                   "audit_entries": result_entries,
                   "log": sorted((e for s in sessions for e in s.log), key=lambda e: e["at"])})
    path = c.write_out("probe-activation-scope", result)
    print("\n== key observations ==")
    for s in steps:
        if s["step"] in ("A3_l_activate", "A4_watch", "A6_watch", "A7_z_activate", "D4_watch", "D5_z_activate",
                         "B3_z_activate", "B4_z_activates_again", "B4_timeline", "B6_l_session", "C_end_tokens",
                         "C_timeline", "E2_timeline", "audit", "audit_unavailable", "cleanup_final") or s["step"].endswith("_skipped"):
            shown = {k: v for k, v in s.items() if k not in ("t_s", "at", "reads", "events")}
            print("  " + json.dumps(shown, default=str)[:400])
    if cookie_names:
        print(f"  OneAPI Set-Cookie names: {sorted(cookie_names)}")
    if cats:
        print(f"\n  LEFT BEHIND: {cats}")
    print(f"\nFull result: {path.relative_to(c.REPO)}")
    if result.get("pending_at_end"):
        print(f"\n  PENDING AT END: {result['pending_at_end']}")
    return 0 if not {"error", "cleanup_error", "pending_at_end"} & set(result) else 1


if __name__ == "__main__":
    sys.exit(main())
