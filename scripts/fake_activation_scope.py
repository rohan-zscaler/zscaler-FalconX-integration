"""A fake ZIA tenant for probe_activation_scope.py: each activation model the probe must tell apart, and its failure paths.

usage (from the repo root): .venv/bin/python scripts/fake_activation_scope.py scripts MODEL [flag ...]
  MODEL  M1  each identity's activation takes only its own changes live; INPROGRESS while others remain
         M2  queue: an activation completes only once every identity with pending changes has asked;
             the last request takes everything live
         M4  like M2, but the legacy admin's activation with its own changes pending takes everything live
         H3  like M2, but a second activation call from the same identity releases everything
  flags  tokens       OneAPI tokens have backend sessions that expire like legacy ones
         cross        a session's expiry also takes other identities' pending changes live
         idle30       an identity's changes are activated (as if it asked) after 1800 s with no request
                      from it, as Zscaler documents for admins
         legs=XYZ     run only these legs (passed to the probe as --legs)
         drop=N       the Nth /status read (and the one after) drops its connection
         abort        a third admin has a change pending before the run
         intruder=X   a third admin writes (and never activates) when step X is recorded
         crash=X      the probe crashes right after step X is recorded
         nohuman      the human never answers a prompt
         busy         a bridge process seems to be running
"""
import io
import json
import sys
import time
import types

SCRIPTS = sys.argv[1]
sys.path.insert(0, SCRIPTS)
MODEL = sys.argv[2]
FLAGS = dict((f.split("=", 1) + [True])[:2] for f in sys.argv[3:])
import _common as c  # noqa: E402
import zia_probe as zp  # noqa: E402

_clock = [10_000.0]


def _sleep(sec):
    _clock[0] += max(0.0, sec)


def _mono():
    _clock[0] += 0.001
    return _clock[0]


time.sleep, time.monotonic = _sleep, _mono
T = 300


class Tenant:
    def __init__(self):
        self.cats, self.next_id = {}, 20
        self.changes, self.requested = [], set()
        self.sessions = {}            # session label -> {"ident", "last", "alive", "kind"}
        self.activations = []         # (ident, answer)
        self.last_activity = {}       # ident -> time of its last request
        self.audit = []

    def pending(self):
        return [x for x in self.changes if not x["live"]]

    def all_live(self):
        for x in self.changes:
            x["live"] = True
        self.requested.clear()

    def write(self, ident, session, what):
        self.changes.append({"ident": ident, "session": session, "live": False, "what": what})

    def activate(self, ident):
        pend = self.pending()
        own = [x for x in pend if x["ident"] == ident]
        if MODEL == "M1":
            for x in own:
                x["live"] = True
            answer = "INPROGRESS" if self.pending() else "ACTIVE"
        elif MODEL == "M4" and ident == "L" and own:
            self.all_live()
            answer = "ACTIVE"
        elif MODEL == "H3" and ident in self.requested:
            self.all_live()
            answer = "ACTIVE"
        else:
            self.requested.add(ident)
            if {x["ident"] for x in pend} <= self.requested:
                self.all_live()
                answer = "ACTIVE"
            else:
                answer = "INPROGRESS"
        if not self.pending():
            self.requested.clear()
        self.activations.append((ident, answer))
        self.audit.append((ident, "ACTIVATE"))
        return answer

    def expire(self, now):
        if FLAGS.get("idle30"):
            for who, last in list(self.last_activity.items()):
                if now - last > 1800 and who not in self.requested and any(
                        x["ident"] == who for x in self.pending()):
                    self.activate(who)
        for label, s in self.sessions.items():
            if not s["alive"] or now - s["last"] <= T:
                continue
            if s["kind"] == "token" and not FLAGS.get("tokens"):
                continue
            s["alive"] = False
            for x in self.pending():
                same = x["ident"] == s["ident"] and x["session"] != label and self.sessions.get(
                    x["session"], {}).get("alive")
                other = FLAGS.get("cross") and x["session"] != label and x["ident"] != s["ident"]
                if same or other:
                    x["live"] = True
            if not self.pending():
                self.requested.clear()


TEN = Tenant()
if FLAGS.get("abort"):
    TEN.write("X", "x-portal", "a third admin's edit")


class Resp:
    def __init__(self, code, body, text=None):
        self.status_code, self._b = code, body
        self.ok = 200 <= code < 300
        self.text = text if text is not None else (json.dumps(body) if body is not None else "")
        self.raw = None
        self.request = None

    def json(self):
        if self._b is None:
            raise ValueError
        return self._b


_reads = [0]


class FakeClient:
    def __init__(self, mode, label=""):
        self.mode, self.label, self.log = mode, label or mode, []
        self.authenticated_at, self.expires_in = None, None
        self.base = "https://fake/api/v1"
        self.http = types.SimpleNamespace(cookies=types.SimpleNamespace(clear=lambda: None))
        self.ident = "L" if mode == "legacy" else "Z"

    def hosts(self):
        return {f"{self.mode} host": f"{self.mode}.fake"}

    def login(self):
        self.authenticated_at = time.monotonic()
        TEN.sessions[self.label] = {"ident": self.ident, "last": time.monotonic(), "alive": True,
                                    "kind": "legacy" if self.mode == "legacy" else "token"}
        return {"status": 200, "expires_in": 86399}

    def logout(self):
        if self.mode != "legacy" or self.authenticated_at is None:
            return None
        resp, info = self.request("DELETE", "/authenticatedSession")
        self.authenticated_at = None
        return info

    def request(self, method, path, data=None, **kw):
        if method == "GET" and path == "/status" and FLAGS.get("drop"):
            _reads[0] += 1
            if _reads[0] in (int(FLAGS["drop"]), int(FLAGS["drop"]) + 1):
                import requests
                raise requests.exceptions.ConnectionError("Remote end closed connection without response")
        now = time.monotonic()
        TEN.expire(now)
        s = TEN.sessions.get(self.label)
        code, body, text = 200, None, None
        p = path.split("?")[0]
        if s is None or (self.mode == "legacy" and not s["alive"]):
            code, body = 401, {"code": "SESSION_NOT_VALID"}
        else:
            s["alive"], s["last"] = True, now      # a token's backend session comes back on use
            TEN.last_activity[self.ident] = now
            if method == "DELETE" and p == "/authenticatedSession":
                if TEN.pending():          # a logout activates; with nothing pending it does nothing
                    TEN.activate("L")
                s["alive"] = False
                body = {}
            elif method == "GET" and p == "/status":
                body = {"status": "PENDING" if TEN.pending() else "ACTIVE"}
            elif method == "POST" and p == "/status/activate":
                body = {"status": TEN.activate(self.ident)}
            elif method == "GET" and p == "/advancedSettings":
                body = {"apiSessionTimeout": T, "uiSessionTimeout": 1800}
            elif method == "GET" and p == "/urlCategories/lite":
                body = [{"id": k, "configuredName": v["configuredName"]} for k, v in TEN.cats.items()]
            elif method == "POST" and p == "/urlCategories":
                d = json.loads(data)
                cid = f"CUSTOM_{TEN.next_id}"
                TEN.next_id += 1
                TEN.cats[cid] = {**d, "id": cid}
                TEN.write(self.ident, self.label, f"create {d['configuredName']}")
                body = TEN.cats[cid]
            elif p.startswith("/urlCategories/") and method in ("PUT", "DELETE", "GET"):
                cid = p.split("/")[2]
                if cid not in TEN.cats:
                    code, body = 404, {"code": "NOT_FOUND"}
                elif method == "GET":
                    body = TEN.cats[cid]
                elif method == "DELETE":
                    del TEN.cats[cid]
                    TEN.write(self.ident, self.label, f"delete {cid}")
                    code = 204
                else:
                    TEN.write(self.ident, self.label, f"put {cid}")
                    body = TEN.cats[cid]
            elif method == "POST" and p == "/auditlogEntryReport":
                code = 204
            elif method == "GET" and p == "/auditlogEntryReport":
                body = {"status": "COMPLETE"}
            elif method == "GET" and p == "/auditlogEntryReport/download":
                who = {"L": "bridge-admin@example.com", "Z": "client-123", "H": "human@example.com",
                       "X": "someone@example.com"}
                lines = ["Report,Audit Log", "", "Time,Action,Category,Interface,Admin,Result"]
                lines += [f"t,{a},Activation,API,{who.get(i, i)},OK" for i, a in TEN.audit]
                text, body = "\n".join(lines), None
            else:
                code, body = 404, None
        info = {"at": c.utc_now(), "method": method, "path": f"{method} {p}", "status": code, "elapsed_s": 0.01,
                "client": self.label}
        if not 200 <= code < 300:
            info["body"] = json.dumps(body) if body else ""
        self.log.append(info)
        return Resp(code, body, text), info


c.ZiaClient = FakeClient
c.load_credentials = lambda p=None: "fake.ini"
c.missing = lambda *a: []
c.confirm_hosts = lambda t, conf: None
c._values.update({"ZIA_USERNAME": "bridge-admin@example.com", "ZIDENTITY_CLIENT_ID": "client-123"})
c.write_out = lambda name, data: c.REPO / "scripts" / "out" / "fake.json"
sys.stdin = io.StringIO("\n" * 50)
import probe_activation_scope as po  # noqa: E402

po.other_users = lambda: ["12345 python -m intelbridge"] if FLAGS.get("busy") else []
_orig_human, _orig_step = po.human, po.step


def fake_human(tag, text, max_s):
    if FLAGS.get("nohuman"):
        def slow(m):
            end = time.monotonic() + m
            while time.monotonic() < end:
                _sleep(5)
                po.keepalive()
            return None
        po.wait_for_enter = slow
    else:
        if tag == "D3":
            TEN.write("H", "h-portal", "description of scope-h")
            TEN.activate("H")
        po.wait_for_enter = lambda m: (_sleep(20), "")[1]
    return _orig_human(tag, text, max_s)


_crashed = [False]


def fake_step(label, /, **kw):
    out = _orig_step(label, **kw)
    if FLAGS.get("intruder") == label:
        TEN.write("X", "x-portal", "a third admin's edit mid-run")
    if FLAGS.get("crash") == label and not _crashed[0]:
        _crashed[0] = True
        raise RuntimeError(f"simulated crash after {label}")
    return out


po.human, po.step = fake_human, fake_step
sys.argv = (["probe_activation_scope.py"] + (["--skip-portal"] if FLAGS.get("skip") else [])
            + (["--legs", FLAGS["legs"]] if FLAGS.get("legs") else []))
rc = po.main()

# --- verdict ------------------------------------------------------------------------------------
by = {s["step"]: s for s in po.steps}


def g(name, key):
    return by.get(name, {}).get(key)


row = {
    "A3": g("A3_l_activate", "answer"), "A4": g("A4_watch", "active"), "A6": g("A6_watch", "active"),
    "A7": g("A7_z_activate", "answer"),
    "D4": g("D4_watch", "active"), "D5": g("D5_z_activate", "answer"),
    "B3": g("B3_z_activate", "answer"), "B4_again": g("B4_z_activates_again", "answer"),
    "B_flip": g("B4_timeline", "flip"), "B6_L2": g("B6_l_session", "http"),
    "C_flips": g("C_timeline", "flips"), "E_flip": g("E2_timeline", "flip"), "C_tokens": {k: g("C_end_tokens", k) for k in ("za", "z0", "zb")},
}
probe_acts = {i for i, _ in TEN.activations if i in ("L", "Z")}
print("ROW", json.dumps(row, default=str))
print("RC", rc, "| error:", (by.get("cleanup_final") and None) or None)
print("CHECK left categories:", {k: v["configuredName"] for k, v in TEN.cats.items()},
      "| pending:", [(x["ident"], x["what"]) for x in TEN.pending()],
      "| probe activated as:", sorted(probe_acts), "| wrote:", sorted(po.wrote),
      "| activated as an identity that didn't write:", sorted(probe_acts - po.wrote),
      "| legacy sessions alive at the end:", [k for k, s in TEN.sessions.items() if s["kind"] == "legacy" and s["alive"]],
      "| silent violations:", [s["step"] for s in po.steps if "SilentViolation" in json.dumps(s)])
print("AUDIT", [(s.get("n"), s.get("other")) for s in po.steps if s["step"] == "audit"])
