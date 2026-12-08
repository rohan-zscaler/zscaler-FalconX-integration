"""
probe_replace.py
PR 3b's live acceptance: the bridge's own replace_without() on a throwaway category.

The fallback removes stale entries that REMOVE_FROM_LIST refuses with one PUT of the
category's whole list, without an `action`. probe_batch2 tested that only on a
3-URL category. For each size N this:
1. checks that nothing is pending in ZIA, and holds the bridge's run lock (state/lock
   in the current directory), so no bridge run overlaps;
2. creates "ProbeTest-<date>-replace-<N>" holding the bridge's seed URL, with a
   description and a keyword, and adds N URLs to it (ADD_TO_LIST, 5,000 per PUT);
3. calls replace_without() to drop 3 of them (and one that isn't there), timing it.
   A category that would hold more than MAX_REPLACE_URLS (10,000) afterwards must
   not be replaced: the default sizes end exactly at the cap (10,002 + the seed -
   3 = 10,000) and one over it;
4. reads the category back: the 3 are gone (or, over the cap, still there); the
   seed, the other N-3, the description and the keyword are still there, and no
   other field changed;
5. deletes the category and activates, so nothing it made stays.
Then it signs out once, if nothing is pending. It leaves state/ as it is. Sizes that don't fit in the remaining URL quota are skipped.

ProbeTest categories are in no policy rule, so activating them changes no enforcement.
It writes nothing to the bridge's category.

Run it from the directory that holds the bridge's config.ini (run/pr1), with the
bridge checkout to test:
  cd run/pr1
  ../../.venv/bin/python ../../scripts/probe_replace.py --bridge <checkout>/intelbridge \
      --confirm-host <ZIA host> --sizes 1000 5000 10002 10003
"""
import argparse
import json
import pathlib
import sys
import time
from urllib.parse import urlsplit


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bridge", required=True, help="the intelbridge/ directory of the checkout to test")
    p.add_argument("--confirm-host", required=True, help="the ZIA API host, as a check that it is the test tenant")
    p.add_argument("--sizes", type=int, nargs="+", default=[1000, 5000, 10002, 10003])
    args = p.parse_args()
    if not pathlib.Path("config.ini").exists():
        sys.exit("Run this from the directory that holds the bridge's config.ini.")
    sys.path.insert(0, str(pathlib.Path(args.bridge).resolve()))
    from auth.auth import zs_auth, zs_logout
    import zscaler.zscaler as zs
    from zscaler import run_state
    run_state.READ_ONLY = True            # leave state/ as it is; the lock still works
    host = urlsplit(zs.zs_hostname).hostname
    if host != args.confirm_host:
        sys.exit(f"config.ini points at {host}, not {args.confirm_host}; not running.")
    lock = run_state.RunLock()
    if not lock.acquire():
        sys.exit("A bridge run holds state/lock here; try again when it has finished.")
    api = f"{zs.zs_hostname}/api/v1"
    date = time.strftime("%Y%m%d", time.gmtime())
    results = []
    token = zs_auth()

    def call(method, path, write=False, **kw):
        nonlocal token
        headers = {"content-type": "application/json", "cache-control": "no-cache",
                   "cookie": f"JSESSIONID={token}"}
        send = zs._send_write if write else zs._send
        started = time.monotonic()
        resp, token = send(method, f"{api}{path}", headers, token, **kw)
        time.sleep(zs.PUT_INTERVAL_SECONDS if write else 0)
        return resp, round(time.monotonic() - started, 1)

    try:
        status = call("GET", "/status")[0].json().get("status")
        if status != "ACTIVE":
            print(f"ZIA shows {status}: something is pending. Not running, and not signing out "
                  f"(a logout would activate it).")
            return 1
        for n in args.sizes:
            remaining = call("GET", "/urlCategories/urlQuota")[0].json().get("remainingUrlsQuota")
            if remaining is None or remaining < n + 10:
                print(f"N={n}: skipped, {remaining} URLs of quota left")
                results.append({"n": n, "skipped": f"quota {remaining}"})
                continue
            name = f"ProbeTest-{date}-replace-{n}"
            keyword = f"probetestkw{date}"
            resp, _ = call("POST", "/urlCategories", write=True, data=json.dumps({
                "configuredName": name, "customCategory": True, "superCategory": "USER_DEFINED",
                "urls": [zs.SEED_URL], "keywords": [keyword],
                "description": "Throwaway category for the bridge's full-replace probe; safe to delete."}))
            resp.raise_for_status()
            cat_id = resp.json()["id"]
            row = {"n": n, "category": name, "expect_taken": 3 if n + 1 - 3 <= zs.MAX_REPLACE_URLS else 0}
            try:
                urls = [f"r{i}.replace-probe.example.com/p" for i in range(n)]
                zs.zs_url_category = name                     # put_chunks sends it as configuredName
                counts, token = zs.push_indicators(token, cat_id, {"urls": urls}, False)
                row["added"] = counts["pushed"]
                drop = urls[:3] + ["absent.replace-probe.example.com/x"]
                started = time.monotonic()
                result = zs.replace_without(token, cat_id, drop)
                row.update(replace_s=round(time.monotonic() - started, 1), taken=len(result["taken"]),
                           why=result["why"])
                after, _ = call("GET", f"/urlCategories/{cat_id}")
                after = after.json()
                stored = set(after.get("urls") or [])
                row.update(other_fields_changed=zs.fields_changed(result["before"] or {}, after),
                           dropped_gone=not (set(urls[:3]) & stored) if row["expect_taken"] else None,
                           others_kept=set(urls[3:]) <= stored, seed_kept=zs.SEED_URL in stored,
                           description_kept=bool(after.get("description")),
                           keyword_kept=keyword in (after.get("keywords") or []),
                           size_after=len(stored))
            except Exception as err:
                row["error"] = f"{type(err).__name__}: {err}"
            finally:
                resp, _ = call("DELETE", f"/urlCategories/{cat_id}", write=True)
                row["deleted"] = resp.status_code
                zs.save_changes(token, logout=False)
            print(json.dumps(row))
            results.append(row)
    finally:
        try:
            if call("GET", "/status")[0].json().get("status") == "ACTIVE":
                zs_logout(token)
            else:
                print("Something is pending at the end; not signing out (a logout would activate it).")
        finally:
            lock.release()
    ok = all(r.get("skipped") or (r.get("taken") == r.get("expect_taken")
                                  and (r.get("dropped_gone") or not r.get("expect_taken"))
                                  and r.get("others_kept") and r.get("seed_kept") and r.get("description_kept")
                                  and r.get("keyword_kept") and r.get("other_fields_changed") == [])
             for r in results)
    print("RESULT:", "every size passed" if ok else "a size FAILED; see above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
