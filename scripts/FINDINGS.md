# Live probe findings

Measured on 2026-12-07 against a ZIA test tenant on the zscalertwo cloud (legacy API auth) and Falcon US-1.
The raw results are in `scripts/out/`, which is git-excluded.
Everything below was observed on that tenant. Where something is inferred rather than observed, it says so.

## ZIA sessions (legacy auth)

| Question | Observed | Probe |
|---|---|---|
| Timeout value | `apiSessionTimeout` = 300 s; the API admin can read it from `GET /advancedSettings` (`uiSessionTimeout` = 1800 s) | recon |
| Idle or absolute? | **Idle (sliding).** A session making a request every 30 s was still alive at 729 s (2.4× the timeout). One idle for 364 s was dead. | session |
| Response once the session is dead | `401`, body `SESSION_NOT_VALID`, the same on every later call. No 403 was seen. | session |
| Cookie | `JSESSIONID`, `Secure; HttpOnly`, `Expires` = 12 h. The cookie's expiry is not the session lifetime. | recon |
| Visibility of pending changes | **Shared across all of the admin's sessions.** A brand-new session sees `PENDING` and the uncommitted category. | activation |
| Logout | **Any live** session's logout activates the pending changes of every **live** session, including the logging-out session itself even when it changed nothing. Tested 3 ways. | activation, activation2 |
| Session expiry activates? | **Yes, but only other live sessions' changes.** When a session expires (about 300–350 s idle), ZIA activates the pending changes of the admin's *other live* sessions. The expiring session's *own* pending changes are **not** activated: they stay `PENDING` (over 9 minutes observed), and later logouts by other sessions don't activate them either. Only an explicit `POST /status/activate` does. Evidence: the `expiry` probe (the owner expired and its change stayed pending); baseline run 2 (an abandoned lookup session's expiry activated the live push session's partial changes); `expiry2` (an abandoned baseline session's expiry at exactly +300 s idle activated a live probe session's change). | expiry, expiry2, baseline-2 |
| `POST /status/activate` | From any session, it activates all pending changes, including ones left by expired sessions. | activation, activation2 |
| `/status` rate limit | `429` "Rate Limit (2/SECOND) exceeded", shared across the admin's sessions. `Retry-After: 1` comes as a header and also in the JSON body. | activation, concurrency |
| PUT `/urlCategories` rate limit | `429` "Rate Limit (1/SECOND) exceeded" when two sessions PUT at the same moment; the limit is per admin, not per session. **No 409 / edit lock seen** with concurrent writers. Sequential PUTs take about 2.5 s each, so they never reach the limit. | editlock, rate |
| `/urlLookup` burst | 12 back-to-back calls at about 3/s with no 429. The hourly cap (documented as 400/hr) was not tested, to avoid locking the tenant for an hour. | rate |
| Concurrent sessions | 5 simultaneous sessions for one admin all worked; there's no session cap at 5. | concurrency |
| Tenant restored | all `ProbeTest-*` categories deleted, activation done, quota back to 24,988, status `ACTIVE` | cleanup |

**Design consequences**

- **Retry 429 from either source.** Honor the `Retry-After` header and fall back to the JSON body. Pace writes at 1/s or slower, and never run concurrent writers. A 60 s sleep between lookups is about 20× slower than needed; pace at the documented rate and back off on 429.
- **Never abandon a session.** An abandoned session's expiry activates the live session's partial changes at an uncontrolled moment.
- **Drop the proactive re-login.** The proactive refresh in fork commit `e684c1a` (a new session every 240 s) is unnecessary and harmful. Keep one session alive, with a cheap keepalive call when it has been idle for about 4 minutes, and re-authenticate only on `401 SESSION_NOT_VALID`.
- **Partial changes can go live mid-run.** Any logout activates partial work. A change from an abandoned or expired session stays pending until the next explicit activation by anyone, including an admin clicking Activate in the portal. Explicit `/status/activate` is the only reliable trigger.
- **The sync must be safe to activate at any point.** Add first, then remove only stale URLs.
- **Activate at checkpoints.** Call activate after the add phase and after the remove phase. Never rely on logout or expiry to do it.
- **Crash recovery.** If `/status` is already `PENDING` when a run starts, log that a previous run (or someone else) left changes unactivated.
- **Handoff risk 6 is moot.** `save_changes()` activating from a fresh session does activate the run's changes.
- **A crash in the current code is dangerous.** If the remove phase ran, an admin's next Activate in the portal pushes an emptied category live.

## ZIA URL validator (`PUT /urlCategories/{id}?action=ADD_TO_LIST`, one URL per call)

| Input | Result |
|---|---|
| Any scheme: `http://`, `https://`, `ws://`, `wss://`, `tcp://`, `mtls://` | **400** `Invalid urls [<url>]` |
| HTML entities (`&amp;`, `&#x2F;`, `&#47;`, `&lt;`) or `<` / `>` | **400** `URLs must not contain HTML content` (doesn't name the URL) |
| `<script>…`, `%3Cscript%3E`, `?onerror=1` | **406** `Request Rejected`, from a web application firewall in front of the API (doesn't name the URL) |
| Backslash, userinfo (`user@host`), IPv6 literal, non-ASCII host, non-ASCII path, markdown link | **400** `Invalid urls [<url>]` |
| More than 1024 characters | **400** `Invalid urls [...]` (1024 accepted, 1025 rejected) |
| Accepted | host, path, query, `host:port[/path]`, fragment, trailing slash, trailing dot, leading-dot wildcard, `[]()`, quotes, literal space, percent-encoding (including `%3Cb%3E`), punycode, `.html` paths, `t.js?site=`, OAuth error URLs |
| Real Falcon corpus samples, scheme stripped | **all 49 accepted** (port+path+query, ws/tcp/mtls hosts, fragments, 300+ char URLs) |
| A batch with one bad URL | the whole batch fails; for `Invalid urls` the body names the offending URL(s) |
| ADD of a URL already present / REMOVE of one absent | **200 / 200**, so both are idempotent |
| Stored form | Stored exactly as sent. Case is preserved, and `UPPER.Probe.Example.com/A/B`, `upper.probe.example.com/A/B` and `upper.probe.example.com/a/b` are **three separate entries**, each counted against quota. Storage order is not insertion order. |
| Largest PUT tried | 10,000 URLs accepted in 28.5 s (larger sizes were not tried, because of quota) |
| Category create (integration payload) | **400** `Request body is invalid.` (upstream issue #40). Isolated with single-field variants (results recorded from the session transcript, not saved to `scripts/out/`): `{id:0, customCategory:"true"}` 400; `{id:0, customCategory:true}` 400; no `id` → 200 (with string or boolean `customCategory`, and with `type`); `id:"ANY"` → 200. The cause is `"id": 0`. |

**Design consequences**

- **Normalize every URL.** Strip the scheme. Lowercase the host, and convert an IDN host to punycode instead of rejecting it. Percent-encode non-ASCII paths. Keep the port, path and query.
- **Strip the fragment.** It's accepted, but browsers never send fragments, so an entry with one probably never matches. That last part is an inference, not tested.
- **Reject what ZIA would reject.** Entities, `<` and `>`, backslash, userinfo, IPv6 literals, and anything over 1024 characters.
- **Commit `14e9ae1` blamed the wrong URLs.** It said `.html`, `t.js?site=` and OAuth URLs were rejected; all three are accepted. The real causes are entities, angle brackets and schemes.
- **The `[]()` filter in the June patched copy is unnecessary.** Brackets and parentheses are accepted.
- **Handle failures by type:**
  - `400 Invalid urls [...]`: drop the named URLs and retry.
  - `400 HTML content` or `406`: bisect the chunk to find the offender.
  - A `406` must never end the run. The current code raises on it.
- **Large chunks are fine.** Since the 400 names the bad URLs, chunks of 1,000–5,000 work without the blast radius that motivated chunks of 100.

## Falcon indicator pull (2,000 high-confidence URL indicators)

| Finding | Detail |
|---|---|
| Current normalization keeps only the host for port+path URLs | 1,003 of 2,000 (998 IP hosts, 5 domains), e.g. `www.wc-vps.top:59818/cx` → `www.wc-vps.top` |
| Duplicates after current normalization | 724 of 2,000 (36%); e.g. `43.142.89.112` appears 34 times |
| Duplicates after scheme-aware canonicalization | 154 (http/https variants, fragments) |
| Pagination | Truncating the Next-Page marker to whole seconds skips indicators that share the boundary second (2 per page here). Following Next-Page verbatim fixes it. |
| Schemes in the feed | http 1150, https 833, ws 12, wss 2, mtls 2, tcp 1 |

## Tenant facts

- URL quota: 25,000 custom URLs (24,988 remaining before the probes).
- No "CrowdStrike" category existed before testing.

## Baseline: current fork code (`model-chunk-keyerror-fix` @ `3d6dbf1`), `limit=1000`

The "CrowdStrike" category was pre-created with the integration's seed URL, because the code's own create call returns 400 (see above).
An observer session (`scripts/observe.py`) polled `/status` and the category's URL count throughout. It never logged out mid-run.

| | Run 1 (empty category) | Run 2 (category holds run 1's URLs) |
|---|---|---|
| Exit / wall time | 0 / 12m 20s | 0 / 13m 38s |
| Falcon pulled → prepared | 1000 → 1000 (the filter rejected none) | 1000 → 1000 |
| `/urlLookup` sent → received | 1000 → **958** (ZIA deduplicated the copies the current normalization created; this is the "33/32/41 missing URLs") | 1000 → **940** |
| Skipped: already flagged by Zscaler | 472 | 468 |
| PUT attempted / acknowledged | 486 / 486 | 472 / 472 |
| Distinct URLs in category afterwards | 453 (+ seed) | 436 (+1) |
| Proactive re-logins | 2 | 2 |
| Time in lookups (60 s sleep per chunk) | 10m 25s | 10m 20s |
| Errors (401/403/409/412/429/400/406) | none | none |

**Run 2 activation timeline (observer, UTC):**

```
20:23:33  PENDING   category 364   <- REMOVE phase starts (removes all old URLs)
20:24:52  PENDING   category   1   <- REMOVE done: the category is empty
20:25:03  PENDING   category  93   <- ADD phase starts
20:26:09  ACTIVE    category 357   <- ACTIVATED MID-ADD, before save_changes()
20:26:21  PENDING   category 437   <- ADD finishes
20:26:42  ACTIVE    category 437   <- save_changes() activation
```

**The protection gap is real and timing-dependent.**
- At 20:26:09 something other than `save_changes()` activated the tenant while only 357 of 437 new URLs were in place. Every URL from `old ∩ new` that hadn't been re-added yet was live-unprotected until the next activation.
- Had the same activation landed 80 s earlier, during the REMOVE phase, the live category would have been empty.
- **Trigger (confirmed by `expiry2`):** the expiry of the session the code abandoned at its 240 s proactive refresh. That lookup session's last request was about 20:20:18, and the activation came 5m50s later. Each abandoned session's expiry activates the live session's partial work, so the current design produces an uncontrolled activation roughly every 4 minutes for the whole run.
- **At production scale the gap would be hours, not seconds.** With 275k URLs the REMOVE and ADD phases are hours long, so this is a near-certainty.

**Other confirmations:**
- **`urls[1:]` is order-dependent.** REMOVE left exactly 1 URL behind (count 1), and storage order is not insertion order, so the URL kept may not be the seed.
- **Session handling held up at this size.** The 240 s proactive refresh worked; no 401 was seen. The cost: 4 sign-ins per run and abandoned sessions that trigger activations.

## Adversarial checks (2026-12-07, after the baseline)

| Question | Observed |
|---|---|
| Falcon churn (high-confidence URL, `_marker`/`last_updated` within window) | 12 h: **2,363**, 24 h: 4,898, 7 d: 15,146, 30 d: 50,339 (out of 1,914,538 total). In a newest-N window, a 12 h cycle replaces about 24% at `limit`=10K, about 9% at 25K and about 1% at 275K. |
| Large category read | 20,001-URL category: `GET /urlCategories/{id}` returned all 20,001 (778 KB, 0.8 s). `/urlCategories/lite` 35 KB, 0.4 s. The current code's `customOnly` listing is 800 KB and takes 4.3 s. |
| Can `/urlLookup` verify custom-category matching? | **No.** It returns only Zscaler-database classifications, never custom-category membership. For URLs with a port it returns no `urlClassifications` at all. Matching semantics can't be verified through the API. |
| Docs on ports and paths ([URL Format Guidelines](https://help.zscaler.com/zia/url-format-guidelines)) | Ports are allowed (`safemarch.com:10443`). A host entry matches every path under it. Entries "must be lowercase". **Firewall rules use only the host portion and ignore paths.** |

**Quota cost of normalization granularity** (the same 2,000 indicators; 1,076 have IP-literal hosts):

| Granularity | Distinct entries |
|---|---|
| Current code (port present → host only) | 1,276 |
| Exact `host[:port]/path?query` (the first proposal) | **1,975 (+55%)** |
| Exact, port dropped | 1,846 |
| **IP literal → bare IP; domain → `host/path?query`** | **1,222** |
| IP literal → `ip:port`; domain → `host/path?query` | 1,329 |
| Host only, everything | 711 |

Exact-URL fidelity costs 55% more quota than today. It also blocks *less* for IP C2 infrastructure: each `ip:port/?a=a64…` variant blocks only itself, while a bare-IP entry blocks the whole server.

## Caveats raised by the adversarial review

These lower the confidence of some rows above. None of them changes the design, which is built to stay safe however activation behaves.

- **Activation rule.**
  - `expiry2`'s control session B never reached 300 s idle. The flip was attributed to an abandoned baseline session from log timestamps, not from that session's own request log.
  - Baseline run 2's lag was 331–351 s, not exactly 300 s.
  - "The expiring session's own changes stay pending" was observed once.
  - The `session` probe overlapped other writing probes; its liveness verdict stands, but its PENDING/ACTIVE readings don't.
  - Only one admin was tested, so per-admin vs tenant-wide scope is unknown.
- **Validator.**
  - The probe cut bodies at 600 characters, so a long `Invalid urls [...]` list was never seen.
  - The URL-naming rule was tested with only one bad URL per batch.
  - Whether REMOVE validates URLs was not tested.
- **Lookup rate.** The burst test used 12 one-URL calls. It says nothing about the documented 400/hr cap or 100-URL payloads.
- **Skip rate.** The Zscaler-flagged skip rate was **about 49%** of looked-up URLs (472/958, 468/940), not "a third".

## Closing probe batch (`probe_batch2.py`, full error bodies)

| Question | Observed |
|---|---|
| 400 with 3 bad URLs of the "Invalid urls" type | Names **all 3**, comma-separated inside `[...]`. Match only after JSON-decoding the body: a backslash comes back JSON-escaped. A 1,100-character URL is echoed in full (message of 1,206 characters). |
| Mixed failure types (entity + 2 "Invalid urls" types) | Returns **only** `URLs must not contain HTML content` and names nothing. The entity error masks the others, so a chunk that returns it must be bisected. |
| Does REMOVE validate? | **Yes.** `REMOVE_FROM_LIST` of an absent URL with a scheme, an entity or a backslash → 400, the same messages as ADD. An absent valid URL → 200. Entries that today's validator would reject can't be removed by action-PUT. |
| Full-replace PUT (no `action`, full `urls` list) | **Works as a removal fallback.** `[seed, keep, drop]` → PUT `[seed, keep]` → `drop` removed (200). Not tested: whether it re-validates existing invalid entries, since none can be created now. |
| ADD/REMOVE into a 20K category | 100 URLs: ADD 3.9 s, REMOVE 3.2 s. 1,000 URLs: ADD 6.0 s, REMOVE 4.8 s. 5,000 URLs: REMOVE 14.2 s. **Every response echoes the whole category** (about 650 KB at 20K). |
| Over quota | **403** `{"code":"INVALID_OPERATION","message":"Exceeded the overall url limit of 25000. With the addition of 5000 new urls, the url count would become 25451."}`. The quota is enforced on the whole PUT. A 403 is **not** necessarily a session-ended signal, so session handling must not re-authenticate on any 403. |
| Lowercase entries | Stored as sent, and removable by the same form. |

**Design consequences:**
- **Chunks of about 1,000.** That's about 6 s per PUT at 20K. The response echo grows with category size, so the chunk size stays adaptive.
- **Quota handling.** Parse a 403 `INVALID_OPERATION` "Exceeded the overall url limit" as quota-full: stop adding, don't retry. Pre-compute the budget from `urlQuota` so it never happens.
- **Error handling by type.** For "Invalid urls", JSON-decode and split the names; drop only names that exactly match URLs in the chunk. For "HTML content" or 406, bisect.

## PR 0 acceptance (`fix/pr0-hotfixes` @ `ba33866`, `limit=1000`, same tenant)

| | Baseline run 1 / 2 (old code) | PR 0 run A / B |
|---|---|---|
| Category create | 400; created by hand | **created by the bridge (run A)** |
| Wall time | 12m 20s / 13m 38s | **1m 46s / 2m 13s** |
| Lookups (10 × 100) | about 10m 25s | **about 1m 32s** (9 s pacing) |
| Sign-ins per run | 4 (2 proactive re-logins) | **1** |
| Attempted → pushed | 486 → 486 / 472 → 472 | 474 → 474 / 474 → 474 |
| Errors (401/403/409/412/429/400/406) | none | none |
| Activations during the run (observer) | run 2: **one mid-ADD, at 357/437 URLs** | run B: **none**; the only PENDING → ACTIVE was `save_changes()` |

Observer timeline for run B (UTC):
```
22:07:26  ACTIVE   144   <- REMOVE in progress (/status lags the first PUT by a few seconds)
22:07:32  PENDING    1   <- REMOVE done
22:07:40  PENDING  443   <- ADD done
22:07:45  ACTIVE   443   <- save_changes() activation (log 22:07:44): the only activation
```
With no abandoned sessions, nothing activated mid-run. The remove-all-then-add design still leaves the category empty in the pending view for about 8 s here (hours at 275K); PR 1's diff sync removes that window.

## Adversarial review of PR 0, and the rebuild (2026-12-07)

Four independent reviewers attacked PR 0 v1 from four angles: code correctness, test adequacy, claims, and safety and behavior change.

**What they found:**
- **Two P0 regressions.** An empty Falcon result emptied and activated the category. Exhausting the rejection budget activated a depleted category.
- **A prefilter that didn't match ZIA.** It over-blocked `onclick=` and `&act;`, missed `&#47b`, and had a dead `javascript:` rule.
- **Retry and session faults.** 409 was bound to `max_retries`, 429 was unbounded, and sign-in was retried after a read timeout.
- **A weak test suite.** 19 of 28 mutants survived, and the fake treated REMOVE as ADD.
- **Overstated claims.** Examples: "runs > 5 min fail" (wrong; the timeout is idle-based and main stays busy) and "old code" (it was fork `3d6dbf1`, not upstream main).

PR 0 was rebuilt (force-pushed as `fix/pr0-hotfixes`) with all of it fixed. 34 of 34 mutants are now killed.

**New live facts from the closing probes and runs:**

| Question | Observed |
|---|---|
| Do pending removals hold quota? | **No.** Removals free quota immediately, before activation (`probe_quota_pending.py`). |
| Prefilter forms | 400 "HTML content": `&copy;2`, `&#47b` (numeric without `;`). 406: `?onload=`, `?onfocus=`, `?u=javascript:`. **Accepted:** `&act;`, `?a=1&b=2;c=3`, `?onclick=`, `?onmouseover=`, `?onsubmit=`, `?onabort=`, `?once=` (`probe_prefilter.py`). |
| `/urlLookup` echo | Returns URLs **without the trailing "/"** (`technoseal.co/` → `technoseal.co`). Sent-vs-returned matching must normalize. |
| Removing a category's last URL | 400 "At least 1 URL or keyword should be entered". The seed URL keeps a category non-empty; PR 0 v1 had removed it via `urls[1:]`. |
| Next-Page `+` | Following Next-Page verbatim honored the filter on page 2: total dropped by exactly 1,000, all IDs `url_`. |

**Acceptance of the rebuilt PR 0** (`7917405`):

| Run | Result |
|---|---|
| A2 | One activation; the seed loss was isolated to 1 URL; exit 1 (degraded, correctly) |
| B2 | Seed restored; 699 removed; 492 pushed (466 distinct); one activation; 2m 22s; exit 0 |
| C | Empty pull: nothing removed or activated; exit 1; the category stayed 466/ACTIVE |

## PR 1 acceptance (fork `main` @ `31538a3`, `limit=500`, same tenant, 2026-12-08)

PR 1 (diff sync) and PR 6 (regular packages) were merged after four adversarial review rounds and a deployment review. The final suite has 315 tests. A strict mutation run killed 163 of 164 mutants (`scripts/mutation/`); the survivor, P07, is equivalent.

All runs were made from `run/pr1`. `observe.py` polled `/status` and the category every 10 s.

| Run (local time) | Result |
|---|---|
| 21:27, first PR 1 run on PR 0's entries | The category went from 466 to 244. One activation; PENDING for about 11 s. (The console output wasn't kept.) |
| 21:30, steady state | Falcon pull before the ZIA sign-in. 216 kept; 41 looked up, 105 from the cache; 34 added, then 27 stale removed; one activation; 25 s. 244 → 251 |
| 21:31, steady state | 239 kept; 18 added, 11 removed. The observer caught it between the two writes: 251 → 269 PENDING → 258 ACTIVE. Add-first, as designed |
| 21:33 and 21:34, steady state | 230 and 251 kept; 32/27 and 11/11 added/removed; one activation each; exit 0 |
| 21:39, a pending change held by the same admin (`hold_pending.py`) | Pulled, signed in, stopped: "cannot tell are its own". No writes, exit 1 |

**Lessons for running it:**
- The live config has `[CHRON] disable_loop=0`. A copy of it makes every run a looping process that sleeps 12 hours after its cycle; three were left running by accident. For acceptance runs, set `disable_loop=1` in the copy.
- Testing "someone else's pending change" through the portal was inconclusive: it wasn't clear whether the edit was saved, or by which admin. `hold_pending.py` makes the pending change itself and keeps its session alive. Create its stop file within about 5 minutes of the bridge run: the stopped run's session expires then, and ZIA would activate the held change.
- The holder was interrupted before its cleanup, so a `ProbeTest-*-acceptance-*` category was left in the tenant. Run `zia_probe.py cleanup` to delete all probe categories.

**Still unverified:**
- whether `/status`, and activation, cover pending changes made by other admins (answered in "OneAPI and activation scope", below);
- traffic matching: case in paths, query strings, a bare IP on every port;
- the lock across real concurrent runs on the tenant. Real-process tests cover it; it wasn't run live.

## PR 3 acceptance (2026-12-08, `limit=500`, same tenant)

PR 3a (`feat/pr3-operability` @ `4f98205`) and PR 3b (`feat/pr3-refused-removals` @ `bc4eb91`) ran from `run/pr1` (`disable_loop=1`). `observe.py` polled `/status` and the CrowdStrike category every 10 s. Times are UTC.

| Step | Result |
|---|---|
| `--help` outside a config directory | Usage printed; exit 0; no `logs/` created |
| `--preflight` | 9 PASS, 1 SKIP; exit 0. The SKIP is the admin role: `/adminRoles/lite` returns the role's name ("Super Admin") but **no permission fields**, so this check can't judge write access on this tenant. The new log is `-rw-------`, the user is `****@<domain>` and the client is `****<last 4>` |
| `--dry-run`, then a real run | Plan: 23 kept, 377 new (150 flagged), 227 to add, 239 stale, trusted (400 vs 370). Run: 228 of 228 pushed, 239 of 239 removed, 0 rejected, exit 0, 18 s. One indicator of churn in between. `state/` was unchanged by the dry run except the lookup cache, and the dry run logged out once. Observer: one activation, about 11 s pending, 263 → 252 |
| A run holds the lock | A second run, `--dry-run` and `--preflight` each exited **75**; the first run exited 0. Repeated 3 times |
| A pending change held by the bridge's admin (`hold_pending.py`) | `--preflight`: `WARN ZIA /status: PENDING`, "not logging out", exit 0. `--dry-run`: "a real run would stop here", 0 logouts, exit 1. Observer: PENDING from the hold until the holder's own cleanup activated it (04:42:56–04:43:18). Repeated twice |
| `category_name = ProbeTest-…-pr3name` | Dry run: "doesn't exist; a real run would create it", exit 0. Run: created it, 251 of 251 pushed, exit 0. The CrowdStrike category stayed at 252 |
| `category_name` naming a category the bridge didn't create | `--preflight`: `FAIL category: … didn't create it`, exit 1. Run: the same RuntimeError before any write (0 add, remove or activate lines), exit 1 |
| 3b, dry run and real run | No earlier run had ever logged a refused removal, so the category held no entries ZIA refuses. The fallback stayed off (no replace) and the run changed nothing, exit 0. The dry run's 1 stale entry and the run's 0 were two indicators swapping places at the edge of the newest-500 window between the two pulls (250/151/1 vs 251/150/0, 401 distinct both times) |
| 3b, `probe_replace.py`: the bridge's own `replace_without()` | 1,000: 5.7 s; 5,000: 14.9 s; 10,002 (exactly the 10,000 cap afterwards): **22.7 s**; 10,003 (one over): not sent. Every size dropped exactly the 3 URLs, and kept the seed, the rest, the description and the keyword; `fields_changed` was empty. **The bridge's full-category body (every field from the GET) is accepted, and ZIA keeps the other fields.** |

**Notes:**
- An empty or non-JSON 2xx from `/urlCategories/lite` crashed `observe.py` (04:39). It now treats such a reply as "no data".
- The crashed observer, and every preflight or dry run that stops on pending changes, leaves a session to expire about 300 s later. A held change can only be activated by such an expiry, so the A4 runs were timed against those expiries.
- The cleanup also deleted `ProbeTest-20261208-acceptance-023915`, the category PR 1's acceptance left behind.

**Still unverified:**
- removing *real* legacy entries with the replace (this tenant has none, and none can be created now);
- a replace above 10,000 URLs;
- whether `/adminRoles/{id}` (not `/lite`) shows role permissions.

## OneAPI and activation scope (2026-12-08/09, same tenant)

These sections replace a first write-up of `probe_oneapi.py`. That write-up drew conclusions the run couldn't support. A re-check, then two reviews of every claim against the raw request log, corrected it.

**Identities.**
- **L** is the bridge's legacy API admin, a Super Admin.
- **Z** is a ZIdentity API client (vanity domain on the production cloud). It gets its token from `<vanity>.zslogin.net/oauth2/v1/token`, with `audience` `https://api.zscaler.com`, and calls `https://api.zsapi.net/zia/api/v1`. The portal's Activation menu lists it as `oauth-<id>@<org>.zscalertwo.net`.
- **H** is a portal admin who signs in through ZIdentity; it is neither L nor Z.

**The probes.**
- `probe_oneapi.py` ran 20:13–20:28 UTC.
- `probe_activation_scope.py` run 1 (legs A, D, B and C) ran 23:18–23:54 UTC, with H's screenshots of the Activation menu.
- Run 2 (Leg E) ended early on a dropped connection; run 3 (00:27–01:05 UTC) repeated it.

Every write went to throwaway `ProbeTest-*` categories. Each run ended with the tenant `ACTIVE`, nothing pending and nothing left behind.

**Zscaler's documentation** ("Saving and Activating Changes", read 2026-12-08) says:
- with several admins editing, the service pushes the changes once all of them have activated;
- an admin who activates while others are still editing shows "Activation queued", and a queued activation can't be canceled;
- Force Activate (super and full admins, in the portal) pushes all saved changes at once;
- an admin's saved changes are activated automatically after 30 minutes of inactivity (configurable in Advanced Settings) or on logout.

### Sign-in and limits (OneAPI)

| | Observed |
|---|---|
| Token | `expires_in` 86,399 s (24 h), `token_type` Bearer, no `scope`. A new token doesn't invalidate older ones: three tokens of the client all still worked after 12 minutes (Leg C). |
| Cookies | The gateway set none, so the bridge can call it without a cookie jar. |
| Rate limits | The gateway sends `x-ratelimit-limit: 5000, 5000;w=60` on ZIA calls. ZIA's own limits still apply behind it: `/status` gives 429 at 2 reads a second, `Rate Limit (2/SECOND) exceeded`, with a `Retry-After: 1` header. The token endpoint's header lists several 1-second windows (`100, 500;w=1, 100;w=1, 735;w=1`); they weren't tested. |
| Bad or missing token | 401 `{"detail": "unauthorized", "type": "", "title": "", "status": ""}`, with no `WWW-Authenticate`. A token that has actually expired was not seen. |
| Logout | There is none. |

### The bridge's writes through the gateway (Z, on a throwaway category)

| Call | Observed |
|---|---|
| ADD 1,000, ADD 5,000, REMOVE 5,000 | 200 in 5.5, 14.5 and 11.9 s; every response echoes the category, as on legacy |
| REMOVE of an absent URL | 200 |
| Full-replace PUT (the category as read, with `urls` changed) | 200; 1,002 → 12, exactly the list sent |
| A URL with a scheme; an HTML entity | 400 `{"code":"INVALID_INPUT_ARGUMENT","message":"Invalid urls [<url>]"}` and 400 `…"URLs must not contain HTML content"`: the same messages as legacy |
| `<script>` | 406 `{"message":"Request Rejected"}` (the legacy 406 body was never recorded) |
| Over quota | 403 `{"code":"INVALID_OPERATION","message":"Exceeded the overall url limit of 25000. With the addition of 50 new urls, the url count would become 25040."}`: the text the bridge parses |
| Quota after deleting a full category, before activating | Back at once: removals free quota immediately, as on legacy |
| `/urlLookup` | 200; items have `url`, `urlClassifications` and `urlClassificationsWithSecurityAlert` |

Not seen: a 429 on a PUT, and a gateway 429.

### Pending changes and activation, across identities

| Question | Observed | Where |
|---|---|---|
| Does `/status` show other identities' changes? | **Yes, for L and Z, both ways:** each read `PENDING` for the other's unactivated category and could see that category. A portal admin's changes are presumably covered too, untested. | probe_oneapi |
| What does `INPROGRESS` mean? | **ZIA's "Activation queued".** L activated while Z had saved but unactivated changes. The answer was `INPROGRESS` in 0.2 s, the Activation menu listed L under Queued Activation and Z under Currently Editing, and `/status` stayed `PENDING` for 33 s. L was a Super Admin: an API activation is not a Force Activate. | A3, A4, P1 |
| Are the queued admin's own changes live? | **No: held**, as documented. They go live with everyone else's when the queue is released. | A, D, B |
| Does another admin's ordinary activation push the bridge's half-done changes? | **No.** With Z (the bridge) holding unactivated changes, L's activation was queued (A3); L's logout pushed nothing in 64 s (A6); H's portal Activate was queued (H shown as Queued, Z still Currently Editing) and pushed nothing in 64 s (D3, D4). Only Force Activate would. | A, D |
| What releases a queued activation? | **The last editing admin activating.** Z's activation answered `ACTIVE` in 1.3 s (A7) and 1.9 s (D5), and everything queued went live with it, L's and H's changes included. | A7, D5 |
| Does a logout cancel a queued activation? | **No.** L's activation survived its own logout and went live at A7. | A6, A7 |
| Does an admin's session ending release the queue? | **Yes, for a legacy session.** L2, L's only session, saved a change and then sent nothing; Z's activation was queued behind it. 326–342 s after L2's last request (`apiSessionTimeout` 300), `/status` turned `ACTIVE`, and L2 then answered 401. L2's own changes were activated automatically, which released Z's. | Leg B |
| Do OneAPI tokens expire like legacy sessions? | **No, within 12½ minutes.** ZB held a change, with one token idle from t=180 and the original token idle from t=360, and L3's session idle and expiring from t=0. `/status` stayed `PENDING` to t=750, through all three expiry windows. So another admin's session expiry didn't push it either (L3 had nothing pending). | Leg C |
| Does an idle OneAPI client's change go live by itself? | **Yes, after about 30 minutes.** ZE saved a change, then no Z token sent anything while L read `/status` every 60 s. The reads were `PENDING` through 1,749 s and `ACTIVE` at 1,810 and 1,870 s, against `uiSessionTimeout` 1,800. Nothing went live at the 300 s API session timeout (run 2 also held it to 1,448 s). That fits the documented 30-minute inactivity rule; the client's timeout is presumably the configurable one in Advanced Settings, untested. | Leg E (runs 2, 3) |

**This revises a legacy row.** "Session expiry activates? … The expiring session's own pending changes are not activated", above, was seen once, while another session of the same admin stayed alive. In Leg B the expiring session was the admin's only one, and its own changes were activated. That fits Zscaler's per-admin rule: the admin becomes inactive, or the session counts as logged out. With another live session, the admin isn't inactive.

**Probe artefacts that affect no result:**
- **Two needless activations as L.** A 429 on `/status` was taken for "not ACTIVE", so two leg-end checks made an activation as L when nothing was pending (23:23:53 and 23:34:40). The probe now retries a 429.
- **No audit log.** `POST /auditlogEntryReport` with `startTime` and `endTime` answered 200. `GET /auditlogEntryReport` then never showed `COMPLETE`, and in run 3 it answered `RESOURCE_NOT_FOUND` "No Report to download". So this way of reading the audit log doesn't work, and the contamination check relied on H's screenshots instead. They listed only L, Z and H throughout.

### Design consequences

- **`INPROGRESS` means "queued", not done.** The bridge's changes aren't live until every other editing admin activates, logs out or goes idle. That's minutes for an API admin, documented as 30 minutes for a portal admin, or never while someone keeps editing. Fork PR #13 counts an activation only once `/status` shows `ACTIVE`: it keeps the run record, warns, and exits 1 otherwise. It also stops before writing when its first activation is queued.
- **Logging out after a queued activation is harmless.** It cancels nothing and pushes nothing (A6).
- **Other admins can't push the bridge's partial sync live** with Activate or logout, in either sign-in mode, as tested. Only Force Activate can. Add-first ordering covers that case and any automatic activation.
- **The bridge's activation can't push other admins' unfinished edits.** It only releases activations they have already asked for. The stop on other admins' pending changes stays, for a different reason: the bridge's own changes would sit queued, not live.
- **`activate_pending_changes` can't activate another admin's changes.** The bridge's activation is just queued behind them. The flag only matters for leftovers of the bridge's own admin, and in legacy mode those go live by themselves about 5 minutes after the session dies, when nobody else is editing.
- **A run that dies mid-sync goes live by itself,** or joins the queue if others are editing. In legacy mode that's about 5–6 minutes after its session's last request; in OneAPI mode about 30 minutes after the client's last request. Add-first ordering is what keeps either safe. With nobody else editing, a crash's partial state goes live without anyone activating it, so the next run must expect to find it live, not pending: it then sees `ACTIVE` and drops its record, as designed.
- **PR 2's tokens can be simple.** One token per run, and a new one on a 401. No keepalive is needed, and there are no cross-token hazards in the window tested.

## PR 2 acceptance (OneAPI, 2026-12-09, `limit=500`, same tenant)

PR 2 (`fe84fbe`, merged into the fork as `3da56e8`) ran from `run/pr1` with `auth_method = zidentity` and the API client Z (`disable_loop=1`). The suite had 544 tests; the strict mutation run killed 302 of 302 mutants. Times are UTC.

| Step | Result |
|---|---|
| `--preflight` (02:11) | 9 PASS, 1 SKIP; exit 0. `PASS ZIA sign-in: API client ****<last 4> (token from <vanity>.zslogin.net) at api.zsapi.net`. `/status`, the category (251 entries), the URL quota and `/urlLookup` all answered through the gateway. The SKIP is the admin role, by design. Its text said "this admin" for an API client; fork PR #16 fixes it. No logout |
| `--dry-run` (02:12) | Plan: 3 kept, 452 new (113 flagged), 339 to add, 248 stale, trusted (455 vs 401). 437 URLs looked up in 5 requests, no 429. Its `/status` re-check read "Pending changes: none". Nothing written; exit 0 |
| Real run (02:13) | 346 of 346 pushed, 249 of 249 removed, 0 rejected. `/status` `PENDING`, then the activation, then `ACTIVE` 2 s later. One token, no 401, no logout; exit 0, 20 s |
| Real run, steady state (02:14) | 335 kept; 9 added, 13 removed; `PENDING` → `ACTIVE`; exit 0, 19 s |
| A pending change held by L (`hold_pending.py`, 02:15:03–02:18:11) | Two bridge runs (02:15:51 and 02:16:18) each got a token, read `/status` `PENDING`, and stopped before reading the category: "cannot tell are its own", with the OneAPI wording ("With OneAPI the bridge has no session, so stopping doesn't log out onto those changes"); exit 1. The holder's reads, every 20 s, stayed `PENDING` until its cleanup deleted the category and activated (`ACTIVE` at 02:18:11) |
| Final `--preflight` (02:18) | `ACTIVE: nothing is pending`; the category had 344 entries, which is 251 + 346 − 249 + 9 − 13 |

**What this adds:**
- **A whole sync works through OneAPI**: the token, the reads, ADD and REMOVE, the activation and the `ACTIVE` check. Z's ZIA role was never read, but it was enough to edit the category and activate.
- **The stop holds across identities.** PR 1's acceptance used a change held by the bridge's own admin. Here a legacy admin's change stopped an API client's run before any write.

**Still unverified (OneAPI):**
- a token that has actually expired, and a 401 in the middle of a live run (both are covered only by tests);
- a looping run, which gets a new token every cycle;
- `cloud = beta`'s addresses;
- whether the 30-minute rule counts per client or per token;
- a portal admin's pending change stopping a OneAPI run (L's did).

## Domain acceptance (`type = domain`, 2026-12-09, `limit=500`, same tenant)

`[CROWDSTRIKE] type = domain` had never been run. The test branch (`test/domain-indicators`, fork PR #19) changes no production code: `type` only sets the Falcon filter, and a `domain_` ID goes through the URL host's canonical form. A domain is pushed as its **bare host**, with no leading dot, by decision (Rohan): subdomains aren't covered. The runs used their own directory (`run/domain`, OneAPI, `category_name = ProbeTest-domain`), so the CrowdStrike category and `run/pr1`'s state weren't touched. Times are UTC.

| Step | Result |
|---|---|
| `--preflight` (03:19) | 9 PASS, 1 SKIP; exit 0. Falcon answered `type:'domain'` with **24,609** high-confidence domain indicators, against about 1.9 million URL ones |
| `--dry-run` (03:20) | 500 pulled, **all usable**: 0 merged, 0 rejected (no `_`, private IPs or other refused forms among the newest 500). 500 looked up in 5 requests; **168 (34%) already flagged by Zscaler**. Plan: create the category, add 332; nothing written; exit 0 |
| Real run (03:22) | Created `ProbeTest-domain` and activated it (`ACTIVE` in 2 s); 332 of 332 pushed, 0 rejected; `PENDING` → `ACTIVE`; exit 0, 18 s. Lookups came from the dry run's cache |
| Second and third runs (03:22, 03:22) | 332 already in the category, 168 flagged from the cache; "Nothing changed; nothing to activate"; exit 0 |
| Cleanup (03:24) | `zia_probe.py cleanup` deleted `ProbeTest-domain` (204) and activated: `ACTIVE` |

The suite had 563 tests. The strict mutation run, with `PR3_FALLBACK` and `PR3_NO_CHANGE`, killed **309 of 309**: the 302 earlier ones (the 7 that were NOT-APPLIED at 302 now apply, after `0379bd9`) and 7 domain mutants in `mutants_domain.py`.

**Still unverified:** the shape of the domain feed beyond its newest 500, such as how common `_` and IP domains are. (URLs and domains in one run: see the next section.)

## URLs and domains in one run (`type = url,domain`, 2026-12-09, same tenant)

Rohan's requirement: one run pulls both types from Falcon into the one category, without two copies of the bridge. His decision: they share one `limit`.

**Read-only Falcon probe** (`probe_falcon_types.py`, 03:31 UTC):

| | Observed |
|---|---|
| Counts | `type:'url'` 1,914,743; `type:'domain'` 24,612. `type:['url','domain']` and `(type:'url',type:'domain')` both count exactly 1,939,355, the sum |
| Paging | 10 pages for 10,000 IDs, 0 repeats. Falcon's Next-Page filter on page 2+ kept the list: `type:['url','domain']+malicious_confidence:'high'+_marker:<'…'` |
| Order | The combined newest 2,000 are all within the union of each type's newest 2,000: the same newest-first order |
| Mix (domains in the newest N) | 100: 9%; 500: 4.2%; 1,000: 2.2%; 2,000: 19.6%; 5,000: 9.9%; 10,000: 13.1%. Domains arrive in bursts |

**Live acceptance** (fork PR #20, `feat/url-and-domain` @ `13423ec`, `run/domain`, OneAPI, `limit=2000`; the category was named `ProbeTest-domain` again):

| Step | Result |
|---|---|
| `--preflight` (03:37) | "indicator type url, domain"; 1,939,349 high-confidence url and domain indicators; 9 PASS, 1 SKIP; exit 0 |
| `--dry-run` (03:37) | 2 pages, "2000 (1607 url, 393 domain)"; 1,756 distinct (239 merged; 4 private IPs and 1 file indicator rejected); 1,366 looked up, 390 from the domain runs' cache; 497 flagged. Plan: create the category, add 1,259. Trusted (1,756 against 500) |
| Real run (03:40) | Created the category and activated it; 1,259 of 1,259 pushed, 0 rejected; `PENDING` → `ACTIVE`; exit 0, 23 s |
| Second run (03:41) | 1,258 kept; the feed moved by one (1,606/394 → 1,607/393): +1, then −1; `ACTIVE`; exit 0 |

The suite had 579 tests. The strict mutation run, with all the lists and PR 3's optional groups, killed **316 of 316**: the 302 earlier ones plus 14 in `mutants_domain.py` (D01–D14). D13 was first written as an equivalent mutant (reverse-sorting `{url, domain}` gives the intended order) and was replaced.

**What this shows:**
- **One query covers both types,** with the bridge's paging unchanged.
- **The split follows Falcon's recent updates.** With a shared `limit`, a category's mix of URLs and domains changes from run to run; the README says so.

## Scale test (2026-12-09, same tenant, the CrowdStrike category)

These runs came from `run/pr1` with OneAPI and `type = url,domain`, on fork `main` after #20 and #21. The plan asked for a run at `limit` about 10,000 and one with the quota full. Times are UTC.

| Run | Result |
|---|---|
| `limit=10000` (03:53–04:05) | 10 Falcon pages: 8,689 url, 1,311 domain; 7,211 distinct (2,784 merged, 5 rejected). 344 kept; 6,867 new, of which 2,612 were flagged. 5,966 looked up in 60 requests, about 10 s each; one (#32) answered 400 "incompatible with the URL look-up API", so its 100 were pushed unlooked-up, as designed. **4,255 of 4,255 pushed in one PUT (11 s)**, 0 rejected; `PENDING` → `ACTIVE` in 2 s; exit 0, 11 min 47 s. **One OneAPI token for the whole run**, with no 401 |
| Quota full: `fill_quota.py --leave 100` (04:22) | 20,287 placeholder URLs in a throwaway category (PUTs of 10,000, 10,000 and 287, about 17 s each); activated; **100 free** |
| `limit=12000`, quota full (04:36–04:39) | 4,599 kept; 3,987 new, 3,199 flagged, so 788 to add. "The custom URL quota holds the newest 4699 indicators; the 688 new ones older than all of them are not added." **100 of 100 pushed, 688 skipped, 0 evicted.** The extra 2,000 reached further back in time, so they were older than every kept entry. No 403. Degraded; **exit 1**, as designed |
| Filler released (04:41) | Category deleted (204), activated, 20,288 free |
| Room back (04:41–04:47) | 688 to add: **677 pushed, 11 refused** by ZIA with 400 "URLs must not contain HTML content", isolated by halving (about 45 writes) and set aside; exit 0, 5 min 52 s |
| With fork PR #22 (04:54) | "Rejected 12 indicators: HTML content" at prepare (the 11, plus one new variant); 0 refused by ZIA; 1 pushed; exit 0, **47 s** |

**The 11 refusals.** Two phishing URLs had been HTML-escaped over and over, with each `;` percent-encoded: `?utm_source=nvecta&amp%3bamp%3bamp%3b…&utm_medium=email`, in 10 variants of one and 2 of the other. ZIA reads `%3b` as `;` and refuses `&amp;` as HTML content. The pre-filter looked only for a literal `;`. Fork PR #22 also reads `%3b` as `;`, and nothing broader. The strict mutation run killed 320 of 320, 4 of them (`mutants_prefilter.py`) for this check.

**Still open:**
- **No known-rejected cache.** The plan's PR 1 called for one, but it was never built. A URL ZIA refuses in a pattern the pre-filter doesn't know is sent again, and isolated again, on every run.
- **The lookup's 400** ("incompatible with the URL look-up API") on one batch of 100 wasn't narrowed down. Those entries aren't cached, so they are looked up again while they stay new.

## Load and looping test (2026-12-09, same tenant, the CrowdStrike category)

Ten cycles ran from `run/pr1` with `type = url,domain`, on fork `main` after #22. An outer shell loop started single runs (`disable_loop=1`) every 3 hours. Cycle 9 used looping mode itself. Times are local (EST).

| Cycle | Setup | Result |
|---|---|---|
| 1 (00:26) | OneAPI, `limit=20000` | 20 pages (16,986 url, 3,014 domain); 14,089 distinct, 62 rejected before sending (47 HTML content). 5,514 lookups. **+3,204**, 0 refused; exit 0, 11 m 21 s |
| 2–4 (03:37, 06:39, 09:40) | same, 3 h apart | +105/−98, +92/−123, +112/−62; about 130–160 lookups each; exit 0, 1 m 26 s to 1 m 44 s |
| 5 (12:42) | same | **Large real churn in Falcon**: only 3,161 entries were still in the newest 20,000. 11,832 lookups in 22 min, with no 429. **+8,582 (2 PUTs), then −5,446**; the trust guard didn't hold the removal back (a complete, full-size pull); exit 0, 24 m 22 s |
| 6 (13:29) | OneAPI, `limit=50000` | 50 pages (41,091 url, 8,909 domain); 38,048 distinct. **One SSL drop** on `/urlLookup` (`UNEXPECTED_EOF_WHILE_READING`), retried after 30 s. +11,259, −13; exit 0, 26 m 40 s. 15,059 of the new entries were flagged, so the quota didn't fill |
| 7 (14:01) | **legacy**, `limit=50000` | Signed in, then logged out after `ACTIVE`. +317, −136; exit 0, 3 m 32 s |
| 8 (14:07) | legacy, `limit=100000` | 100 pages (81,188 url, 18,812 domain); 67,656 distinct. 29,325 lookups in about 54 min, with no 429. **At 14:40:11 ZIA ended the busy legacy session with 412**, about 27 min after its sign-in, with a lookup every 10 s. The bridge signed in again (1/3) and went on. **Quota full**: "holds the newest 24,987 indicators; the 12,292 new ones older than all of them are not added". +1,817, −45, then +45 into the freed room; degraded; **exit 1**, as designed, 59 m 44 s |
| 9 (15:14) | legacy, `limit=100000`, **`disable_loop=0`** | 608 lookups. **Eviction**: "the 372 oldest indicators will be retired to make room for newer ones": −372 retired, then +372; degraded. Then "Looping enabled. Sleeping for 12 hours...", and the process stayed up until it was stopped by hand. 6 m 38 s |
| 10 (15:24) | legacy, **`limit=1000`** | The trust guard allowed the shrink. "Removing 24,346 stale indicators" was **killed by Ctrl+C** after two PUTs of 5,000. **The rerun 44 s later**: "A previous run of the bridge stopped before activating; activating its pending changes now" (`ACTIVE` in 4 s), then −14,346 of 14,346, `ACTIVE`, logout; 1 m 5 s. The category ended at 641 entries |

**What this shows:**
- **Steady state every 3 hours:** about 100 adds and 100 removes, in about 1.5 minutes.
- **Large churn, up to 50 and 100 pages, and very large pushes and removals all worked.** The largest were +11,259 and −24,346.
- **Two scaling paths worked live for the first time:** the quota-full path that keeps the newest entries, and eviction.
- **The run's own recovery after a crash mid-push worked live for the first time.**
- **Looping mode's sleep worked.**
- **ZIA refused nothing** in any cycle, and every activation reached `ACTIVE`.

**Open:**
- **The legacy session ended mid-run with 412 while busy, after about 27 min.** That suggests ZIA caps a session's lifetime regardless of activity. It's unconfirmed (one event), and a probe would settle it.
- **The risk:** a session ending during the writes would activate a partial sync. Add-first keeps coverage, but it would be an activation nobody chose. A possible fix is to sign in again before the first write when the session is old; nothing is pending at that point.
- **Not tested:** a second looping cycle in-process (it needs a shorter `CYCLE_SECONDS`), and the 1-hour retry after a failed cycle.
- **About 1 lookup batch in 100 answers 400** "incompatible with the URL look-up API"; those entries are pushed without a lookup. The batches weren't narrowed down.
