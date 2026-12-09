"""Hand-written mutants of PR 3's logic (operability and the refused-removal fallback), for mutate.py.

Same format as mutants.py: (id and description, file, exact text, replacement).
MUTANTS covers PR 3a; FALLBACK covers PR 3b and is added when PR3_FALLBACK is set
(run it on a tree that has the fallback):
  PR3_FALLBACK=1 .venv/bin/python scripts/mutation/mutate.py SRC WORK scripts/mutation/mutants.py \\
      scripts/mutation/mutants_pr3.py
NO_CHANGE covers the logout of a real run with nothing to change, and is added when
PR3_NO_CHANGE is set (run it on a tree that has that fix).

Last full runs (2026-12-08), with mutants.py: feat/pr3-operability at 4f98205, 231 of
231 killed; feat/pr3-refused-removals, 259 of 260 killed at d300d98. The survivor,
Q75, was killed by a test added in bc4eb91. With PR3_NO_CHANGE: the no-change logout
fix (04446f4, on feat/pr3-operability at 62946a3), 236 of 236 killed; merged with
feat/pr3-refused-removals at 5399bf8, with PR3_FALLBACK too, 265 of 265 killed.
"""
IB = 'intelbridge/intelbridge.py'
ZS = 'intelbridge/zscaler/zscaler.py'
RS = 'intelbridge/zscaler/run_state.py'
UT = 'intelbridge/util/util.py'
AU = 'intelbridge/auth/auth.py'
IN = 'intelbridge/indicators/indicators.py'

MUTANTS = [
 # --- log hygiene ------------------------------------------------------------------
 ('Q01 user name unmasked', UT, '        return MASK + "@" + value.rsplit("@", 1)[1]', '        return value'),
 ('Q02 short IDs show last 4', UT, 'value[-4:] if len(value) >= 12 else ""', 'value[-4:]'),
 ('Q03 IDs shown whole', UT, '    return MASK + (value[-4:] if len(value) >= 12 else "")', '    return value'),
 ('Q04 sign-in logs user', AU, 'Authenticating user {masked(zs_username)}', 'Authenticating user {zs_username}'),
 ('Q05 logout logs user', AU, 'Logging out user {masked(zs_username)}', 'Logging out user {zs_username}'),
 ('Q06 Falcon logs client', AU, 'Authenticating client {masked(cs_client)}', 'Authenticating client {cs_client}'),
 ('Q07 log files 0644', UT, '    return os.open(path, flags, 0o600)', '    return os.open(path, flags, 0o644)'),
 ('Q08 run log not pre-created', UT, '    os.close(_private(file, os.O_WRONLY | os.O_CREAT | os.O_APPEND))', '    pass'),
 ('Q09 rejected log default mode', UT, "    with open(data_file, 'a', opener=_private) as f:", "    with open(data_file, 'a') as f:"),
 ('Q10 data log default mode', UT, "    with open(data_file, 'w', opener=_private) as f:", "    with open(data_file, 'w') as f:"),
 ('Q11 log dirs not created', UT, '        os.makedirs(d, mode=0o700, exist_ok=True)', '        pass'),
 # --- exit status --------------------------------------------------------------------
 ('Q12 lock exits 1', IB, 'EXIT_LOCKED = 75', 'EXIT_LOCKED = 1'),
 ('Q13 lock exit ignores dry run', IB, '            if chron == 1 or self.dry_run:\n                sys.exit(EXIT_LOCKED)',
  '            if chron == 1:\n                sys.exit(EXIT_LOCKED)'),
 ('Q14 pending stop ignores dry run', IB, '        if chron == 1 or self.dry_run:\n            sys.exit(1)',
  '        if chron == 1:\n            sys.exit(1)'),
 # --- category_name ------------------------------------------------------------------
 ('Q15 category_name ignored', ZS, "    return raw.strip() if raw and raw.strip() else DEFAULT_CATEGORY_NAME",
  "    return DEFAULT_CATEGORY_NAME"),
 ('Q16 category_name not stripped', ZS, "    return raw.strip() if raw and raw.strip() else DEFAULT_CATEGORY_NAME",
  "    return raw if raw and raw.strip() else DEFAULT_CATEGORY_NAME"),
 # --- read-only switches ---------------------------------------------------------------
 ('Q21 state writes ignore READ_ONLY', RS, '    if not READ_ONLY:\n        write_json(path, data)', '    if True:\n        write_json(path, data)'),
 ('Q22 mark_finished ignores READ_ONLY', RS, '    if READ_ONLY:\n        return\n    try:', '    if False:\n        return\n    try:'),
 ('Q23 ZIA writes allowed', ZS, '    if READ_ONLY and method != "GET" and not (method == "POST" and _path(url).endswith("/urlLookup")):',
  '    if False:'),
 ('Q24 any POST allowed', ZS, '    if READ_ONLY and method != "GET" and not (method == "POST" and _path(url).endswith("/urlLookup")):',
  '    if READ_ONLY and method not in ("GET", "POST"):'),
 ('Q27 dry run outside read_only', IB, '        if self.dry_run:\n            with read_only():', '        if self.dry_run:\n            with contextlib.nullcontext():'),
 # --- dry run --------------------------------------------------------------------------
 ('Q28 dry run may create', IB, 'validate_category(zs_token, create=create and not self.dry_run)', 'validate_category(zs_token, create=create)'),
 ('Q29 no stand-in category', IB, '        if category is None and create and self.dry_run:', '        if False:'),
 ('Q30 stand-in while creation barred', IB, '        if category is None and create and self.dry_run:', '        if category is None and self.dry_run:'),
 ('Q31 dry run activates leftovers', IB, '            if self.dry_run:\n                activate_first = (', '            if False:\n                activate_first = ('),
 ('Q32 dry run syncs', IB, '        if self.dry_run:\n            self._end_dry_run(', '        if False:\n            self._end_dry_run('),
 ('Q34 dry-run status ignores reasons', IB, '        code = 1 if reasons else 0', '        code = 0'),
 ('Q35 dry run forgets quota-full', IB, '        if quota_full and len(over_budget) + len(plan.evicted) > 0:', '        if False:'),
 ('Q36 dry run forgets empty pull', IB, '        if not candidates:\n            reasons.append', '        if False:\n            reasons.append'),
 # --- preflight ------------------------------------------------------------------------
 ('Q40 preflight ignores the lock', IB, '            held = lock.acquire()', '            held = True'),
 ('Q41 preflight never fails', IB, "        return 1 if counts['FAIL'] else 0", '        return 0'),
 ('Q43 lookup check re-signs in', ZS, '    return _send_once("POST", "/urlLookup", token, data=json.dumps([SEED_URL])).status_code',
  '    return _send("POST", f"{zs_hostname}/api/v1/urlLookup", {}, token, data=json.dumps([SEED_URL]))[0].status_code'),
 ('Q44 admin auditor flag ignored', IB, "        elif role.get('isAuditor') or role.get('adminIsAuditor'):", "        elif role.get('isAuditor'):"),
 ('Q46 login matched with case', ZS, "and str(u.get('loginName', '')).lower() == login_name.lower()]", "and str(u.get('loginName', '')) == login_name]"),
 ('Q47 any role matches', ZS, "if isinstance(r, dict) and r.get('id') == me[0]['role'].get('id')),", "if isinstance(r, dict)),"),
 ('Q48 dirs always writable', IB, '            if os.path.isdir(d) and os.access(d, os.W_OK):', '            if True:'),
 ('Q49 quota room not compared', IB, '            elif remaining + len(current) < ind.limit:', '            elif False:'),
 ('Q50 Falcon always accepted', IN, '    if status == 200:\n        total = ((body.get("meta")', '    if True:\n        total = ((body.get("meta")'),
 ('Q51 pending status passes', IB, '            if status == "ACTIVE":\n                report("PASS", "ZIA /status"', '            if True:\n                report("PASS", "ZIA /status"'),
 ('Q52 preflight may create', IB, '            category, token = validate_category(token, create=False)', '            category, token = validate_category(token)'),
 # --- category_name guard (any existing category without the seed) ------------------
 ('Q17 takeover guard off', ZS, "    if zs_url_category != DEFAULT_CATEGORY_NAME and not content['has_seed']:", "    if False:"),
 ('Q19 guard on the default name', ZS, "    if zs_url_category != DEFAULT_CATEGORY_NAME and not content['has_seed']:",
  "    if not content['has_seed']:"),
 ('Q20 guard skips categories without urls', ZS, "    if zs_url_category != DEFAULT_CATEGORY_NAME and not content['has_seed']:",
  "    if zs_url_category != DEFAULT_CATEGORY_NAME and content['urls'] and not content['has_seed']:"),
 # --- read-only switches, after review round 1 ---------------------------------------
 ('Q25 read_only skips state', IB, '    zia.READ_ONLY = run_state.READ_ONLY = utils.READ_ONLY = True', '    zia.READ_ONLY = utils.READ_ONLY = True'),
 ('Q26 read_only never reset', IB, '    finally:\n        zia.READ_ONLY = run_state.READ_ONLY = utils.READ_ONLY = False', '    finally:\n        pass'),
 ('Q33 read_only skips logs', IB, '    zia.READ_ONLY = run_state.READ_ONLY = utils.READ_ONLY = True', '    zia.READ_ONLY = run_state.READ_ONLY = True'),
 ('Q80 rejected log ignores READ_ONLY', UT, '    if READ_ONLY:\n        return\n    rejected_indicators_data', '    rejected_indicators_data'),
 ('Q81 dry run outside read_only allowed', IB, '        if self.dry_run and not (zia.READ_ONLY and run_state.READ_ONLY and utils.READ_ONLY):', '        if False:'),
 # --- dry run, after review round 1 ----------------------------------------------------
 ('Q37 dry run trusts its first status', IB, 'status_now, token = (None, token) if pending else self._status_before_logout(token)',
  'status_now, token = (None, token) if pending else ("ACTIVE", token)'),
 ('Q38 dry run never logs out', IB, '        self._log_out_if_nothing_pending(token, status_now, "Dry run")', '        pass'),
 ('Q82 logout ignores status', IB, '        if status != "ACTIVE":\n            logging.info(f"{who}: not logging out', '        if False:\n            logging.info(f"{who}: not logging out'),
 ('Q83 no lag wait before logout', IB, '            if status == "ACTIVE" and run_state.started_within(RECENT_RUN_SECONDS):\n                time.sleep(STATUS_LAG_SECONDS)\n                status, token = get_status(token)\n            return status, token',
  '            return status, token'),
 ('Q84 late pending not predicted', IB, '        stops = (not pending and', '        stops = False and (not pending and'),
 ('Q85 late pending stops plans without writes', IB, ' and bool(to_add or plan.remove)\n', '\n'),
 ('Q86 stand-in takes no seed slot', IB, "        if remaining is not None and category['id'] is None:", '        if False:'),
 ('Q87 seed always said restored', IB, '(" and would be restored before removing" if plan.remove else "")', '" and would be restored before removing"'),
 # --- preflight, after review round 1 --------------------------------------------------
 ('Q42 preflight logs out on its first status', IB, '            status, token = self._status_before_logout(token)\n            self._log_out_if_nothing_pending(token, status, "Preflight")',
  '            self._log_out_if_nothing_pending(token, status, "Preflight")'),
 ('Q45 policy access ignored', IB, "        elif role['policyAccess'] != \"READ_WRITE\":", '        elif False:'),
 ('Q53 lookup refusal passes', IB, '                    report("FAIL", "URL lookup", f"POST /urlLookup answered HTTP {code}")',
  '                    report("PASS", "URL lookup", f"POST /urlLookup answered HTTP {code}")'),
 ('Q88 lookup 429 fails', IB, '                elif code == 429 or code >= 500:', '                elif False:'),
 ('Q89 role without fields passes', IB, "        elif role.get('policyAccess') is None:", "        elif role.get('policyAccess') is None and False:"),
 ('Q90 preflight without single attempts', IB, '            with read_only(), single_attempts():', '            with read_only():'),
 ('Q91 re-auth allowed', IB, '    zia.MAX_AUTH_RETRIES = 0\n', '\n'),
 ('Q92 ZIA retries allowed', IB, '    zia.http_settings = dataclasses.replace(zia.http_settings, max_retries=0)\n', '\n'),
 ('Q93 sign-in retries allowed', IB, '    auth.http_settings = dataclasses.replace(auth.http_settings, max_retries=0)\n', '\n'),
 ('Q94 settings not restored', IB, '    finally:\n        zia.http_settings, auth.http_settings, zia.MAX_AUTH_RETRIES = saved', '    finally:\n        pass'),
 ('Q95 no lock: checks go on', IB, '            logging.info("Preflight: 0 passed, 0 warnings, 1 failed, 0 not checked.")\n            return 1',
  '            held = True'),
]

# The refused-removal fallback (PR 3b). Applied only when the branch has it.
FALLBACK = [
 ('Q60 no fallback', IB, '            if refused:\n                writes_before = zia.writes_maybe_applied', '            if False:\n                writes_before = zia.writes_maybe_applied'),
 ('Q61 fallback drops retired', IB, "            refused = [u for u in removed['rejected_urls'] if u in stale]", "            refused = list(removed['rejected_urls'])"),
 ('Q62 fallback during add-back', IB, "        if removed is not None and not rest_counts['unisolated']:", '        if removed is not None:'),
 ('Q63 lost reply not activated', IB, '                replaced = zia.writes_maybe_applied != writes_before', '                replaced = False'),
 ('Q64 lost reply = only what it took', IB, '                replaced = zia.writes_maybe_applied != writes_before', "                replaced = bool(result['taken'])"),
 ('Q65 no read-back after replace', IB, "        if (removed and removed['pushed']) or replaced:", "        if removed and removed['pushed']:"),
 ('Q66 seed not expected after replace', IB, '            expected = ([SEED_URL] if replaced else []) + \\', '            expected = [] + \\'),
 ('Q67 read-back blind to the seed', IB, "            present = (set(current['urls']) | ({SEED_URL} if current['has_seed'] else set())) if current else set()",
  "            present = set(current['urls']) if current else set()"),
 ('Q68 replace may drop the seed', ZS, '    gone = set(drop) - {SEED_URL}', '    gone = set(drop)'),
 ('Q69 replace without the seed', ZS, "    if SEED_URL not in current:\n        result['why'] = \"the category's seed URL is missing\"\n        return result",
  '    if False:\n        pass'),
 ('Q70 no size cap', ZS, '    if len(keep) > MAX_REPLACE_URLS:', '    if False:'),
 ('Q71 cap one short', ZS, '    if len(keep) > MAX_REPLACE_URLS:', '    if len(keep) >= MAX_REPLACE_URLS:'),
 ('Q72 only urls sent', ZS, "data=json.dumps({**category, 'urls': keep}))", "data=json.dumps({'urls': keep}))"),
 ('Q73 echo not checked', ZS, "    still = set(echo['urls']) & set(removing)", '    still = set()'),
 ('Q74 refused count kept', IB, "            removed['rejected'] -= len(taken)", '            pass'),
 ('Q75 refused reply counted', ZS, "    if not 200 <= response.status_code < 300:\n        log_http_error(response)\n        result['why']",
  "    if False:\n        log_http_error(response)\n        result['why']"),
 ('Q76 replace errors raise', IB, '                except Exception as err:\n                    result = {', '                except ZeroDivisionError as err:\n                    result = {'),
 ('Q77 replace not a change', IB, '                changed = changed or replaced', '                pass'),
 ('Q78 nothing-to-drop still sent', ZS, '    if not removing:\n        return result', '    if False:\n        return result'),
 ('Q96 replace retried', ZS, "        response = _send_once(\"PUT\", path, token, write=True, data=json.dumps({**category, 'urls': keep}))",
  "        response, _ = _send_write(\"PUT\", f\"{zs_hostname}/api/v1{path}\", {'cookie': 'JSESSIONID=' + str(token)}, token, data=json.dumps({**category, 'urls': keep}))"),
 ('Q97 accepted replace not counted', ZS, '    if write and (200 <= response.status_code < 300 or response.status_code >= 500):\n        _note_write()',
  '    if False:\n        _note_write()'),
 ('Q98 lost-reply replace not counted', ZS, '    except TRANSIENT_ERRORS:\n        if write:\n            _note_write()\n        raise', '    except TRANSIENT_ERRORS:\n        raise'),
 ('Q99 replace read re-signs in', ZS, '        response = _send_once("GET", path, token)',
  '        response, _ = _send("GET", f"{zs_hostname}/api/v1{path}", {\'cookie\': "JSESSIONID=" + str(token)}, token)'),
 ('Q100 other fields not compared', IB, '                    lost = zia.fields_changed(before, whole)', '                    lost = []'),
 ('Q101 field lists compared in order', ZS, '        return sorted(json.dumps(v, sort_keys=True) for v in value) if isinstance(value, list) else value', '        return value'),
 ('Q102 volatile fields compared', ZS, '                  if k not in VOLATILE_FIELDS and v not in', '                  if v not in'),
 ('Q103 taken only from the reply', IB, '                taken = [u for u in refused if u not in present]', '                pass'),
 ('Q104 reply without urls counted', ZS, "    if not isinstance(echo, dict) or not isinstance(echo.get('urls'), list):", "    if not isinstance(echo, dict):"),
 ('Q105 cap back at 25,000', ZS, 'MAX_REPLACE_URLS = 10000', 'MAX_REPLACE_URLS = 25000'),
]

# A real run with nothing to change logs out only if /status shows ACTIVE (stacked on
# PR 3a). Applied only when the branch has it.
NO_CHANGE = [
 ('Q106 no-change logout unconditional', IB,
  '                status, token = self._status_before_logout(token)\n                self._log_out_if_nothing_pending(token, status, "Run")',
  '                zs_logout(token)'),
 ('Q107 no-change trusts its first status', IB,
  '                status, token = self._status_before_logout(token)\n                self._log_out_if_nothing_pending(token, status, "Run")',
  '                status = "ACTIVE"\n                self._log_out_if_nothing_pending(token, status, "Run")'),
 ('Q108 no-change status read unguarded', IB,
  '                status, token = self._status_before_logout(token)\n                self._log_out_if_nothing_pending(token, status, "Run")',
  '                status, token = get_status(token)\n                self._log_out_if_nothing_pending(token, status, "Run")'),
 ('Q109 no-change never logs out', IB, '            self._log_out_if_nothing_pending(token, status, "Run")', '            pass'),
 ('Q110 no-change keeps its record', IB, '            run_state.mark_finished()\n            # The lookups can take hours',
  '            pass\n            # The lookups can take hours'),
]

import os
if os.environ.get("PR3_FALLBACK"):
    MUTANTS = MUTANTS + FALLBACK
if os.environ.get("PR3_NO_CHANGE"):
    MUTANTS = MUTANTS + NO_CHANGE
