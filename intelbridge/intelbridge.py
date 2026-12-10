r"""
 ______          __           ___             
/\__  _\        /\ \__       /\_ \ 
\/_/\ \/     ___\ \ ,_\    __\//\ \
   \ \ \   /' _ `\ \ \/  /'__`\\ \ \
    \_\ \__/\ \/\ \ \ \_/\  __/ \_\ \_
    /\_____\ \_\ \_\ \__\ \____\/\____\
    \/_____/\/_/\/_/\/__/\/____/\/____/
 ____                   __
/\  _`\          __    /\ \
\ \ \L\ \  _ __ /\_\   \_\ \     __      __
 \ \  _ <'/\`'__\/\ \  /'_` \  /'_ `\  /'__`\
  \ \ \L\ \ \ \/ \ \ \/\ \L\ \/\ \L\ \/\  __/
   \ \____/\ \_\  \ \_\ \___,_\ \____ \ \____\
    \/___/  \/_/   \/_/\/__,_ /\/___L\ \/____/
                                 /\____/
                                 \_/__/
intelbridge.py
Main object in module; Handles intel bridge initialization and execution
"""
import contextlib
import dataclasses
import logging
import os
import time
import configparser
import sys
import indicators.indicators as ind
from indicators.indicators import get_indicators, prepare_indicators #, write_data
import zscaler.zscaler as zia
from zscaler.zscaler import (SEED_URL, check_lookup, empty_counts, get_remaining_quota, get_status,
                             look_up_indicators, push_indicators, read_admin_role, read_category, replace_without,
                             save_changes, validate_category)
from zscaler.sync import SMALLER_PULL_ACCEPTED_AFTER_SECONDS, newest_that_fit, plan_sync
from zscaler import run_state
import util.util as utils
import auth.auth as auth
from auth.auth import cs_auth, zs_logout
from auth.auth import zs_auth
from util.util import config_flag, convert, next_hour, whole_number, write_rejected

config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
chron_config = config['CHRON']
chron = whole_number(chron_config, 'disable_loop', 'CHRON')
# [ZSCALER] activate_pending_changes (default false). If ZIA already has pending
# changes when a run starts (or before its first write) and they are not left over
# from this bridge's own unfinished run, the run stops without changing or
# activating anything. Otherwise its activation would also make someone else's
# half-finished work live. Set true only when the ZIA admin is used by the bridge
# alone.
activate_pending_changes = config_flag(config['ZSCALER'], 'activate_pending_changes', False, 'ZSCALER')
# Looping mode: seconds between cycles, and before trying again after a cycle that
# stopped (pending changes, the lock held by another run, or an error).
CYCLE_SECONDS = 12 * 60 * 60
PENDING_RETRY_SECONDS = 60 * 60
# /status can show ACTIVE for a few seconds after a write (seen after a run's
# first PUT). A record of an unfinished run younger than RECENT_RUN_SECONDS is
# therefore only dropped if /status still shows ACTIVE STATUS_LAG_SECONDS later.
# After activating, the run likewise waits up to STATUS_LAG_SECONDS for /status
# to show ACTIVE before it goes on.
RECENT_RUN_SECONDS = 5 * 60
STATUS_LAG_SECONDS = 30
STATUS_POLL_SECONDS = 5
# Exit status when another run holds the lock (EX_TEMPFAIL): that run is doing the
# work, so a scheduler that starts runs more often than one takes (hourly cron, a
# long first run) gets no false alarm. Stopping for someone else's pending
# changes stays 1: nothing was synced, and if it persists someone has to act.
EXIT_LOCKED = 75


@contextlib.contextmanager
def read_only():
    """While it lasts, nothing in ZIA or state/ changes (--dry-run, --preflight).

    ZIA requests other than reads are refused before they are sent (signing in and
    out still work), state/ records are neither written nor deleted, and nothing is
    written to logs/rejected_log/ or logs/data_log/. The lock works as usual, and
    the lookup cache is still saved: its verdicts are the ones a real run would cache.
    """
    zia.READ_ONLY = run_state.READ_ONLY = utils.READ_ONLY = True
    try:
        yield
    finally:
        zia.READ_ONLY = run_state.READ_ONLY = utils.READ_ONLY = False


@contextlib.contextmanager
def single_attempts():
    """While it lasts, each ZIA request is sent once (--preflight).

    No retries after a connection error, a timeout or a 5xx, and no new session
    when ZIA ends one: a check that keeps failing then can't take minutes, or open
    sessions whose expiry could activate pending changes. A 429 is still waited out.
    """
    saved = zia.http_settings, auth.http_settings, zia.MAX_AUTH_RETRIES
    zia.http_settings = dataclasses.replace(zia.http_settings, max_retries=0)
    auth.http_settings = dataclasses.replace(auth.http_settings, max_retries=0)
    zia.MAX_AUTH_RETRIES = 0
    try:
        yield
    finally:
        zia.http_settings, auth.http_settings, zia.MAX_AUTH_RETRIES = saved


class IntelBridge():
    def __init__(self, dry_run=False):
        """Initializes the class and saves start time
        dry_run - True to plan one run and report it, changing nothing (--dry-run)
        returns: N/A
        """
        logging.info("Initializing Intel Bridge")
        self.start_time = int(time.time())
        self.dry_run = dry_run
        return

    def pull(self, falcon, deleted):
        """Handles getting new Indicators from Falcon API.
        falcon - authenticated Falcon API client
        deleted - Boolean for pulling new or deleted indicators
        returns: (indicator IDs pulled from Falcon API, whether the pull completed)
        """
        return get_indicators(falcon, deleted)

    def sync(self, token, category, plan, to_add, free_quota):
        """Applies a sync plan to the URL category, then activates.

        Order:
        1. New URLs, as many as fit in the free quota.
        2. Stale URLs, and any kept URLs retired to make room (plan.evicted), are
           removed, if the plan allows it.
        3. The remaining new URLs, and any that the quota skipped in step 1.
        Adding first means a migration that rewrites entries never leaves their
        threats uncovered, even if the run stops part way.

        Before activating:
        - If new URLs were set aside without isolating the offender before the
          removal, nothing is removed this run. If that happens after it, the
          removed URLs are added back, retired feed URLs first.
        - Room retired for new URLs that ZIA then refused goes back to the newest
          retired URLs.
        - Stale URLs that the removal refused are taken out with one full-replace
          PUT (zscaler.replace_without), unless removed URLs are being added back.
          It runs before retired URLs are returned to room, so it can't take them.
        - After a removal the category is read back, and any kept or added URL
          that is missing is added again (and the seed, after a replace). After a
          replace, the category's other fields are compared with what was read
          before it, and the URLs it took are counted from what was read back.
        Activation happens when anything changed.

        token - Zscaler API Auth token
        category - {'id', 'content': {'urls', 'has_seed'}} from validate_category
        plan - zscaler.sync.SyncPlan
        to_add - new URLs to add, newest first, within the quota budget
        free_quota - URLs that fit before anything is removed (None if unknown)
        returns: (counts for the additions, counts for the removals or None,
                  list of reasons the run is degraded, token)
        """
        category_id, content = category['id'], category['content']
        degraded = []
        added = {'pushed': 0, 'rejected': 0, 'unisolated': 0, 'quota_skipped': 0, 'rejected_urls': []}
        removed = None
        changed = False

        def push(urls, remove=False):
            nonlocal token, changed
            counts, token = push_indicators(token, category_id, {'urls': urls}, remove)
            if counts['pushed']:
                changed = True
            return counts

        def add(urls):
            if not urls:
                return empty_counts()
            logging.info(f"[Zscaler API] Adding {len(urls)} new indicators.")
            counts = push(urls)
            for k in ('pushed', 'rejected', 'unisolated'):
                added[k] += counts[k]
            added['rejected_urls'] += counts['rejected_urls']
            return counts

        remove = plan.remove
        seed_missing = remove and not content.get('has_seed', True)
        if seed_missing:
            # ZIA refuses to remove a category's last URL ("At least 1 URL or keyword
            # should be entered"), so the seed goes back before removing. With the
            # quota full it has to wait for the removal's room.
            logging.info("[Zscaler API] Restoring the category's seed URL before removing indicators.")
            seed_missing = not push([SEED_URL])['pushed']
        first = to_add if free_quota is None else to_add[:max(0, free_quota)]
        first_counts = add(first)
        if remove and first_counts['unisolated']:
            logging.warning("[Zscaler API] New indicators were set aside without isolating the offender; "
                            "keeping the stale indicators this run.")
            degraded.append("stale indicators kept: new indicators were set aside without isolation")
            remove = False
        if remove:
            logging.info(f"[Zscaler API] Removing {len(plan.stale)} stale indicators"
                         + (f" and retiring the {len(plan.evicted)} oldest to make room" if plan.evicted else "")
                         + ".")
            removed = push(plan.stale + plan.evicted, remove=True)
            removed['readded'] = removed['refilled'] = removed['replaced'] = 0
            if seed_missing:
                seed_missing = not push([SEED_URL])['pushed']
        if seed_missing:
            degraded.append("the category's seed URL could not be restored")
        # What the removal made room for, and anything the quota skipped before it.
        rest_counts = add(to_add[len(first):] + first_counts['skipped_urls'])
        added['quota_skipped'] = rest_counts['quota_skipped']
        replaced, before, refused, taken = False, None, [], []
        if removed is not None and not rest_counts['unisolated']:
            # REMOVE validates like ADD: entries in forms ZIA now refuses can only go
            # by replacing the list. Only stale ones: a refused retired URL is in the feed.
            stale = set(plan.stale)
            refused = [u for u in removed['rejected_urls'] if u in stale]
            if refused:
                writes_before = zia.writes_maybe_applied
                try:
                    result = replace_without(token, category_id, refused)     # never signs in again
                except Exception as err:
                    result = {'taken': [], 'why': f"{type(err).__name__}: {err}", 'before': None}
                # Applied, or perhaps applied with its reply lost: activate it, and check the category.
                replaced = zia.writes_maybe_applied != writes_before
                changed = changed or replaced
                before, taken = result['before'], result['taken']
                if result['why']:
                    logging.warning(f"[Zscaler API] Could not replace the category's URL list to remove the "
                                    f"stale entries ZIA refused to remove: {result['why']}.")
        if removed and removed['pushed']:
            if rest_counts['unisolated']:
                logging.error("[Zscaler API] Some new indicators were set aside whole after removing stale "
                              "ones. Adding the removed indicators back, retired feed indicators first, as "
                              "far as the URL quota allows, before activating.")
                removed['readded'] += push(list(reversed(plan.evicted)) + plan.stale)['pushed']
                degraded.append("removed indicators added back: new indicators were set aside without isolation")
            elif plan.evicted and added['rejected']:
                back = list(reversed(plan.evicted))[:added['rejected']]
                logging.info(f"[Zscaler API] ZIA refused {added['rejected']} of the new indicators; returning "
                             f"{len(back)} of the retired indicators to the room they leave.")
                removed['refilled'] = push(back)['pushed']
                removed['readded'] += removed['refilled']
        if (removed and removed['pushed']) or replaced:
            # Check, before activating, that the removal took nothing the category should keep.
            try:
                if replaced and before is not None:
                    whole, token = zia.read_category_object(token, category_id)
                    current = zia.category_content(whole)
                    lost = zia.fields_changed(before, whole)
                    if lost:
                        logging.error(f"[Zscaler API] After the full replace, these fields of the category differ "
                                      f"from what was read just before it: {', '.join(lost)}. The replace may have "
                                      f"changed them, or another session edited the category meanwhile; check them "
                                      f"in the ZIA Admin Portal.")
                        degraded.append(f"the category's other fields differ after the full replace: {', '.join(lost)}")
                else:
                    current, token = read_category(token, category_id)
            except Exception as err:
                logging.error(f"[Zscaler API] Could not read the category back after the removal ({err}); "
                              f"activating without that check.")
                degraded.append("the category could not be checked after the removal")
                current = None
            present = (set(current['urls']) | ({SEED_URL} if current['has_seed'] else set())) if current else set()
            not_added = set(added['rejected_urls']) | set(rest_counts['skipped_urls'])
            expected = ([SEED_URL] if replaced else []) + \
                       [u for u in plan.keep if u not in set(plan.evicted)] + \
                       [u for u in to_add if u not in not_added]
            missing = [u for u in expected if u not in present] if current else []
            if missing:
                logging.error(f"[Zscaler API] {len(missing)} indicators that should stay were missing after "
                              f"the removal; adding them again before activating.")
                push(missing)
                degraded.append(f"{len(missing)} indicators were missing after the removal and were added again")
            if replaced and current:
                # What the replace took, as the category shows it: its reply may have been lost.
                taken = [u for u in refused if u not in present]
        if taken:
            logging.info(f"[Zscaler API] Removed {len(taken)} stale entries that ZIA refused to remove, by "
                         f"replacing the category's URL list.")
            write_rejected("removed by replacing the category's URL list (REMOVE_FROM_LIST refused them)", taken)
            removed['replaced'] = len(taken)
            removed['pushed'] += len(taken)
            removed['rejected'] -= len(taken)
        if added['unisolated']:
            degraded.append(f"{added['unisolated']} indicators set aside without finding the offending URL")
        if added['quota_skipped']:
            degraded.append(f"{added['quota_skipped']} indicators skipped: custom URL quota full")
        if changed:
            # activate, in the same session that made the changes; the run record
            # is dropped only if ZIA shows ACTIVE
            _, token, status = save_changes(token)
            if status != "ACTIVE":
                degraded.append(f"ZIA queued the activation behind other admins' pending changes (/status: "
                                f"{status or 'unreadable'}), so these changes aren't live until those admins "
                                f"activate or their sessions end")
        else:
            logging.info("[Zscaler API] Nothing changed; nothing to activate.")
            # ZIA accepted none of this run's writes, so its record goes now: it
            # would otherwise pass for a run that stopped moments ago, and make the
            # check below wait 30 s for changes that aren't there.
            run_state.mark_finished()
            # The lookups can take hours, and someone may have started editing as
            # this admin meanwhile: a logout would activate their changes. (OneAPI
            # has no session to end.)
            if auth.HAS_SESSION:
                status, token = self._status_before_logout(token)
                self._log_out_if_nothing_pending(token, status, "Run")
        return added, removed, degraded, token

    def etl_loop(self, falcon, zs_token, deleted, loop):
        """Runs one cycle under the run lock, then, in looping mode, waits for the next.
        falcon - authenticated Falcon API client, or None to sign in once the lock is held
        zs_token - Zscaler API Auth token, or None to sign in after the Falcon pull
        deleted - Boolean for pulling new or deleted indicators
        loop - Iteration number
        returns: deleted and the next iteration number
        """
        logging.info(f"Starting Pull/Prepare/Push Loop # {loop} "
                     f"With {'deleted' if deleted else 'new'} indicators")
        if self.dry_run:
            logging.info("Dry run: planning one run without changing anything in ZIA, then exiting.")
        elif(chron == 1):
            logging.info("Looping Disabled! Exiting after this run.")
        lock = run_state.RunLock()
        if not lock.acquire():
            logging.warning("Another Intel Bridge run is in progress in this directory (state/lock); not starting.")
            if chron == 1 or self.dry_run:
                sys.exit(EXIT_LOCKED)
            logging.info(f"Trying again in {PENDING_RETRY_SECONDS // 60} minutes.")
            pause = PENDING_RETRY_SECONDS
        else:
            try:
                if falcon is None:
                    # Sign in only once the lock is held: a ZIA session left behind by a
                    # run that can't start would, when it expires, activate the running
                    # run's half-made changes.
                    falcon = cs_auth()
                pause = self._etl_cycle(falcon, zs_token, deleted, loop)
            finally:
                lock.release()
        time.sleep(pause)
        return deleted, loop + 1

    def _etl_cycle(self, falcon, zs_token, deleted, loop):
        """One pull, plan and sync. returns: seconds to wait before the next cycle (looping mode).

        A dry run follows the same steps up to the sync, under read_only(): it
        doesn't create the category or activate anything, reports the plan instead
        of syncing, and exits.
        """
        if self.dry_run and not (zia.READ_ONLY and run_state.READ_ONLY and utils.READ_ONLY):
            raise RuntimeError("A dry run must run inside read_only().")
        start = int(time.time())
        # Falcon first: a Falcon problem (a wrong secret, a missing scope) then stops
        # the run before anything changes in ZIA, and a long pull doesn't leave a
        # ZIA session idle.
        indicators, complete = self.pull(falcon, deleted)
        candidates, n_unusable = prepare_indicators(indicators)
        candidates = [u for u in candidates if u != SEED_URL]  # already in the category as its seed
        if zs_token is None:
            zs_token = zs_auth()
        status, zs_token = get_status(zs_token)
        if status == "ACTIVE" and run_state.started_within(RECENT_RUN_SECONDS):
            # A run that stopped moments ago: its changes may not show yet.
            time.sleep(STATUS_LAG_SECONDS)
            status, zs_token = get_status(zs_token)
        # Anything but ACTIVE (PENDING, or a status this code doesn't know) is treated
        # as pending changes.
        pending = status != "ACTIVE"
        if not pending:
            # Nothing is pending, so nothing an earlier run did can be left over: a
            # record of one would later pass someone else's changes off as its own.
            run_state.mark_finished()
        marker = run_state.unfinished() if pending else None
        if pending and marker is None and not activate_pending_changes:
            return self.stop_for_pending_changes(deleted, loop)
        # Create a missing category only when that can't mix with someone else's changes.
        create = not pending or activate_pending_changes
        category, zs_token = validate_category(zs_token, create=create and not self.dry_run)
        if category is None and create and self.dry_run:
            # A real run would create it here: plan against the new, empty category.
            category = {'id': None, 'content': {'urls': [], 'dbCategorizedUrls': [], 'has_seed': True,
                                                'created': True}}
        if category is None:
            if marker and marker.get("category") is None:
                # A record of creating the category, which doesn't exist: that create
                # never applied (pending categories show to every session), so what
                # is pending is someone else's.
                run_state.mark_finished()
            return self.stop_for_pending_changes(deleted, loop)
        content = category['content']
        present = set(content['urls']) | ({SEED_URL} if content.get('has_seed', True) else set())
        record = run_state.unfinished(category['id']) if pending else None
        ours = record is not None and run_state.landed(record, present)
        if record is not None and not ours:
            # The record's writes don't show in the category: they never landed, so
            # what is pending is someone else's.
            run_state.mark_finished()
        if pending and not ours and not activate_pending_changes:
            return self.stop_for_pending_changes(deleted, loop)
        activate_first = None
        if pending or content.get('created'):
            # Activate what is already pending now: the category this run just
            # created, an earlier run's unfinished changes, or (with
            # activate_pending_changes) someone else's. The rest of the run is then
            # an ordinary one: anything that becomes pending from here on stops it
            # before its first write. If ZIA doesn't show ACTIVE (it queues an
            # activation behind other admins' pending changes), the run stops here.
            if self.dry_run:
                activate_first = ("create the category and activate it" if content.get('created') else
                                  "activate a previous run's unfinished changes" if ours else
                                  "activate the pending changes from another session "
                                  "(activate_pending_changes = true)")
            else:
                if ours:
                    logging.warning("A previous run of the bridge stopped before activating; activating "
                                    "its pending changes now.")
                elif pending:
                    logging.warning("ZIA has pending changes from another session; activate_pending_changes "
                                    "= true, so the bridge is trying to activate them now.")
                _, zs_token, status = save_changes(zs_token, logout=False)
                if status == "ACTIVE":
                    status, zs_token = self._wait_for_active(zs_token)
                if status != "ACTIVE":
                    return self.stop_for_held_activation(deleted, loop, status, content.get('created'))
        current = content['urls']
        plan = plan_sync(candidates, current, complete)
        # Only URLs that aren't in the category yet are looked up.
        lookup, n_flagged, zs_token = look_up_indicators(plan.new, zs_token)
        to_add = lookup['urls']
        # The trust guard compares like with like: candidates with the last trusted
        # pull's candidates; without one, what the category will hold for the feed
        # (kept and new URLs that passed the lookup) with what it holds now.
        baseline = run_state.pull_baseline(ind.limit)
        size = None if baseline is not None else len(plan.keep) + len(to_add)
        plan = plan_sync(candidates, current, complete, baseline, size=size)
        if not plan.trusted and complete and candidates:
            # Much smaller than expected: a fault, unless it persists.
            if run_state.smaller_pull_accepted(SMALLER_PULL_ACCEPTED_AFTER_SECONDS):
                logging.warning(f"Falcon has returned a much smaller feed for over "
                                f"{SMALLER_PULL_ACCEPTED_AFTER_SECONDS // 3600} hours; accepting "
                                f"{len(candidates)} indicators as the feed's new size.")
                plan = plan_sync(candidates, current, complete, baseline, accept_smaller=True, size=size)
        if plan.trusted:
            run_state.record_trusted_pull(len(candidates), ind.limit)
        degraded = []
        if plan.held_back:
            logging.warning(f"Not removing {len(plan.stale)} stale indicators: {plan.held_back}.")
            degraded.append(f"removals held back: {plan.held_back}")
        remaining, zs_token = get_remaining_quota(zs_token)
        if remaining is not None and category['id'] is None:
            # A dry run's stand-in: a real run creates the category with the seed
            # URL, which takes a slot.
            remaining = max(0, remaining - 1)
        free = None
        over_budget = []
        quota_full = False      # the newest indicators that fit were chosen (newest_that_fit)
        if remaining is not None:
            seed_missing = not content.get('has_seed', True)

            def room(removing):
                # Removing may first need the seed back, which takes a slot.
                return max(0, remaining - (1 if removing and seed_missing else 0))
            free = room(plan.remove)
            budget = free + (len(plan.stale) if plan.remove else 0)
            if len(to_add) > budget and plan.trusted:
                # The quota is full: keep the newest indicators, kept and new alike,
                # with a slot for the seed if it has to come back.
                slots = len(plan.keep) + len(plan.stale) + remaining - (1 if seed_missing else 0)
                evicted, to_add, over_budget = newest_that_fit(plan, candidates, to_add, slots)
                if evicted:
                    logging.info(f"The URL quota is full: the {len(evicted)} oldest indicators will be "
                                 f"retired to make room for newer ones.")
                    plan.evicted, plan.remove = evicted, True
                    free = room(True)
                if over_budget:
                    logging.warning(f"The custom URL quota holds the newest {max(0, slots)} indicators; "
                                    f"the {len(over_budget)} new ones older than all of them are not added.")
                    write_rejected("custom URL quota full", over_budget)
                quota_full = True
            elif len(to_add) > budget:
                over_budget, to_add = to_add[budget:], to_add[:budget]
                logging.warning(f"The custom URL quota leaves room for {budget} new indicators; "
                                f"the {len(over_budget)} oldest new indicators are not added.")
                write_rejected("custom URL quota full", over_budget)
                degraded.append(f"{len(over_budget)} indicators skipped: custom URL quota full")
        if self.dry_run:
            self._end_dry_run(zs_token, pending, activate_first, category, indicators, candidates, n_unusable,
                              complete, plan, baseline, size, to_add, n_flagged, remaining, free, quota_full,
                              over_budget, degraded)
        if to_add or plan.remove:
            # ZIA may have gained pending changes since the start (someone began editing).
            status, zs_token = get_status(zs_token)
            if status != "ACTIVE" and not activate_pending_changes:
                return self.stop_for_pending_changes(deleted, loop)
        removals = (plan.stale + plan.evicted) if plan.remove else []
        seed = [SEED_URL] if plan.remove and not content.get('has_seed', True) else []
        writes_before = zia.writes_maybe_applied
        run_state.mark_started(category['id'], adds=seed + to_add, removes=removals)
        try:
            added, removed, sync_degraded, zs_token = self.sync(zs_token, category, plan, to_add, free)
        except Exception as err:
            if zia.writes_maybe_applied == writes_before:
                run_state.mark_finished()  # nothing was changed: no leftovers to recognize later
            else:
                # Activate what this run changed so far, as the next run would at its
                # start: a record left behind could later pass someone else's changes
                # off as the bridge's own. The order of the sync keeps every step
                # safe to activate.
                logging.error(f"The run failed part way ({err}); activating what it changed so far.")
                try:
                    save_changes(zs_token)
                except Exception as again:
                    logging.error(f"Activating failed too ({again}); state/run_state.json is kept, so "
                                  f"the next run can recognize and activate these changes.")
            raise
        # sync() has dropped the record if nothing changed or ZIA showed its activation
        # as ACTIVE; otherwise the record stays for the next run. (Interrupted by a
        # signal, it is kept too: the next run activates the changes if they show
        # in the category, and drops the record if not.)
        if quota_full:
            # Retired indicators that came back into room ZIA's refusals left are in.
            left_out = len(over_budget) + (len(plan.evicted) - removed['refilled'] if removed else 0)
            if left_out > 0:
                degraded.append(f"{left_out} indicators from Falcon are not in the category: custom URL "
                                f"quota full (the newest that fit are)")
        degraded += sync_degraded
        if removed and removed['rejected']:
            logging.warning(f"{removed['rejected']} indicators could not be removed and stay in the "
                            f"category; see logs/rejected_log/.")
        if not candidates:
            degraded.append("no usable indicators from Falcon")
        end = int(time.time())
        loop_delta = convert(end - start)
        total_delta = convert(end - self.start_time)
        n_removed = removed['pushed'] if removed else 0
        readded = removed['readded'] if removed else 0
        n_replaced = removed['replaced'] if removed else 0
        retired = f", {len(plan.evicted)} oldest retired to make room" if plan.evicted else ""
        in_chunks = f" ({added['unisolated']} set aside in whole chunks)" if added['unisolated'] else ""
        logging.info(f"Finished loop {loop}! Time elapsed: {loop_delta};\n"
                     f"Total run time: {total_delta};\n"
                     f"Indicators from Falcon: {len(indicators)} ({len(candidates)} distinct, {n_unusable} unusable);\n"
                     f"Already in the category: {len(plan.keep)};\n"
                     f"New: {len(plan.new)} ({n_flagged} already flagged by Zscaler, skipped);\n"
                     f"Indicators pushed: {added['pushed']} of {len(to_add)};\n"
                     f"Indicators rejected by ZIA: {added['rejected']}{in_chunks};\n"
                     f"Indicators skipped, URL quota full: {len(over_budget) + added['quota_skipped']};\n"
                     f"Removed: {n_removed} of {len(plan.stale) + len(plan.evicted)} "
                     f"({len(plan.stale)} stale{retired})"
                     f"{f'; {n_replaced} by replacing the category' + chr(39) + 's URL list' if n_replaced else ''}"
                     f"{f'; {readded} added back' if readded else ''};\n")
        for reason in degraded:
            logging.warning(f"Degraded run: {reason}. See logs/rejected_log/.")


        if(chron == 1):
            logging.info(f"Looping Disabled! Intel Bridge completed. Time elapsed: {loop_delta}")
            # Non-zero so cron or a scheduler can alert on a degraded run.
            sys.exit(1 if degraded else 0)

        logging.info(f"Looping enabled. Sleeping for 12 hours...Next update:{next_hour()}.\n")
        return CYCLE_SECONDS

    def _status_before_logout(self, token):
        """/status read just before ending a session, with the wait a run makes when one stopped moments ago.
        returns: (status, or None if it can't be read; token)
        """
        try:
            status, token = get_status(token)
            if status == "ACTIVE" and run_state.started_within(RECENT_RUN_SECONDS):
                time.sleep(STATUS_LAG_SECONDS)
                status, token = get_status(token)
            return status, token
        except Exception as err:
            logging.warning(f"[Zscaler API] Could not read /status ({err}).")
            return None, token

    def _log_out_if_nothing_pending(self, token, status, who):
        """End the session only if /status (from _status_before_logout) showed ACTIVE.

        A logout activates every pending change of this admin, so with changes
        pending, or /status unknown, the session is left to expire instead. With
        OneAPI there is no session, so nothing is sent.
        """
        if not auth.HAS_SESSION:
            return
        if status != "ACTIVE":
            logging.info(f"{who}: not logging out, since a logout would activate pending changes "
                         f"(/status: {status or 'unreadable'}); the session expires on its own.")
            return
        try:
            zs_logout(token)
        except Exception as err:
            logging.warning(f"[Zscaler API] Session cleanup failed: {err}")

    def _end_dry_run(self, token, pending, activate_first, category, indicators, candidates, n_unusable,
                     complete, plan, baseline, size, to_add, n_flagged, remaining, free, quota_full,
                     over_budget, degraded):
        """Report what a real run would do from here, end the session and exit.

        The exit status is the one a real run would have, as far as it is known
        before writing: ZIA can still refuse URLs during a real run.
        """
        content = category['content']
        current = content['urls']
        removals = (len(plan.stale) + len(plan.evicted)) if plan.remove else 0
        # The lookups can take long: someone may have started editing meanwhile. A real
        # run reads /status again before its first write, and a logout now would
        # activate those changes.
        status_now, token = (None, token) if pending else self._status_before_logout(token)
        stops = (not pending and status_now != "ACTIVE" and bool(to_add or plan.remove)
                 and not activate_pending_changes)
        reasons = list(degraded)
        if quota_full and len(over_budget) + len(plan.evicted) > 0:
            reasons.append(f"{len(over_budget) + len(plan.evicted)} indicators from Falcon would not be in the "
                           f"category: custom URL quota full (the newest that fit would be)")
        if not candidates:
            reasons.append("no usable indicators from Falcon")
        if category['id'] is None:
            where = f"{zia.zs_url_category}: doesn't exist; a real run would create it"
        else:
            where = (f"{zia.zs_url_category} ({category['id']}), {len(current)} entries"
                     + ("" if content.get('has_seed', True) else "; its seed URL is missing"
                        + (" and would be restored before removing" if plan.remove else "")))
        compared = (f"{len(candidates)} distinct indicators against {baseline} in the last trusted pull"
                    if baseline is not None else
                    f"{size} indicators the category would hold for the feed against the {len(current)} it holds")
        if plan.trusted:
            trust = (f"trusted, accepted as the feed's new size after persisting ({compared})" if plan.smaller
                     else f"trusted ({compared})")
        else:
            trust = f"not trusted: {plan.distrust}; nothing would be removed"
        if remaining is None:
            quota = "unknown (a real run adds first and lets ZIA refuse what doesn't fit)"
        else:
            quota = (f"{remaining} more URLs fit; room for {free} new indicators before removing"
                     + (f", {free + len(plan.stale)} after" if plan.remove and not quota_full else ""))
        if quota_full:
            quota += (f". Full: the {len(plan.evicted)} oldest kept indicators would be retired to make room"
                      f" and {len(over_budget)} new ones left out")
        elif over_budget:
            quota += f". {len(over_budget)} new indicators would be left out"
        seed = plan.remove and not content.get('has_seed', True)
        steps = ([activate_first] if activate_first else []) + \
                ([f"add {len(to_add)}"] if to_add else []) + \
                ([f"remove {removals} ({len(plan.stale)} stale, {len(plan.evicted)} retired)"] if removals else [])
        if to_add or removals or seed:
            would = ", ".join(steps) + (", read the category back" if removals else "") + ", then activate"
        else:
            would = ", ".join(steps) + " and change nothing else" if steps else "change nothing and not activate"
        if stops:
            would = (f"stop before its first write: /status now shows {status_now or 'nothing readable'}, so "
                     f"changes became pending while this dry run ran; the plan was to {would}")
            reasons = ["stopped: changes became pending that it can't tell are its own"]
        if pending:
            pending_line = "yes"
        elif status_now == "ACTIVE":
            pending_line = "none"
        else:
            pending_line = f"none at the start; now {status_now or 'unknown (/status unreadable)'}"
        kept = f"{len(plan.keep) - len(plan.evicted)}" + (
            f" (and {len(plan.evicted)} more in the feed would be retired: see Evicted)" if plan.evicted else "")
        code = 1 if reasons else 0
        logging.info(f"Dry run: nothing was written to ZIA or activated, and state/ is as it was "
                     f"(new URL lookup results were cached).\n"
                     f"Category: {where};\n"
                     f"Pending changes: {pending_line};\n"
                     f"Indicators from Falcon: {len(indicators)} ({len(candidates)} distinct, {n_unusable} unusable)"
                     f"{'' if complete else '; the pull ended early'};\n"
                     f"Kept: {kept};\n"
                     f"New: {len(plan.new)} ({n_flagged} already flagged by Zscaler, skipped; "
                     f"{len(to_add)} would be added);\n"
                     f"Stale: {len(plan.stale)};\n"
                     f"Evicted: {len(plan.evicted)};\n"
                     f"Trust guard: {trust};\n"
                     f"URL quota: {quota};\n"
                     f"A real run would: {would}.\n"
                     f"Exit status a real run would have: {code}"
                     + (" (" + "; ".join(reasons) + ")" if reasons else "")
                     + ". ZIA can still refuse URLs during a real run.")
        self._log_out_if_nothing_pending(token, status_now, "Dry run")
        sys.exit(code)

    def preflight(self):
        """--preflight: check that a run can work, changing nothing.

        Checks state/ and logs/, the Falcon API client and its scope, the ZIA
        sign-in, /status, the category, the URL quota, URL lookups (when runs make
        them) and, where this admin may read it, the admin's role. Each check is
        logged as PASS, WARN, FAIL or SKIP (not checked). Runs under read_only()
        and holds the lock, like a run, since its ZIA session ending could activate
        a running run's changes.
        returns: exit status: 1 if a check failed, 75 if another run holds the lock, else 0
        """
        verdicts = []

        def report(verdict, what, detail):
            verdicts.append(verdict)
            level = {"WARN": logging.WARNING, "FAIL": logging.ERROR}.get(verdict, logging.INFO)
            logging.log(level, f"Preflight: {verdict} {what}: {detail}")
        lock = run_state.RunLock()
        try:
            held = lock.acquire()
        except OSError as err:
            # Without the lock, a run may be in progress: this session's end could
            # activate its changes. Nothing else is checked.
            report("FAIL", "state/", f"can't create state/lock ({err}); nothing else is checked without it")
            logging.info("Preflight: 0 passed, 0 warnings, 1 failed, 0 not checked.")
            return 1
        if not held:
            logging.warning("Another Intel Bridge run is in progress in this directory (state/lock); not checking.")
            return EXIT_LOCKED
        try:
            with read_only(), single_attempts():
                self._preflight_checks(report)
        finally:
            lock.release()
        counts = {v: verdicts.count(v) for v in ("PASS", "WARN", "FAIL", "SKIP")}
        logging.info(f"Preflight: {counts['PASS']} passed, {counts['WARN']} warnings, {counts['FAIL']} failed, "
                     f"{counts['SKIP']} not checked.")
        return 1 if counts['FAIL'] else 0

    def _preflight_checks(self, report):
        """The checks of preflight(); report(verdict, what, detail) records each."""
        logging.info(f"Preflight: category {zia.zs_url_category}, limit {ind.limit}, indicator type "
                     f"{', '.join(ind.cs_indicator_types)}, {'single run' if chron == 1 else 'looping'} mode.")
        for d in ("state", "logs/rejected_log", "logs/data_log"):
            if os.path.isdir(d) and os.access(d, os.W_OK):
                report("PASS", f"{d}/", "writable")
            else:
                report("FAIL", f"{d}/", "missing or not writable by this user")
        try:
            ok, detail = ind.check_falcon(cs_auth())
        except Exception as err:
            ok, detail = False, f"{type(err).__name__}: {err}"
        if ok:
            report("PASS", "Falcon API", f"the API client may read indicators; "
                   f"{'an unknown number of' if detail is None else detail} high-confidence "
                   f"{' and '.join(ind.cs_indicator_types)} indicators (limit {ind.limit})")
        else:
            report("FAIL", "Falcon API", f"{detail}. The API client needs Indicators (Falcon Intelligence): Read.")
        try:
            token = zs_auth()
        except Exception as err:
            report("FAIL", "ZIA sign-in", f"{auth.signed_in_as()} at {auth.zia_host}: {type(err).__name__}: {err}")
            for what in ("ZIA /status", "category", "URL quota", "URL lookup", "ZIA admin role"):
                report("SKIP", what, "needs a ZIA sign-in")
            return
        report("PASS", "ZIA sign-in", f"{auth.signed_in_as()} at {auth.zia_host}")
        status = None
        try:
            status, token = get_status(token)
            if status == "ACTIVE":
                report("PASS", "ZIA /status", "ACTIVE: nothing is pending")
            else:
                report("WARN", "ZIA /status", f"{status}: changes are pending. A run now stops, unless they are "
                       f"a previous run's that it can recognize (state/run_state.json) or "
                       f"activate_pending_changes = true")
        except Exception as err:
            report("FAIL", "ZIA /status", f"{type(err).__name__}: {err}")
        current = []
        try:
            category, token = validate_category(token, create=False)
            if category is None:
                report("PASS", "category", f"{zia.zs_url_category} doesn't exist yet; the first run creates it")
            else:
                current = category['content']['urls']
                report("PASS", "category", f"{zia.zs_url_category} ({category['id']}), {len(current)} entries"
                       + ("" if category['content'].get('has_seed', True)
                          else "; its seed URL is missing, and a run restores it before removing"))
        except Exception as err:
            report("FAIL", "category", f"{type(err).__name__}: {err}")
        try:
            remaining, token = get_remaining_quota(token)
            if remaining is None:
                report("WARN", "URL quota", "couldn't be read; runs go on without a quota budget, adding first "
                       "and letting ZIA refuse what doesn't fit")
            elif remaining + len(current) < ind.limit:
                report("WARN", "URL quota", f"{remaining} more URLs fit, so the category can hold at most "
                       f"{remaining + len(current)} indicators, fewer than limit {ind.limit}. Once it is full it "
                       f"holds the newest that fit, and runs exit with status 1")
            else:
                report("PASS", "URL quota", f"{remaining} more URLs fit")
        except Exception as err:
            report("FAIL", "URL quota", f"{type(err).__name__}: {err}")
        if not zia.SKIP_ZSCALER_FLAGGED:
            report("SKIP", "URL lookup", "skip_zscaler_flagged = false: runs make no lookups")
        else:
            try:
                code = check_lookup(token)
                if code == 200:
                    report("PASS", "URL lookup", "POST /urlLookup answered HTTP 200")
                elif code == 429 or code >= 500:
                    report("WARN", "URL lookup", f"POST /urlLookup answered HTTP {code}; a run waits or retries")
                else:
                    report("FAIL", "URL lookup", f"POST /urlLookup answered HTTP {code}")
            except Exception as err:
                report("FAIL", "URL lookup", f"{type(err).__name__}: {err}")
        if not auth.HAS_SESSION:
            # The check finds the admin in GET /adminUsers by its login name; an API
            # client signs in with none, and its ZIA role is set on the client in ZIdentity.
            role, why = None, "not checked for a ZIdentity API client, whose ZIA role is set on the client in ZIdentity"
        else:
            try:
                role, why = read_admin_role(token, auth.zs_username)
            except Exception as err:
                role, why = None, f"{type(err).__name__}: {err}"
        if role is None:
            who = "this admin" if auth.HAS_SESSION else "this API client"
            report("SKIP", "ZIA admin role", f"{why}. Whether {who} may edit URL categories and activate "
                   f"shows only when a run writes")
        elif role.get('isAuditor') or role.get('adminIsAuditor'):
            report("FAIL", "ZIA admin role", f"{role.get('name')} is an auditor role, which can't change anything")
        elif role.get('policyAccess') is None:
            report("SKIP", "ZIA admin role", f"the role {role.get('name')} is found, but the reply doesn't show its "
                   f"permissions. Whether this admin may edit URL categories and activate shows only when a "
                   f"run writes")
        elif role['policyAccess'] != "READ_WRITE":
            report("WARN", "ZIA admin role", f"{role.get('name')} has policy access {role['policyAccess']}; "
                   f"editing URL categories may need READ_WRITE")
        else:
            report("PASS", "ZIA admin role", f"{role.get('name')}, policy access {role['policyAccess']}")
        if auth.HAS_SESSION:
            status, token = self._status_before_logout(token)
            self._log_out_if_nothing_pending(token, status, "Preflight")

    def _wait_for_active(self, token):
        """Wait, up to STATUS_LAG_SECONDS, for /status to show an activation.
        returns: (the status /status last showed, token)
        """
        waited = 0
        status, token = get_status(token)
        while status != "ACTIVE" and waited < STATUS_LAG_SECONDS:
            time.sleep(STATUS_POLL_SECONDS)
            waited += STATUS_POLL_SECONDS
            status, token = get_status(token)
        return status, token

    def stop_for_pending_changes(self, deleted, loop):
        """Stop this cycle without changing or activating anything: someone else's changes are pending.
        returns: seconds to wait before trying again (looping mode)
        """
        logging.error(
            ("Dry run: a real run would stop here. " if self.dry_run else "") +
            "ZIA has changes pending that this bridge cannot tell are its own (an admin editing in the "
            "portal, another API client, or a bridge run that stopped more than "
            f"{run_state.MAX_UNFINISHED_AGE_SECONDS // 86400} days ago). The bridge is not changing or "
            "activating anything now. Activate or discard those changes in the ZIA Admin Portal, or, if "
            f"this {'ZIA admin' if auth.HAS_SESSION else 'API client'} is used only by the bridge, set "
            "[ZSCALER] activate_pending_changes = true "
            "(and restart the bridge if it is looping). "
            + ("This cannot fully protect those changes: in tests, when a session of an admin ended "
               "(logout, and apparently expiry), ZIA activated that admin's other live sessions' pending "
               "changes, and this run's own session will expire. Give the bridge its own ZIA admin."
               if auth.HAS_SESSION else
               "With OneAPI the bridge has no session, so stopping doesn't log out onto those changes. "
               "Give the bridge its own API client."))
        return self._stopped()

    def stop_for_held_activation(self, deleted, loop, status, created):
        """Stop this cycle before its first write: activating what was pending didn't reach ACTIVE.
        created - True if this run created the category (its one write so far)
        returns: seconds to wait before trying again (looping mode)
        """
        logging.error(
            f"The pending changes could not be activated: /status still shows {status or 'nothing readable'}. "
            "ZIA queues an activation behind other admins' or API clients' pending changes; they go live when "
            "those admins activate or their sessions end. "
            + ("This run created the category and wrote nothing else. " if created else
               "Nothing was written this run. ") +
            "The next run tries again.")
        return self._stopped()

    def _stopped(self):
        """End a cycle that stopped before syncing: exit 1 in a single run, else wait to try again.
        returns: seconds to wait before trying again (looping mode)
        """
        if chron == 1 or self.dry_run:
            sys.exit(1)
        logging.info(f"Trying again in {PENDING_RETRY_SECONDS // 60} minutes.")
        return PENDING_RETRY_SECONDS

    def start(self):
        """Starts the main runtime loop (etl_loop); a dry run plans one cycle and exits.
        returns: N/A
        """
        if self.dry_run:
            with read_only():
                self.etl_loop(None, None, False, 1)     # exits
            return
        deleted = False
        loop = 1
        while(True):
            try:
                deleted, loop = self.etl_loop(None, None, deleted, loop)
            except Exception:
                if(chron == 1):
                    # Into the log file too: under cron, stderr is usually discarded.
                    logging.exception(f"Loop {loop} failed.")
                    sys.exit(1)
                # Looping mode is meant to run unattended: one failed cycle (an outage
                # that outlasts the retries) must not end it.
                logging.exception(f"Loop {loop} failed; trying again in {PENDING_RETRY_SECONDS // 60} minutes.")
                time.sleep(PENDING_RETRY_SECONDS)
                loop += 1
