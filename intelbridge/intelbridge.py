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
import logging
import time
import configparser
import sys
from indicators.indicators import get_indicators, prepare_indicators #, write_data
from zscaler.zscaler import SEED_URL, look_up_indicators, push_indicators, save_changes, validate_category
from auth.auth import cs_auth
from auth.auth import zs_auth
from util.util import convert, next_hour

config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
chron_config = config['CHRON']
chron = int(chron_config['disable_loop'])
# The previous indicators are removed only if the new set is at least this
# fraction of the current category. A much smaller set usually means the Falcon
# pull or the lookup came back short, and removing on that basis would leave the
# tenant unprotected. Below it, the new indicators are added and nothing is removed.
MIN_REPLACEMENT_RATIO = 0.5
class IntelBridge():
    def __init__(self):
        """Initializes the class and saves start time
        returns: N/A
        """
        logging.info("Initializing Intel Bridge")
        self.start_time = int(time.time())
        return
    
    def pull(self, falcon, deleted):
        """Handles getting new Indicators from Falcon API.
        token - Falcon API Auth token
        deleted - Boolean for pulling new or deleted indicators
        returns: List containing indicators pulled from Falcon API
        """
        indicators = get_indicators(falcon, deleted)
        return indicators

    def prepare(self, token, indicators):
        """Handles transforming indicators object into a Zscaler API ready model
        token - Zscaler API Auth token
        indicators - List containing indicators pulled from Falcon API
        returns: (indicators formatted for Zscaler API ingestion, amount rejected,
                  current Zscaler API Auth token)
        """
        prepared, amount_rejected_crwd = prepare_indicators(indicators)
        ingestable, amount_rejected_zs, token = look_up_indicators(prepared, token)
        amount_rejected = amount_rejected_zs + amount_rejected_crwd
        return ingestable, amount_rejected, token
    
    def update(self, token, content, category, ingestable, deleted):
        """Handles updating the URL Category content

        Replaces the category's previous indicators with the new ones, then
        activates. The category is never left emptier than the data justifies:
        - No new indicators: nothing is removed and nothing is activated.
        - New set below MIN_REPLACEMENT_RATIO of the current category: the new
          indicators are added and the previous ones are kept.
        - Chunks set aside whole because the rejection budget ran out (see
          zscaler.put_chunks): the removed indicators are added back before
          activating.
        Each of these, a full URL quota, and indicators that could not be removed
        mark the run as degraded.

        token - Zscaler API Auth token
        category - Entity ID of the Zscaler custom URL category
        content - Current list of URLs to be removed
        ingestable - Indicator list formatted for Zscaler API ingestion
        deleted - Boolean for pulling new or deleted indicators
        returns: (counts for the added URLs or None, counts for the removed URLs or None,
                  list of reasons the run is degraded)
        """
        previous = content['urls'] or []
        new = ingestable['urls'] or []
        degraded = []
        if not new:
            logging.error("No indicators to push. Leaving the category unchanged: nothing removed, "
                          "nothing activated.")
            return None, None, ["no indicators to push"]
        replace = bool(previous)
        if previous and len(set(new)) < MIN_REPLACEMENT_RATIO * len(set(previous)):
            logging.warning(f"Only {len(set(new))} indicators to push, but the category holds "
                            f"{len(set(previous))}. Adding them without removing the previous indicators.")
            degraded.append("new indicator set much smaller than the category; previous indicators kept")
            replace = False
        removed = None
        if replace and not content.get('has_seed', True):
            # ZIA refuses to remove a category's last URL ("At least 1 URL or keyword
            # should be entered"), so the seed must be present before removing.
            logging.info("[Zscaler API] Restoring the category's seed URL before removing indicators.")
            _, token = push_indicators(token, category, {'urls': [SEED_URL]}, False)
        if replace:
            logging.info("[Zscaler API] Removing previous indicators. They stay in force until the "
                         "changes are activated at the end of this run, unless another session "
                         "activates changes first.")
            removed, token = push_indicators(token, category, content, True)
            if removed['rejected']:
                degraded.append(f"{removed['rejected']} previous indicators could not be removed")
        # push new content
        logging.info(f"[Zscaler API] Pushing new indicators")
        added, token = push_indicators(token, category, ingestable, False)
        if added['unisolated']:
            degraded.append(f"{added['unisolated']} indicators set aside without finding the offending URL")
            if removed and removed['pushed']:
                logging.error("[Zscaler API] Some chunks were set aside whole. Adding the previous "
                              "indicators back before activating.")
                _, token = push_indicators(token, category, content, False)
        if added['quota_skipped']:
            degraded.append(f"{added['quota_skipped']} indicators skipped: custom URL quota full")
        # activate, in the same session that made the changes
        save_changes(token)
        return added, removed, degraded

    def etl_loop(self, falcon, zs_token, deleted, loop):
        """Main runtime loop - pulls, prepares, and pushes new indicators
        cs_token - Falcon API Auth token
        zs_token - Zscaler API Auth token
        category - Name of Zscaler custom URL category from config.ini
        deleted - Boolean for pulling new or deleted indicators
        loop - Iteration numberå
        returns: switched deleted and new iteration number
        """
        logging.info(f"Starting Pull/Prepare/Push Loop # {loop} "
                     f"With {'deleted' if deleted else 'new'} indicators")
        if(chron == 1):
            logging.info("Looping Disabled! Exiting after this run.")
        category, zs_token = validate_category(zs_token)
        category_name = category['id']
        content = category['content']
        start = int(time.time())
        indicators = self.pull(falcon, deleted)
        ingestable, amount_rejected, zs_token = self.prepare(zs_token, indicators)
        # write_data(ingestable, deleted)
        added, removed, degraded = self.update(zs_token, content, category_name, ingestable, deleted)
        end = int(time.time())
        loop_delta = convert(end - start)
        total_delta = convert(end - self.start_time)
        added = added or {'pushed': 0, 'rejected': 0, 'quota_skipped': 0}
        # "attempted" is what was sent to ZIA; "pushed" is what ZIA accepted.
        logging.info(f"Finished loop {loop}! Time elapsed: {loop_delta};\n"
                     f"Total run time: {total_delta};\n"
                     f"Indicators attempted: {len(ingestable['urls'])};\n"
                     f"Indicators pushed: {added['pushed']};\n"
                     f"Indicators rejected: {amount_rejected + added['rejected']};\n"
                     f"Indicators skipped, URL quota full: {added['quota_skipped']};\n"
                     f"Previous indicators removed: {removed['pushed'] if removed else 0};\n")
        for reason in degraded:
            logging.warning(f"Degraded run: {reason}. See logs/rejected_log/.")


        if(chron == 1):
            logging.info(f"Looping Disabled! Intel Bridge completed. Time elapsed: {loop_delta}")
            # Non-zero so cron or a scheduler can alert on a degraded run.
            sys.exit(1 if degraded else 0)

        logging.info(f"Looping enabled. Sleeping for 12 hours...Next update:{next_hour()}.\n")
        time.sleep(60 * 60 * 12)
        return deleted, loop + 1


    def start(self):
        """Starts the main runtime loop (etl_loop)
        returns: N/A
        """
        deleted = False
        loop = 1
        while(True):
            falcon = cs_auth()
            zs_token = zs_auth()
            deleted, loop = self.etl_loop(falcon, zs_token, deleted, loop)
                