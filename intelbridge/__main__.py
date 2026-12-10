"""
__main__.py
Method for starting inte bridge when started as a module
"""

import sys

# Fail fast with a clear message on unsupported interpreters. This must run
# before the imports below, which pull in requests/urllib3 releases that
# require Python 3.10+ (see requirements.txt and README.md).
MINIMUM_PYTHON = (3, 10)
if sys.version_info < MINIMUM_PYTHON:
    sys.exit("Intel Bridge requires Python %d.%d or newer; found %s."
             % (MINIMUM_PYTHON + (sys.version.split()[0],)))

import argparse  # noqa: E402  (imports intentionally follow the version check)


def parse_args(argv=None):
    """The command line. Parsed before the bridge's modules are imported, since
    they read config.ini, which --help doesn't need."""
    parser = argparse.ArgumentParser(
        prog="intelbridge",
        description="Sync CrowdStrike Falcon URL indicators into a ZIA custom URL category. Run it from the "
                    "directory that holds config.ini.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="pull, plan, look up and budget one run as a real run would, report the plan and "
                           "exit with the status a real run would have, without writing to ZIA, activating, "
                           "or changing state/ (only new URL lookup results are cached)")
    mode.add_argument("--preflight", action="store_true",
                      help="check the Falcon and ZIA credentials, /status, the category, the URL quota and "
                           "the ZIA admin's role, write nothing, and exit 0 if every check passes")
    return parser.parse_args(argv)


def main(argv=None):
    """Initializes and starts intel bridge object
    returns: N/A
    """
    args = parse_args(argv)
    import configparser
    import logging
    from util.util import start_log
    # Before the imports below: they read config.ini, and under cron only the log
    # file shows why a run couldn't start.
    start_log()
    try:
        from intelbridge import IntelBridge
    except KeyError as missing:
        logging.error(f"Can't start: config.ini has no {missing} section or setting. "
                      "Run the bridge from the directory that holds config.ini.")
        sys.exit(1)
    except (ValueError, configparser.Error) as error:
        logging.error(f"Can't start: config.ini: {error}")
        sys.exit(1)
    logging.info("Intel Bridge main routine starting...")
    intelbridge = IntelBridge(dry_run=args.dry_run)
    if args.preflight:
        sys.exit(intelbridge.preflight())
    intelbridge.start()
    return


if __name__ == '__main__':
    """Calls main method when running module from root
    returns: N/A
    """
    main()
