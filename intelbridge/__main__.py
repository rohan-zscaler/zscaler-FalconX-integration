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
    sys.exit(f"Intel Bridge requires Python {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]} or newer; "
             f"found {sys.version.split()[0]}.")

import argparse  # noqa: E402  (imports intentionally follow the version check)

from util.version import __version__  # noqa: E402  (no side effects: reads nothing)


def parse_args(argv=None):
    """The command line. Parsed before the bridge's modules are imported, since
    they read config.ini, which --help doesn't need."""
    parser = argparse.ArgumentParser(
        prog="intelbridge",
        description="Sync CrowdStrike Falcon URL indicators into a ZIA custom URL category. Run it from the "
                    "directory that holds config.ini.")
    parser.add_argument("--version", action="version", version=f"Intel Bridge {__version__}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="pull, plan, look up and budget one run as a real run would, report the plan and "
                           "exit with the status a real run would have, without writing to ZIA, activating, "
                           "or changing state/ (only new URL lookup results are cached)")
    mode.add_argument("--preflight", action="store_true",
                      help="check the Falcon and ZIA credentials, /status, the category, the URL quota and "
                           "the ZIA admin's role, write nothing, and exit 0 if every check passes")
    return parser.parse_args(argv)


def _parse_error(error):
    """Where config.ini can't be parsed, without the text of the line: configparser
    quotes the offending line, which can be part of a secret."""
    lines = [str(n) for n, _ in getattr(error, "errors", None) or []]
    if not lines and getattr(error, "lineno", None):
        lines = [str(error.lineno)]
    where = f" (line {', '.join(lines)})" if lines else ""
    hint = {"MissingSectionHeaderError": ": the file must start with a [section] line, with nothing "
                                         "(not even an invisible byte-order mark) before it",
            "ParsingError": ": each setting must be name=value on one line, and a comment its own line "
                            "starting with #",
            "DuplicateSectionError": f": section [{getattr(error, 'section', '')}] appears twice",
            "DuplicateOptionError": f": {getattr(error, 'option', '')} appears twice in "
                                    f"[{getattr(error, 'section', '')}]"}.get(type(error).__name__, "")
    return f"can't be parsed{where}{hint}"


def main(argv=None):
    """Initializes and starts intel bridge object
    returns: N/A
    """
    args = parse_args(argv)
    import configparser
    import logging
    import os
    try:
        from util.util import ConfigError, start_log
    except ImportError as error:
        # Before the log exists: stderr only (run.sh copies it to logs/cron-output.txt).
        sys.exit(f"Can't start: {error}. Install the packages in requirements.txt (see README.md).")
    # Before the imports below: they read config.ini, and under cron only the log
    # file shows why a run couldn't start.
    try:
        start_log()
    except OSError as error:
        sys.exit(f"Can't start: can't write the log in {os.getcwd()}/logs: {error}. "
                 "If a run as another user (root) created logs/ or state/, give them back to this user.")
    # configparser skips a file it can't read, which would look like a missing section.
    if os.path.exists("config.ini") and not os.access("config.ini", os.R_OK):
        logging.error("Can't start: config.ini exists but this user can't read it. "
                      "If it was edited as another user (root), give it back to this user.")
        sys.exit(1)
    try:
        from intelbridge import IntelBridge
    except KeyError as missing:
        logging.error(f"Can't start: config.ini has no {missing} section or setting. "
                      "Run the bridge from the directory that holds config.ini.")
        sys.exit(1)
    except configparser.Error as error:
        logging.error(f"Can't start: config.ini: {_parse_error(error)}")
        sys.exit(1)
    except ConfigError as error:
        logging.error(f"Can't start: {error}")
        sys.exit(1)
    except UnicodeDecodeError as error:
        logging.error(f"Can't start: config.ini isn't {error.encoding} text (byte {error.start}): "
                      "save it as UTF-8")
        sys.exit(1)
    except ValueError as error:
        # Not the bridge's own check: its message may quote a setting's value.
        logging.error(f"Can't start: a setting in config.ini can't be read ({type(error).__name__}). "
                      "Check the values in config.ini")
        sys.exit(1)
    except Exception:
        # A missing package, for example: the log file must say why a cron run stopped.
        logging.exception("Can't start.")
        sys.exit(1)
    logging.info("Intel Bridge main routine starting...")
    try:
        intelbridge = IntelBridge(dry_run=args.dry_run)
        if args.preflight:
            sys.exit(intelbridge.preflight())
        intelbridge.start()
    except Exception:
        # A looping or single run logs its own failures; this catches the rest
        # (a dry run, the preflight). sys.exit() is not an Exception and passes.
        logging.exception("The run failed.")
        sys.exit(1)
    return


if __name__ == '__main__':
    """Calls main method when running module from root
    returns: N/A
    """
    main()
