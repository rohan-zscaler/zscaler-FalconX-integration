"""Hand-written mutants of logging a failed run's error to the log file, for mutate.py.

Same format as mutants.py. Applies to main; see mutate.py for how to run it.
"""
IB = 'intelbridge/intelbridge.py'
MAIN = 'intelbridge/__main__.py'
AUTH = 'intelbridge/auth/auth.py'
UTIL = 'intelbridge/util/util.py'
IND = 'intelbridge/indicators/indicators.py'

MUTANTS = [
 ('L01 single-run error not logged', IB, '                    logging.exception(f"Loop {loop} failed.")\n', ''),
 ('L02 single-run error re-raised', IB, '                    logging.exception(f"Loop {loop} failed.")\n                    sys.exit(1)\n',
  '                    logging.exception(f"Loop {loop} failed.")\n                    raise\n'),
 ('L03 sys.exit caught as a failure', IB, '            except Exception:\n                if(chron == 1):',
  '            except BaseException:\n                if(chron == 1):'),
 ('L04 no log before config is read', MAIN,
  '        start_log()\n    except OSError', '        pass\n    except OSError'),
 ('L05 missing setting not caught', MAIN, '    except KeyError as missing:', '    except IndexError as missing:'),
 ('L06 bad value not caught', MAIN, '    except ValueError as error:', '    except TypeError as error:'),
 ('L07 parse error quotes the line', MAIN, '{_parse_error(error)}', '{error}'),
 ('L08 parse error not caught', MAIN, '    except configparser.Error as error:', '    except TypeError as error:'),
 ('L09 parse error loses its line number', MAIN, '    where = f" (line {\', \'.join(lines)})" if lines else ""\n',
  '    where = ""\n'),
 ('L10 unreadable config.ini not named', MAIN, '    if os.path.exists("config.ini") and not os.access("config.ini", os.R_OK):',
  '    if False:'),
 ('L11 unwritable logs/ is a traceback', MAIN, '    except OSError as error:\n        sys.exit(f"Can\'t start',
  '    except LookupError as error:\n        sys.exit(f"Can\'t start'),
 ('L12 bridge config error not caught', MAIN, '    except ConfigError as error:', '    except TypeError as error:'),
 ('L13 other bad value logged whole', MAIN, "can't be read ({type(error).__name__})", "can't be read ({error})"),
 ('L14 non-UTF-8 config not named', MAIN, '    except UnicodeDecodeError as error:', '    except TypeError as error:'),
 ('L15 urlsplit error escapes', AUTH, '        raise error from None\n', '        raise\n'),
 ('L16 https URL setting quotes its value', AUTH, '"credentials)")', 'f"credentials); got {raw!r}")'),
 ('L17 whole number quotes its value', UTIL, '"(10000, not 10,000), with no comment on the same line")',
  'f"(10000, not 10,000), with no comment on the same line; got {section[key]!r}")'),
 ('L18 limit read with a bare int()', IND, "min(whole_number(cs_config, 'limit', 'CROWDSTRIKE'), 275000)",
  "min(int(cs_config['limit']), 275000)"),
 ('L19 startup failure not logged', MAIN, '        logging.exception("Can\'t start.")\n', ''),
 ('L20 run failure not caught', MAIN, '    except Exception:\n        # A looping', '    except LookupError:\n        # A looping'),
 ('L21 run failure not logged', MAIN, '        logging.exception("The run failed.")\n', ''),
 ('L22 missing package is a traceback', MAIN, '    except ImportError as error:\n        # Before the log',
  '    except LookupError as error:\n        # Before the log'),
]
