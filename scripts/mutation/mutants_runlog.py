"""Hand-written mutants of logging a failed run's error to the log file, for mutate.py.

Same format as mutants.py. Applies to main; see mutate.py for how to run it.
"""
IB = 'intelbridge/intelbridge.py'
MAIN = 'intelbridge/__main__.py'

MUTANTS = [
 ('L01 single-run error not logged', IB, '                    logging.exception(f"Loop {loop} failed.")\n', ''),
 ('L02 single-run error re-raised', IB, '                    logging.exception(f"Loop {loop} failed.")\n                    sys.exit(1)\n',
  '                    logging.exception(f"Loop {loop} failed.")\n                    raise\n'),
 ('L03 sys.exit caught as a failure', IB, '            except Exception:\n                if(chron == 1):',
  '            except BaseException:\n                if(chron == 1):'),
 ('L04 log started after config is read', MAIN,
  '    start_log()\n    try:\n        from intelbridge import IntelBridge\n',
  '    try:\n        from intelbridge import IntelBridge\n        start_log()\n'),
 ('L05 missing setting not caught', MAIN, '    except KeyError as missing:', '    except IndexError as missing:'),
 ('L06 bad value not caught', MAIN, '    except (ValueError, configparser.Error) as error:',
  '    except configparser.Error as error:'),
]
