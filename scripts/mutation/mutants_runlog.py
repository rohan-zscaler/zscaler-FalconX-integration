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
]
