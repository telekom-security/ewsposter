import traceback


def runHoneypot(honeypot, ECFG, logger):
    """
    Run one honeypot modul and keep an error in it away from the others.

    The moduls run one after another in a single process. An exception
    raised while one of them parses a log entry used to end that process:
    the moduls after it were not run and, under a restart policy, the
    container restarted once for every such entry.

    A log entry that raised is already counted as read, so it is skipped. The
    remaining entries of that modul are read on the next run.

    Returns True if the modul ran through, False if it raised.
    sys.exit() and KeyboardInterrupt are not caught.
    """
    try:
        honeypot(ECFG)
    except Exception as e:
        logger.error(f"{honeypot.__name__} aborted with {type(e).__name__}: {e}. "
                     f"Continue with the next honeypot.", '2')
        logger.error(traceback.format_exc().rstrip())
        return False
    return True
