import importlib.util
import os
import sys
import types
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECFG = {"cfgfile": "", "hostname": "sensor", "ip_ext": "198.51.100.1", "ip_int": "192.0.2.1", "uuid": "test"}


def load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


erun = load("erun_under_test", "modules", "erun.py")


class FakeLogger:
    def __init__(self):
        self.errors = []

    def error(self, msg, handles=''):
        self.errors.append((msg, handles))


class FakeAlert:
    """Stands in for EAlert: hands the honeypot modul prepared log entries."""

    entries = []

    def __init__(self, modul, ECFG):
        self.pending = list(self.entries)
        FakeAlert.read = 0
        FakeAlert.sent = 0

    def readCFG(self, items, cfgfile):
        return {'elasticpot': 'true', 'nodeid': 'test', 'logfile': '/nonexistent'}

    def lineREAD(self, filename, format):
        if not self.pending:
            return {}
        FakeAlert.read += 1
        return self.pending.pop(0)

    def buildAlert(self):
        FakeAlert.sent += 1
        return True

    def __getattr__(self, name):
        return lambda *args, **kwargs: None


class RunHoneypotTest(unittest.TestCase):
    def setUp(self):
        self.logger = FakeLogger()
        self.calls = []

    def good(self, ECFG):
        self.calls.append("good")

    def test_modul_that_runs_through(self):
        self.assertTrue(erun.runHoneypot(self.good, {}, self.logger))
        self.assertEqual(self.calls, ["good"])
        self.assertEqual(self.logger.errors, [])

    def test_exception_is_logged_and_next_modul_runs(self):
        def elasticpot(ECFG):
            self.calls.append("elasticpot")
            raise ValueError("Invalid isoformat string: '2026-12-10T18:18:52.905986+00:00Z'")

        results = [erun.runHoneypot(modul, {}, self.logger) for modul in (elasticpot, self.good)]

        self.assertEqual(results, [False, True])
        self.assertEqual(self.calls, ["elasticpot", "good"])
        message, handles = self.logger.errors[0]
        self.assertIn("elasticpot", message)
        self.assertIn("ValueError", message)
        self.assertIn("Invalid isoformat string", message)
        self.assertEqual(handles, '2', "the first line must also be printed, not only logged")
        self.assertIn("Traceback", self.logger.errors[1][0])

    def test_exit_and_interrupt_still_end_the_process(self):
        def aborts(ECFG):
            sys.exit(1)

        def interrupted(ECFG):
            raise KeyboardInterrupt()

        with self.assertRaises(SystemExit):
            erun.runHoneypot(aborts, {}, self.logger)
        with self.assertRaises(KeyboardInterrupt):
            erun.runHoneypot(interrupted, {}, self.logger)
        self.assertEqual(self.logger.errors, [])


class RealModulTest(unittest.TestCase):
    """The shipped elasticpot modul, fed a timestamp it cannot parse."""

    def setUp(self):
        self.saved = {name: sys.modules.get(name) for name in ("modules", "modules.ealert")}
        package = types.ModuleType("modules")
        package.__path__ = []
        ealert = types.ModuleType("modules.ealert")
        ealert.EAlert = FakeAlert
        sys.modules["modules"] = package
        sys.modules["modules.ealert"] = ealert
        self.elasticpot = load("elasticpot_under_test", "honeypots", "elasticpot.py").elasticpot

    def tearDown(self):
        for name, module in self.saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module

    def entry(self, timestamp):
        return {"timestamp": timestamp, "src_ip": "192.0.2.10", "dst_ip": "192.0.2.20",
                "src_port": 40000, "dst_port": 9200, "url": "/_search"}

    def test_unparsable_timestamp_ends_only_this_run_of_the_modul(self):
        FakeAlert.entries = [self.entry("2026-12-10T18:18:52.905986+00:00"),
                             self.entry("not-a-timestamp"),
                             self.entry("2026-12-10T18:18:53.000000+00:00")]
        logger = FakeLogger()

        with self.assertRaises(ValueError):
            self.elasticpot(ECFG)  # what ews.py did before: the exception ended the process

        self.assertFalse(erun.runHoneypot(self.elasticpot, ECFG, logger))
        self.assertEqual(FakeAlert.read, 2, "the modul must stop at the bad entry, which stays counted as read")
        self.assertEqual(FakeAlert.sent, 1, "the entry before the bad one must still be sent")
        self.assertIn("not-a-timestamp", logger.errors[0][0])

    def test_good_entries_run_through(self):
        FakeAlert.entries = [self.entry("2026-12-10T18:18:52.905986+00:00"), self.entry("2026-12-10T18:18:53+00:00")]
        logger = FakeLogger()
        self.assertTrue(erun.runHoneypot(self.elasticpot, ECFG, logger))
        self.assertEqual((FakeAlert.read, FakeAlert.sent), (2, 2))
        self.assertEqual(logger.errors, [])


class MainLoopTest(unittest.TestCase):
    def test_ews_py_calls_every_modul_through_runHoneypot(self):
        with open(os.path.join(ROOT, "ews.py")) as handle:
            source = handle.read()
        compile(source, "ews.py", "exec")
        self.assertEqual(source.count("runHoneypot(honeypot, ECFG, logger)"), 2)
        self.assertNotIn(" honeypot(ECFG)", source)


if __name__ == "__main__":
    unittest.main()
