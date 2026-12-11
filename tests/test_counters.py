"""
The counters of ews.idx and the session index files, as the honeypot moduls
use them: read through the real EAlert and the real cowrie modul, on log
files written here. Nothing is sent: hpfeedsend() is replaced and keeps the
alerts it was given.

    python3 -m unittest tests.test_counters -v
    DEBUG=1 python3 -m unittest tests.test_counters -v     (timings, counts, file contents)
"""

import builtins
import configparser
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DEBUG = bool(os.environ.get("DEBUG"))


def debug(*args):
    if DEBUG:
        print("   ", *args)


def session_lines(number, commands=("uname -a",), closed=True, port=22):
    """The events cowrie logs for one session, as cowrie.json has them."""
    sid = f"{number:012x}"
    src = f"198.51.100.{number % 250 + 1}"
    stamp = f"2026-12-11T09:{number // 60 % 60:02d}:{number % 60:02d}"
    base = {"session": sid, "src_ip": src, "sensor": "sensor"}
    events = [
        dict(base, eventid="cowrie.session.connect", timestamp=stamp + ".000001Z", src_port=40000 + number % 20000,
             dst_ip="192.0.2.10", dst_port=port, protocol="telnet" if port == 23 else "ssh"),
        dict(base, eventid="cowrie.client.version", timestamp=stamp + ".100000Z", version="SSH-2.0-Go"),
        dict(base, eventid="cowrie.login.success", timestamp=stamp + ".200000Z", username="root", password=f"pw{number}"),
    ]
    events += [dict(base, eventid="cowrie.command.input", timestamp=stamp + ".300000Z", input=command) for command in commands]
    if closed:
        events.append(dict(base, eventid="cowrie.session.closed", timestamp=stamp + ".900000Z", duration=0.9))
    return sid, [json.dumps(event) + "\n" for event in events]


class Harness(unittest.TestCase):
    """A home directory with ews.cfg and ews.idx, and an EAlert that keeps what it would send."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="ewsposter-test-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.log = os.path.join(self.home, "cowrie.json")
        self.cfg = os.path.join(self.home, "ews.cfg")
        with open(self.cfg, "w") as f:
            f.write(f"[MAIN]\nhomedir = {self.home}\nspooldir = {self.home}\nlogdir = {self.home}\n\n"
                    f"[COWRIE]\ncowrie = true\nnodeid = cowrie-test-01\nlogfile = {self.log}\n")
        open(self.log, "w").close()
        argv = mock.patch.object(sys, "argv", ["ews.py", "-c", self.home])  # where ELog looks for ews.cfg
        argv.start()
        self.addCleanup(argv.stop)

        from modules import ealert

        harness = self
        self.sent = []      # one list of session ids per sendAlert()
        self.idx_writes = 0
        self.idx_reads = 0

        class Alert(ealert.EAlert):
            def hpfeedsend(self, eformat):
                ids = self.esm.xpath('//AdditionalData[@meaning="sessionid"]/text()')
                harness.sent.append([str(i) for i in ids])
                harness.on_send(self)

        self.Alert = Alert
        self.ECFG = {
            "homedir": self.home, "cfgfile": self.cfg, "username": "user", "token": "token", "sendlimit": 5000,
            "ews": False, "hpfeed": True, "hpfformat": "xml", "json": False, "influxdb": False,
            "a.verbose": False, "a.ewsonly": False, "a.debug": False,
            "hostname": "sensor", "ip_ext": "203.0.113.1", "ip_int": "192.0.2.10", "uuid": "test-uuid",
        }

        real_open = builtins.open
        idx = os.path.join(self.home, "ews.idx")

        def counting_open(file, mode="r", *args, **kwargs):
            if isinstance(file, str) and os.path.abspath(file) == idx:
                if "w" in mode:
                    harness.idx_writes += 1
                else:
                    harness.idx_reads += 1
            return real_open(file, mode, *args, **kwargs)

        opened = mock.patch.object(builtins, "open", counting_open)
        opened.start()
        self.addCleanup(opened.stop)

    def on_send(self, alert):
        pass

    def append(self, lines):
        with open(self.log, "a") as f:
            f.writelines(lines)

    def idx(self, section="COWRIE", item="index"):
        parser = configparser.ConfigParser()
        parser.read(os.path.join(self.home, "ews.idx"))
        return int(parser.get(section, item)) if parser.has_option(section, item) else None

    def run_cowrie(self):
        """One round of the cowrie modul, as ews.py runs it. Returns the session ids it sent."""
        import importlib

        modul = importlib.import_module("honeypots.cowrie")

        before = len(self.sent)
        with mock.patch.object(modul, "EAlert", self.Alert), mock.patch("builtins.print", lambda *a, **k: debug(*a)):
            started = time.perf_counter()
            modul.cowrie(self.ECFG)
            self.seconds = time.perf_counter() - started
        return [sid for batch in self.sent[before:] for sid in batch]

    def read(self, name):
        with open(os.path.join(self.home, name)) as f:
            return f.read()

    def sessions_file(self):
        return self.read("cowrie.session").split()


class LineRead(Harness):
    """lineREAD(): every line once, the position kept in ews.idx."""

    def read_all(self, alert, limit=None):
        got = []
        while limit is None or len(got) < limit:
            line = alert.lineREAD(self.log, "simple")
            if len(line) == 0:
                break
            got.append(line)
        return got

    def test_every_line_is_read_once_and_the_position_is_saved_at_the_end(self):
        lines = [f"line {n}\n" for n in range(1, 251)]
        self.append(lines)
        alert = self.Alert("cowrie", self.ECFG)
        self.assertEqual(self.read_all(alert), lines)
        debug("ews.idx index after reading 250 lines:", self.idx(), "| writes of ews.idx:", self.idx_writes)
        self.assertEqual(self.idx(), 251, "the next line to read")

    def test_the_next_run_goes_on_where_the_last_one_stopped(self):
        self.append([f"line {n}\n" for n in range(1, 11)])
        self.assertEqual(len(self.read_all(self.Alert("cowrie", self.ECFG))), 10)
        self.append(["line 11\n", "line 12\n"])
        self.assertEqual(self.read_all(self.Alert("cowrie", self.ECFG)), ["line 11\n", "line 12\n"])
        self.assertEqual(self.idx(), 13)

    def test_ews_idx_is_not_rewritten_for_every_line(self):
        self.append([f"line {n}\n" for n in range(1, 5001)])
        alert = self.Alert("cowrie", self.ECFG)
        started = time.perf_counter()
        self.assertEqual(len(self.read_all(alert)), 5000)
        debug(f"5000 lines in {time.perf_counter() - started:.3f}s | ews.idx reads: {self.idx_reads}, writes: {self.idx_writes}")
        self.assertLessEqual(self.idx_writes, 2, "ews.idx is written when the end of the log is reached, not per line")
        self.assertLessEqual(self.idx_reads, 3)
        self.assertEqual(self.idx(), 5001)

    def test_position_is_saved_before_alerts_are_sent_and_in_finAlert(self):
        """What ews.idx holds if the process dies in a send, and after a modul that stops at its send limit."""
        self.append([f"line {n}\n" for n in range(1, 21)])
        alert = self.Alert("cowrie", self.ECFG)
        self.read_all(alert, limit=7)
        self.assertIn(self.idx(), (None, 1), "nothing sent yet, nothing saved yet")
        seen = []
        self.on_send = lambda a: seen.append(self.idx())
        alert.sendAlert()
        debug("ews.idx index seen from inside the send:", seen)
        self.assertEqual(seen, [8])
        self.read_all(alert, limit=3)
        alert.finAlert()
        self.assertEqual(self.idx(), 11)
        self.assertEqual(self.read_all(self.Alert("cowrie", self.ECFG))[0], "line 11\n")

    def test_counters_of_other_moduls_are_left_as_they_are_on_disk(self):
        """Another writer changes its own counter while this modul is half way through its log."""
        with open(os.path.join(self.home, "ews.idx"), "w") as f:
            f.write("[COWRIE]\nindex = 3\n\n[DIONAEA]\nindex = 40\n\n")
        self.append([f"line {n}\n" for n in range(1, 11)])
        alert = self.Alert("cowrie", self.ECFG)
        self.assertEqual(self.read_all(alert, limit=2), ["line 3\n", "line 4\n"])
        other = self.Alert("dionaea", self.ECFG)
        other.alertCount("DIONAEA", "add_counter")
        other.alertCount("TANNER", "set_counter", "index", 7)
        other.flushCounters()
        self.read_all(alert)
        debug("ews.idx:", self.read("ews.idx").replace("\n", " "))
        self.assertEqual((self.idx("COWRIE"), self.idx("DIONAEA"), self.idx("TANNER")), (11, 41, 7))

    def test_set_and_reset_are_written_at_once(self):
        alert = self.Alert("cowrie", self.ECFG)
        alert.alertCount("COWRIE", "set_counter", "index", 99)
        self.assertEqual(self.idx(), 99)
        alert.alertCount("COWRIE", 12)
        self.assertEqual(self.idx(), 12)
        alert.alertCount("COWRIE", "reset_counter")
        self.assertEqual(self.idx(), 1)
        self.assertEqual(alert.alertCount("COWRIE", "get_counter"), "1")


class FileIndex(Harness):
    """fileIndex(): the file of sessions already sent."""

    def test_written_lines_are_appended_once_and_read_back(self):
        path = os.path.join(self.home, "cowrie.session")
        with open(path, "w") as f:
            f.write("aaa\nbbb\n")
        alert = self.Alert("cowrie", self.ECFG)
        self.assertEqual(alert.fileIndex("cowrie.session", "read"), ["aaa", "bbb"])
        for content in ("ccc", "aaa", "ccc", "", ["ddd", "bbb", "", "eee"], 42, 42):
            alert.fileIndex("cowrie.session", "write", content)
        debug("cowrie.session:", self.read("cowrie.session").split())
        self.assertEqual(self.read("cowrie.session"), "aaa\nbbb\nccc\nddd\neee\n42\n")
        self.assertEqual(alert.fileIndex("cowrie.session", "read"), ["aaa", "bbb", "ccc", "ddd", "eee", "42"])
        self.assertEqual(self.Alert("cowrie", self.ECFG).fileIndex("cowrie.session", "read"), ["aaa", "bbb", "ccc", "ddd", "eee", "42"])

    def test_missing_file_is_created(self):
        alert = self.Alert("cowrie", self.ECFG)
        self.assertEqual(alert.fileIndex("new.session", "read"), [])
        self.assertTrue(os.path.isfile(os.path.join(self.home, "new.session")))


class CowrieRounds(Harness):
    """The cowrie modul over several rounds of ews.py, the log growing in between."""

    def test_each_session_is_sent_once_over_three_rounds(self):
        expected = []
        for start, count in ((0, 130), (130, 1), (131, 95)):
            ids = []
            for number in range(start, start + count):
                sid, lines = session_lines(number, port=23 if number % 3 else 22)
                self.append(lines)
                ids.append(sid)
            sent = self.run_cowrie()
            debug(f"round: {count} new sessions, sent {len(sent)} in {self.seconds:.3f}s, batches {[len(b) for b in self.sent]}")
            self.assertEqual(sent, ids)
            expected += ids
        self.assertEqual(self.run_cowrie(), [], "a round with nothing new sends nothing")
        self.assertEqual(self.sessions_file(), expected)

    def test_alert_carries_the_sessions_login_and_commands(self):
        sid, lines = session_lines(7, commands=("uname -a", "cat /proc/cpuinfo"))
        self.append(lines)
        captured = []
        self.on_send = lambda a: captured.append({d.get("meaning"): d.text for d in a.esm.xpath("//AdditionalData")})
        self.assertEqual(self.run_cowrie(), [sid])
        debug("alert:", captured[0])
        self.assertEqual(captured[0]["username"], "root")
        self.assertEqual(captured[0]["password"], "pw7")
        self.assertEqual(captured[0]["version"], "SSH-2.0-Go")
        self.assertEqual(captured[0]["input"], "['uname -a', 'cat /proc/cpuinfo']")

    def test_send_limit_stops_a_round_and_the_next_one_sends_the_rest(self):
        self.ECFG["sendlimit"] = 150
        ids = []
        for number in range(400):
            sid, lines = session_lines(number)
            self.append(lines)
            ids.append(sid)
        rounds = [self.run_cowrie() for _ in range(4)]
        debug("sent per round:", [len(r) for r in rounds])
        self.assertTrue(all(len(r) <= 150 for r in rounds), [len(r) for r in rounds])
        self.assertGreater(len(rounds[0]), 100)
        self.assertEqual(rounds[0] + rounds[1] + rounds[2] + rounds[3], ids, "every session once, in the order of the log")

    def test_a_round_over_a_large_log_does_not_touch_ews_idx_per_line(self):
        """
        20000 sessions already sent (100000 lines) and 50 new ones: a busy
        sensor a few hours into its day. Every round reads the log from its
        first line, so what a line costs decides how far behind the alerts are.
        """
        old = []
        with open(self.log, "a") as f:
            for number in range(20000):
                sid, lines = session_lines(number)
                f.writelines(lines)
                old.append(sid)
        with open(os.path.join(self.home, "cowrie.session"), "w") as f:
            f.write("\n".join(old) + "\n")
        new = []
        for number in range(20000, 20050):
            sid, lines = session_lines(number)
            self.append(lines)
            new.append(sid)
        self.idx_reads = self.idx_writes = 0
        sent = self.run_cowrie()
        print(f"\n    100250 lines, 50 new sessions: {self.seconds:.2f}s, ews.idx reads {self.idx_reads}, writes {self.idx_writes}")
        self.assertEqual(sent, new)
        self.assertLessEqual(self.idx_writes, 10)
        self.assertLessEqual(self.idx_reads, 10)
        self.assertEqual(self.sessions_file()[-50:], new)


if __name__ == "__main__":
    unittest.main(verbosity=2)
