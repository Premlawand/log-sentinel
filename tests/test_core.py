import unittest
from datetime import timedelta

from log_sentinel.cli import main
from log_sentinel.core import detect, parse, parse_line

LOG = """\
Dec  3 10:00:01 web01 sshd[101]: Failed password for root from 203.0.113.7 port 50111 ssh2
Dec  3 10:00:05 web01 sshd[102]: Failed password for invalid user admin from 203.0.113.7 port 50112 ssh2
Dec  3 10:00:09 web01 sshd[103]: Failed password for invalid user test from 203.0.113.7 port 50113 ssh2
Dec  3 10:00:14 web01 sshd[104]: Failed password for invalid user oracle from 203.0.113.7 port 50114 ssh2
Dec  3 10:00:20 web01 sshd[105]: Failed password for root from 203.0.113.7 port 50115 ssh2
Dec  3 10:00:26 web01 sshd[106]: Failed password for root from 203.0.113.7 port 50116 ssh2
Dec  3 10:01:02 web01 sshd[107]: Accepted password for root from 203.0.113.7 port 50117 ssh2
Dec  3 11:15:00 web01 sshd[200]: Accepted publickey for prem from 192.168.1.20 port 40000 ssh2
Dec  3 11:20:00 web01 sshd[201]: Failed password for prem from 192.168.1.20 port 40001 ssh2
2026-12-03T12:00:00.123456+05:30 web02 sshd[300]: Invalid user guest from 198.51.100.9 port 4444
some unrelated line
"""


class ParseTests(unittest.TestCase):
    def test_parses_syslog_and_iso(self):
        events = list(parse(LOG.splitlines(), 2026))
        self.assertEqual(len(events), 10)
        self.assertEqual(events[0].kind, "failed")
        self.assertEqual(events[0].ip, "203.0.113.7")
        self.assertEqual(events[-1].kind, "invalid")
        self.assertEqual(events[-1].host, "web02")

    def test_ignores_noise(self):
        self.assertIsNone(parse_line("Dec  3 10:00:01 web01 cron[1]: hello", 2026))


class DetectTests(unittest.TestCase):
    def setUp(self):
        self.alerts = detect(parse(LOG.splitlines(), 2026))
        self.rules = [a.rule for a in self.alerts]

    def test_brute_force_and_compromise(self):
        self.assertIn("SSH_BRUTE_FORCE", self.rules)
        self.assertEqual(self.alerts[0].rule, "SUCCESS_AFTER_BRUTE_FORCE")
        self.assertEqual(self.alerts[0].severity, "critical")

    def test_enumeration_and_root(self):
        self.assertIn("USER_ENUMERATION", self.rules)
        self.assertIn("ROOT_LOGIN", self.rules)

    def test_single_failure_is_quiet(self):
        self.assertFalse([a for a in self.alerts if a.ip == "192.168.1.20"])

    def test_window_splits_bursts(self):
        alerts = detect(parse(LOG.splitlines(), 2026), threshold=5, window=timedelta(seconds=3))
        self.assertNotIn("SSH_BRUTE_FORCE", [a.rule for a in alerts])


class CliTests(unittest.TestCase):
    def test_exit_code_signals_high_severity(self):
        import io
        import os
        import tempfile
        from contextlib import redirect_stdout

        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(LOG)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([fh.name, "-y", "2026", "-f", "json"])
            self.assertEqual(code, 2)
            self.assertIn("SUCCESS_AFTER_BRUTE_FORCE", buf.getvalue())
        finally:
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
