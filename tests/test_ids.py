import io
import json
import sqlite3
import unittest

from ids import JournalError, SCHEMA, list_alerts, replay, review


def journal(rows):
    return io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows))


def failure(number, minute=0, account="demo-user"):
    return {"id": f"auth-{number}", "timestamp": f"2026-01-01T00:{minute:02}:00Z",
            "kind": "login_failed", "source": "192.0.2.10", "account": account}


def denied(number, port):
    return {"id": f"net-{number}", "timestamp": "2026-01-01T00:00:00Z",
            "kind": "connection_denied", "source": "2001:db8::12",
            "destination": "2001:db8::24", "port": port}


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.database = sqlite3.connect(":memory:")
        self.addCleanup(self.database.close)
        self.database.executescript(SCHEMA)

    def test_replay_is_idempotent_and_preserves_review_and_evidence(self):
        events = [failure(i) for i in range(6)]
        self.assertEqual(replay(self.database, journal(events)), {"accepted": 6, "duplicates": 0, "alerts": 1})
        alert, = list_alerts(self.database, "open", 20)
        self.assertEqual(alert["rule"], "repeated-login-failure")
        self.assertEqual(set(alert["evidence"]), {f"auth-{i}" for i in range(5)})
        review(self.database, alert["id"], "acknowledged")
        self.assertEqual(replay(self.database, journal(events)), {"accepted": 0, "duplicates": 6, "alerts": 0})
        self.assertEqual(list_alerts(self.database, "open", 20), [])
        self.assertEqual(list_alerts(self.database, "acknowledged", 20)[0]["id"], alert["id"])

    def test_only_distinct_denied_ports_count(self):
        events = [denied(i, 443) for i in range(1000)] + [denied(i, 440 + i) for i in range(1000, 1005)]
        self.assertEqual(replay(self.database, journal(events))["alerts"], 1)
        alert, = list_alerts(self.database, None, 20)
        self.assertEqual(alert["rule"], "distinct-denied-ports")
        self.assertEqual(len(alert["evidence"]), 6)
        self.assertIn("net-999", alert["evidence"])
        self.assertEqual(self.database.execute("SELECT COUNT(*) FROM denied_ports").fetchone(), (6,))

    def test_window_expires_and_accounts_do_not_combine(self):
        initial = [failure(i) for i in range(4)] + [failure(4, account="other-user")]
        self.assertEqual(replay(self.database, journal(initial))["alerts"], 0)
        self.assertEqual(replay(self.database, journal([failure(5, minute=5)]))["alerts"], 0)
        self.assertEqual(replay(self.database, journal([failure(i, minute=5) for i in range(6, 10)]))["alerts"], 1)

    def test_invalid_rows_and_watermark_conflicts_roll_back_the_whole_import(self):
        replay(self.database, journal([failure(0, minute=1)]))
        for invalid in (failure(0, minute=2), failure(3, minute=0), failure(3, minute=2) | {"message": "raw"}):
            with self.subTest(invalid=invalid), self.assertRaises(JournalError):
                replay(self.database, journal([failure(1, minute=2), invalid]))
            self.assertEqual(self.database.execute("SELECT id FROM events").fetchall(), [("auth-0",)])

    def test_oversize_line_is_bounded(self):
        with self.assertRaisesRegex(JournalError, "journal limit exceeded"):
            replay(self.database, io.BytesIO(b" " * 5000))


if __name__ == "__main__":
    unittest.main()
