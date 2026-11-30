"""Replay normalized security events and review correlated alerts in SQLite."""

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import sys


TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
MAX_LINE_BYTES = 4096
MAX_EVENTS = 100_000


@dataclass(frozen=True)
class Rule:
    name: str
    seconds: int
    threshold: int
    explanation: str


RULES = {
    "login_failed": Rule("repeated-login-failure", 300, 5,
                         "Repeated failures from one source against one account"),
    "connection_denied": Rule("distinct-denied-ports", 60, 6,
                              "One source was denied on several distinct destination ports"),
}


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
  subject TEXT NOT NULL, port INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS event_window ON events(kind, source, subject, epoch);
CREATE INDEX IF NOT EXISTS event_epoch ON events(epoch);
CREATE TABLE IF NOT EXISTS denied_ports (
  source TEXT NOT NULL, subject TEXT NOT NULL, port INTEGER NOT NULL,
  epoch INTEGER NOT NULL, event_id TEXT NOT NULL,
  PRIMARY KEY(source, subject, port)
);
CREATE INDEX IF NOT EXISTS denied_window ON denied_ports(source, subject, epoch DESC, port);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, rule TEXT NOT NULL, epoch INTEGER NOT NULL, source TEXT NOT NULL,
  subject TEXT NOT NULL, evidence TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'dismissed'))
);
CREATE INDEX IF NOT EXISTS alert_window ON alerts(rule, source, subject, epoch);
"""


class JournalError(ValueError):
    pass


def parse_event(payload):
    data = json.loads(payload)
    if not isinstance(data, dict) or not {"id", "timestamp", "kind", "source"} <= data.keys():
        raise ValueError("invalid event fields")
    event_id, timestamp, kind, source = (data[key] for key in ("id", "timestamp", "kind", "source"))
    if not all(isinstance(value, str) for value in (event_id, timestamp, kind, source)):
        raise ValueError("invalid event value")
    if not TOKEN.fullmatch(event_id):
        raise ValueError("invalid event ID")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", timestamp):
        raise ValueError("expected a UTC timestamp at second precision")
    epoch = int(datetime.fromisoformat(timestamp).timestamp())
    address = ipaddress.ip_address(source)
    if getattr(address, "scope_id", None) is not None:
        raise ValueError("scoped source addresses are unsupported")
    match kind, set(data) - {"id", "timestamp", "kind", "source"}:
        case "login_failed", fields if fields == {"account"}:
            subject = data["account"]
            if not isinstance(subject, str) or not TOKEN.fullmatch(subject):
                raise ValueError("invalid account identifier")
            port = 0
        case "connection_denied", fields if fields == {"destination", "port"}:
            if not isinstance(data["destination"], str):
                raise ValueError("invalid destination address")
            destination = ipaddress.ip_address(data["destination"])
            if getattr(destination, "scope_id", None) is not None:
                raise ValueError("scoped destination addresses are unsupported")
            subject = str(destination)
            port = data["port"]
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("invalid destination port")
        case _:
            raise ValueError("unsupported event kind or fields")
    return event_id, epoch, kind, str(address), subject, port


def detect(database, event):
    event_id, epoch, kind, source, subject, port = event
    rule = RULES[kind]
    cutoff = epoch - rule.seconds + 1
    if kind == "connection_denied":
        database.execute("""INSERT INTO denied_ports VALUES (?,?,?,?,?)
                            ON CONFLICT(source, subject, port) DO UPDATE SET
                            epoch=excluded.epoch, event_id=excluded.event_id""",
                         (source, subject, port, epoch, event_id))
    if database.execute("SELECT 1 FROM alerts WHERE rule=? AND source=? AND subject=? AND epoch>=? LIMIT 1",
                        (rule.name, source, subject, cutoff)).fetchone():
        return False
    if kind == "login_failed":
        rows = database.execute("""SELECT id FROM events WHERE kind=? AND source=? AND subject=? AND epoch>=?
                                   ORDER BY epoch DESC, rowid DESC LIMIT ?""",
                                (kind, source, subject, cutoff, rule.threshold)).fetchall()
    else:
        rows = database.execute("""SELECT event_id FROM denied_ports WHERE source=? AND subject=? AND epoch>=?
                                   ORDER BY epoch DESC, port LIMIT ?""",
                                (source, subject, cutoff, rule.threshold)).fetchall()
    if len(rows) < rule.threshold:
        return False
    alert_id = hashlib.sha256(f"{rule.name}:{event_id}".encode()).hexdigest()[:24]
    database.execute("INSERT INTO alerts(id,rule,epoch,source,subject,evidence) VALUES (?,?,?,?,?,?)",
                     (alert_id, rule.name, epoch, source, subject, json.dumps([row[0] for row in rows])))
    return True


def replay(database, stream):
    summary = {"accepted": 0, "duplicates": 0, "alerts": 0}
    with database:
        database.execute("BEGIN IMMEDIATE")
        newest, = database.execute("SELECT MAX(epoch) FROM events").fetchone()
        for number in range(1, MAX_EVENTS + 2):
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            if number > MAX_EVENTS or len(line) > MAX_LINE_BYTES:
                raise JournalError(f"line {number}: journal limit exceeded")
            try:
                event = parse_event(line)
                event_id, epoch, *_ = event
                previous = database.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
                if previous is not None:
                    if previous != event:
                        raise ValueError("event ID already has different content")
                    summary["duplicates"] += 1
                    continue
                if newest is not None and epoch < newest:
                    raise ValueError("new event precedes the database watermark")
                database.execute("INSERT INTO events VALUES (?,?,?,?,?,?)", event)
                newest = epoch
                summary["accepted"] += 1
                summary["alerts"] += detect(database, event)
            except (ValueError, OverflowError, RecursionError) as error:
                raise JournalError(f"line {number}: malformed event or journal ordering conflict") from error
    return summary


def list_alerts(database, state, limit):
    sql = "SELECT id, rule, epoch, source, subject, evidence, state FROM alerts"
    arguments = [limit]
    if state:
        sql += " WHERE state=?"
        arguments.insert(0, state)
    sql += " ORDER BY epoch DESC, id LIMIT ?"
    explanations = {rule.name: rule.explanation for rule in RULES.values()}
    return [{"id": alert_id, "rule": rule, "explanation": explanations[rule],
             "timestamp": datetime.fromtimestamp(epoch, timezone.utc).isoformat(), "source": source,
             "subject": subject, "evidence": json.loads(evidence), "state": state}
            for alert_id, rule, epoch, source, subject, evidence, state in database.execute(sql, arguments)]


def review(database, alert_id, state):
    with database:
        cursor = database.execute("UPDATE alerts SET state=? WHERE id=?", (state, alert_id))
        if cursor.rowcount != 1:
            raise JournalError("unknown alert ID")
    return {"id": alert_id, "state": state}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("replay").add_argument("journal", type=Path)
    listing = commands.add_parser("alerts")
    listing.add_argument("--state", choices=("open", "acknowledged", "dismissed"))
    listing.add_argument("--limit", type=int, choices=range(1, 1001), default=50, metavar="1..1000")
    editor = commands.add_parser("review")
    editor.add_argument("alert_id")
    editor.add_argument("state", choices=("open", "acknowledged", "dismissed"))
    args = parser.parse_args()
    try:
        with closing(sqlite3.connect(args.db, timeout=5)) as database:
            database.executescript(SCHEMA)
            match args.command:
                case "replay":
                    with args.journal.open("rb") as source:
                        result = replay(database, source)
                case "alerts":
                    result = list_alerts(database, args.state, args.limit)
                case "review":
                    result = review(database, args.alert_id, args.state)
        print(json.dumps(result, indent=2))
    except JournalError as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error):
        print("could not open or update the journal database", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
