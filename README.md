# OpenSourceIDS

Replay normalized security events, find correlated behavior, and review alerts with evidence. OpenSourceIDS is an offline Python and SQLite tool for investigating repeated login failures and denials on distinct destination ports.

## Try it

Requires Python 3.11+. The example uses synthetic events with documentation-range addresses.

```sh
db="$(mktemp)"
python3 ids.py --db "$db" replay demo/events.ndjson
python3 ids.py --db "$db" alerts --state open
python3 ids.py --db "$db" review 989a042dff7664e2d750ca9a acknowledged
python3 ids.py --db "$db" replay demo/events.ndjson
```

Each alert includes the matching event IDs and rule explanation. A repeat import creates zero new alerts and retains review decisions. Each ordered NDJSON import commits atomically. New events must be at or after the current event-time watermark. Alerts use sliding windows and suppress repeats for one window. [Sample journal](demo/events.ndjson).

Run `python3 -m unittest discover -s tests -v`. The CLI accepts normalized local files without live collection or external integrations. Apache-2.0. [Project provenance](THIRD_PARTY.md).
