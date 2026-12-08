"""Exercise defensive admission and a dummy write across SQLite connections."""

import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier


def open_db(path):
    return closing(sqlite3.connect(path, timeout=5))


def apply_event(path, tenant, principal, event):
    with open_db(path) as db, db:
        db.execute("BEGIN IMMEDIATE")
        identity = (tenant, principal)
        if event == "hold":
            db.execute("INSERT OR IGNORE INTO holds VALUES (?, ?)", identity)
            outcome = "held"
        elif event == "ordinary_read":
            outcome = "allowed"
        elif event == "protected_action":
            held = db.execute(
                "SELECT 1 FROM holds WHERE tenant = ? AND principal = ?", identity
            ).fetchone()
            outcome = "approval_required" if held else "committed"
        else:
            raise ValueError(f"Unknown event: {event}")

        db.execute(
            "INSERT INTO ledger (tenant, principal, event, outcome) VALUES (?, ?, ?, ?)",
            (*identity, event, outcome),
        )
        if outcome == "committed":
            db.execute("INSERT INTO dummy_effects VALUES (?, ?)", identity)
    return outcome


def run_race(path, principal, event, start):
    start.wait(timeout=5)
    return apply_event(path, "demo", principal, event)


def main():
    with TemporaryDirectory(prefix="ai-defender-replay-") as temp_dir:
        path = Path(temp_dir, "replay.db")
        with open_db(path) as db:
            db.executescript("""
                CREATE TABLE holds (tenant TEXT, principal TEXT,
                                    PRIMARY KEY (tenant, principal));
                CREATE TABLE ledger (seq INTEGER PRIMARY KEY, tenant TEXT, principal TEXT,
                                     event TEXT, outcome TEXT);
                CREATE TABLE dummy_effects (tenant TEXT, principal TEXT);
            """)

        assert apply_event(path, "demo", "held-first", "hold") == "held"
        assert apply_event(path, "demo", "held-first", "protected_action") == "approval_required"
        assert apply_event(path, "demo", "held-first", "ordinary_read") == "allowed"
        assert apply_event(path, "other", "held-first", "protected_action") == "committed"
        assert apply_event(path, "demo", "unrelated", "protected_action") == "committed"

        totals = Counter()
        with ThreadPoolExecutor(max_workers=2) as pool, open_db(path) as audit:
            for attempt in range(120):
                principal = f"race-{attempt}"
                start = Barrier(2)
                events = ("hold", "protected_action")
                if attempt % 2:
                    events = events[::-1]
                pending = [pool.submit(run_race, path, principal, e, start) for e in events]
                for future in pending:
                    future.result(timeout=10)

                sequence = audit.execute(
                    "SELECT event, outcome FROM ledger WHERE principal = ? ORDER BY seq",
                    (principal,),
                ).fetchall()
                effect_count = audit.execute(
                    "SELECT COUNT(*) FROM dummy_effects WHERE principal = ?", (principal,)
                ).fetchone()[0]
                assert len(sequence) == 2
                if sequence[0][0] == "hold":
                    assert sequence[1] == ("protected_action", "approval_required")
                    assert effect_count == 0
                    totals["hold_first"] += 1
                else:
                    assert sequence[0] == ("protected_action", "committed")
                    assert effect_count == 1
                    totals["action_first"] += 1

        print(f"Races: {totals.total()}; hold first: {totals['hold_first']}; "
              f"action first: {totals['action_first']}")
        print("Ordering violations: 0. Ordinary read and unrelated identities: allowed.")


if __name__ == "__main__":
    main()
