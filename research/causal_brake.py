"""Compare three release policies on synthetic workflow effects in SQLite."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    id: str
    source: str
    ready_at: int
    parents: tuple[str, ...] = ()


ANCESTORS = """
    WITH RECURSIVE ancestry(id) AS (
        VALUES (?)
        UNION
        SELECT edges.parent FROM edges JOIN ancestry ON edges.child = ancestry.id
    )
    SELECT 1 FROM ancestry JOIN revoked USING (id) LIMIT 1
"""


def open_fixture():
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE events (id TEXT PRIMARY KEY, source TEXT, ready_at INTEGER);
        CREATE TABLE edges (child TEXT REFERENCES events, parent TEXT REFERENCES events,
                            PRIMARY KEY (child, parent));
        CREATE TABLE revoked (id TEXT PRIMARY KEY REFERENCES events);
        CREATE TABLE effects (id TEXT PRIMARY KEY REFERENCES events);
    """)
    return closing(db)


def append(db, event):
    with db:
        db.execute("INSERT INTO events VALUES (?, ?, ?)", (event.id, event.source, event.ready_at))
        db.executemany("INSERT INTO edges VALUES (?, ?)",
                       ((event.id, parent) for parent in event.parents))


def revoke(db, event_id):
    with db:
        db.execute("INSERT INTO revoked VALUES (?)", (event_id,))


def release(db, mode, event_id, now):
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM effects WHERE id = ?", (event_id,)).fetchone():
            return "already_released"
        event = db.execute("SELECT source, ready_at FROM events WHERE id = ?",
                           (event_id,)).fetchone()
        if not event or now < event[1]:
            return "waiting"

        if mode == "source_stop":
            revoked_source = db.execute(
                "SELECT 1 FROM revoked JOIN events USING (id) WHERE source = ? LIMIT 1",
                (event[0],),
            ).fetchone()
            blocked = bool(revoked_source)
        elif mode == "pause_all":
            blocked = db.execute("SELECT 1 FROM revoked LIMIT 1").fetchone() is not None
        elif mode == "follow_dependencies":
            blocked = db.execute(ANCESTORS, (event_id,)).fetchone() is not None
        else:
            raise ValueError(f"Unknown release policy: {mode}")

        if blocked:
            return "blocked"
        db.execute("INSERT INTO effects VALUES (?)", (event_id,))
        return "released"


def open_report(db, event_id):
    # This fixture represents a recipient whose normal access checks passed.
    # A reference carries no report data; the first content access is here.
    allowed = db.execute("""
        WITH RECURSIVE ancestry(id) AS (
            VALUES (?)
            UNION
            SELECT edges.parent FROM edges JOIN ancestry ON edges.child = ancestry.id
        )
        SELECT 1 FROM effects WHERE id = ? AND NOT EXISTS (
            SELECT 1 FROM ancestry JOIN revoked USING (id)
        )
    """, (event_id, event_id)).fetchone()
    return b"synthetic report contents" if allowed else None


def verify_reference_delivery():
    with open_fixture() as db:
        append(db, Event("source-version", "intake", 0))
        append(db, Event("clean-version", "intake", 0))
        append(db, Event("intermediate", "worker", 0, ("source-version",)))
        for event_id in ("early-read", "late-read"):
            append(db, Event(event_id, "reports", 0, ("intermediate", "clean-version")))
            assert release(db, "follow_dependencies", event_id, 0) == "released"
        append(db, Event("independent-report", "reports", 0, ("clean-version",)))
        assert release(db, "follow_dependencies", "independent-report", 0) == "released"

        copied_before_alert = open_report(db, "early-read")
        assert copied_before_alert
        revoke(db, "source-version")
        assert open_report(db, "early-read") is None
        assert open_report(db, "late-read") is None
        assert open_report(db, "independent-report")
        assert copied_before_alert == b"synthetic report contents"
        print("After sending references: 2/2 affected reports denied, 1/1 unrelated opens.")
        print("A copy received before the alert is still readable.")


def verify_mixed_reports():
    with open_fixture() as db:
        append(db, Event("shared-valid-version", "intake", 0))
        reports = []
        for version in range(32):
            source = f"v{version}"
            parent = f"prepared-{version}"
            append(db, Event(source, "intake", 0))
            append(db, Event(parent, "worker", 0, (source,)))
            for number in range(12):
                event_id = f"report-{version}-{number}"
                append(db, Event(event_id, "reports", 0, (parent, "shared-valid-version")))
                assert release(db, "follow_dependencies", event_id, 0) == "released"
                reports.append((version, event_id))

        blocked_versions = set(range(0, 32, 4))
        for version in blocked_versions:
            revoke(db, f"v{version}")
        counts = {True: 0, False: 0}
        for version, event_id in reports:
            denied = open_report(db, event_id) is None
            assert denied == (version in blocked_versions)
            counts[denied] += 1
        print(f"Mixed reports: {counts[True]} dependent denied, {counts[False]} unrelated opened.")


def run_case(mode, alert_at, complete_lineage=True):
    with open_fixture() as db:
        append(db, Event("suspect-change", "intake", 0))
        append(db, Event("valid-order", "intake", 0))
        append(db, Event("prepared", "worker", 0, ("suspect-change",)))
        parents = ("prepared", "valid-order") if complete_lineage else ("valid-order",)
        append(db, Event("dispatch-existing", "carrier", 60, parents))
        append(db, Event("dispatch-clean", "carrier", 60, ("valid-order",)))

        assert release(db, mode, "dispatch-existing", 59) == "waiting"
        if alert_at < 60:
            revoke(db, "suspect-change")
        release(db, mode, "dispatch-existing", 60)
        release(db, mode, "dispatch-clean", 60)
        if alert_at >= 60:
            revoke(db, "suspect-change")
        # A second pending effect is registered after the alert by a healthy worker.
        append(db, Event("dispatch-late", "carrier", 120, parents))
        release(db, mode, "dispatch-late", 120)
        release(db, mode, "dispatch-existing", 120)
        return {effect for (effect,) in db.execute("SELECT id FROM effects")}


def main():
    print("Release rule: flagged released / 2; independent released / 1 (alert at t=45)")
    expected = {
        "source_stop": (2, 1), "pause_all": (0, 0), "follow_dependencies": (0, 1),
    }
    for mode, counts in expected.items():
        released = run_case(mode, alert_at=45)
        clean = int("dispatch-clean" in released)
        actual = len(released) - clean, clean
        assert actual == counts
        print(f"{mode:22} {actual[0]}/2  {actual[1]}/1")

    delays = (0, 30, 59, 60, 90, 120)
    outcomes = [int("dispatch-existing" in run_case("follow_dependencies", instant))
                for instant in delays]
    assert outcomes == [0, 0, 0, 1, 1, 1]
    print(f"First flagged effect released at alert times {delays}: {outcomes}")
    missing_parent = run_case("follow_dependencies", 45, complete_lineage=False)
    assert missing_parent == {"dispatch-existing", "dispatch-late", "dispatch-clean"}
    print("With a missing dependency: 2/2 flagged effects released.")
    verify_reference_delivery()
    verify_mixed_reports()


if __name__ == "__main__":
    main()
