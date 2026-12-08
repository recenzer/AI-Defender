"""Measure a shared limit on distinct synthetic records, using local SQLite only."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


LIMIT = 10
RECORDS = 100


def open_db(path):
    return closing(sqlite3.connect(path, timeout=10))


def setup(path):
    with open_db(path) as db, db:
        db.executescript("""
            CREATE TABLE cards (
                dataset TEXT, card INTEGER, payload TEXT NOT NULL,
                PRIMARY KEY (dataset, card)
            );
            CREATE TABLE disclosures (
                dataset TEXT, bucket TEXT, card INTEGER,
                PRIMARY KEY (dataset, bucket, card)
            );
            CREATE TABLE request_counts (dataset TEXT PRIMARY KEY, used INTEGER NOT NULL);
            CREATE TABLE assignments (
                dataset TEXT, reviewer TEXT, card INTEGER,
                PRIMARY KEY (dataset, reviewer, card)
            );
        """)
        db.executemany(
            "INSERT INTO cards VALUES (?, ?, ?)",
            ((dataset, card, f"fixture-{dataset}-{card}")
             for dataset in ("demo", "other") for card in range(RECORDS)),
        )
        db.executemany(
            "INSERT INTO assignments VALUES ('demo', 'reviewer', ?)",
            ((card,) for card in range(60, RECORDS)),
        )


def public_reveal(path, dataset, account, card, mode):
    """The caller's dataset and account are assumed to come from base authorization."""
    with open_db(path) as db, db:
        db.execute("BEGIN IMMEDIATE")
        value = db.execute(
            "SELECT payload FROM cards WHERE dataset = ? AND card = ?", (dataset, card)
        ).fetchone()
        if value is None or mode == "assignment_only":
            return None

        if mode == "shared_requests":
            granted = db.execute(
                """INSERT INTO request_counts VALUES (?, 1)
                   ON CONFLICT(dataset) DO UPDATE SET used = used + 1 WHERE used < ?""",
                (dataset, LIMIT),
            ).rowcount == 1
        else:
            bucket = "dataset" if mode == "shared" else f"account:{account}"
            granted = reserve_card(db, dataset, bucket, card)
        if not granted:
            return None

    # The transaction must commit before its payload can leave the vault.
    return value[0]


def reserve_card(db, dataset, bucket, card):
    key = (dataset, bucket, card)
    if db.execute(
        "SELECT 1 FROM disclosures WHERE dataset = ? AND bucket = ? AND card = ?", key
    ).fetchone():
        return True
    used = db.execute(
        "SELECT COUNT(*) FROM disclosures WHERE dataset = ? AND bucket = ?",
        (dataset, bucket),
    ).fetchone()[0]
    if used >= LIMIT:
        return False
    db.execute("INSERT INTO disclosures VALUES (?, ?, ?)", key)
    return True


def assigned_reveal(path, dataset, reviewer, card):
    """Stand-in for a separate, authenticated staff UI with preapproved assignments."""
    with open_db(path) as db:
        value = db.execute(
            """SELECT cards.payload FROM cards JOIN assignments USING (dataset, card)
               WHERE dataset = ? AND reviewer = ? AND card = ?""",
            (dataset, reviewer, card),
        ).fetchone()
    return value[0] if value else None


def scenario(root, mode):
    path = root / f"{mode}.db"
    setup(path)

    # Ordinary activity: three distinct exceptions, each revisited repeatedly.
    ordinary = [public_reveal(path, "demo", "helpdesk", card % 3, mode) for card in range(60)]

    # Saturation workload: 100 distinct requests across 20 simulated accounts.
    def request(card):
        return public_reveal(path, "demo", card % 20, card, mode)

    with ThreadPoolExecutor(max_workers=8) as pool:
        returned = set(pool.map(request, range(RECORDS)))
    returned.discard(None)

    # Fresh connections keep the same record of previous disclosures.
    after_saturation = [
        public_reveal(path, "demo", "new-account", card, mode) for card in range(RECORDS)
    ]
    exposed = returned | {value for value in ordinary + after_saturation if value is not None}
    if mode == "shared":
        missing = next(card for card in range(RECORDS) if f"fixture-demo-{card}" not in exposed)
        assert public_reveal(path, "demo", "helpdesk", missing, mode) is None
    assignments = sum(assigned_reveal(path, "demo", "reviewer", card) is not None
                      for card in range(60, RECORDS))
    assert assigned_reveal(path, "demo", "reviewer", 59) is None
    assert assigned_reveal(path, "other", "reviewer", 60) is None
    assert assigned_reveal(path, "demo", "unassigned-employee", 60) is None
    assert public_reveal(path, "other", "new-account", 0, mode) == (
        None if mode == "assignment_only" else "fixture-other-0"
    )

    return sum(value is not None for value in ordinary), len(exposed), assignments


def main():
    with TemporaryDirectory(prefix="ai-defender-reveal-") as temp_dir:
        root = Path(temp_dir)
        results = {
            mode: scenario(root, mode)
            for mode in ("per_account", "shared_requests", "shared", "assignment_only")
        }

    assert results == {
        "per_account": (60, 100, 40),
        "shared_requests": (10, 3, 40),
        "shared": (60, 10, 40),
        "assignment_only": (0, 0, 40),
    }
    print("Mode             Ordinary exceptions    Distinct public records    Assigned jobs")
    for mode, (ordinary, distinct, assigned) in results.items():
        print(f"{mode:16} {ordinary:3}/60 {distinct:24}/100 {assigned:22}/40")


if __name__ == "__main__":
    main()
