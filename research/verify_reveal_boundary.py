"""Check a disclosure invariant and its assumptions using synthetic records only."""

from collections import deque
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from reveal_budget_replay import LIMIT, assigned_reveal, open_db, public_reveal, setup


@dataclass(frozen=True)
class State:
    reserved: frozenset = frozenset()
    delivered: frozenset = frozenset()


def successors(state, cards, limit):
    for card in cards:
        if card not in state.reserved and len(state.reserved) < limit:
            yield State(state.reserved | {card}, state.delivered)
        if card in state.reserved:
            yield State(state.reserved, state.delivered | {card})
    # A retry, an aborted reservation, or restarting with the same durable state
    # does not change the abstract state. A delivery may be delayed indefinitely.
    yield state


def verify_model():
    limits = range(5)
    total = 0
    for limit in limits:
        start = State()
        queue = deque([start])
        reached = {start}
        while queue:
            state = queue.popleft()
            assert state.delivered <= state.reserved
            assert len(state.reserved) <= limit
            for next_state in successors(state, range(4), limit):
                if next_state not in reached:
                    reached.add(next_state)
                    queue.append(next_state)
        assert max(len(state.delivered) for state in reached) == limit
        total += len(reached)
    print(f"Finite model: {total} reachable states; no invariant violations.")


def reveal(path, cards, account="simulated-web-account", dataset="demo"):
    return {
        value for card in cards
        if (value := public_reveal(path, dataset, account, card, "shared")) is not None
    }


def copy_db(source, destination):
    with open_db(source) as source_db, open_db(destination) as destination_db:
        source_db.backup(destination_db)


def base_and_recovery(root):
    live = root / "live.db"
    stale = root / "stale.db"
    restored = root / "restored.db"
    setup(live)
    copy_db(live, stale)

    original = reveal(live, range(LIMIT))
    assert len(original) == LIMIT
    assert reveal(live, range(LIMIT, 2 * LIMIT), "second-account") == set()
    assert reveal(live, range(LIMIT), "second-account") == original

    copy_db(stale, restored)
    after_restore = reveal(restored, range(LIMIT, 2 * LIMIT))
    assert len(original | after_restore) == 2 * LIMIT

    isolated_ledger = root / "second-ledger.db"
    setup(isolated_ledger)
    peer = reveal(isolated_ledger, range(2 * LIMIT, 3 * LIMIT))
    assert len(original | peer) == 2 * LIMIT

    other_dataset = reveal(live, range(LIMIT), dataset="other")
    assert len(original | other_dataset) == 2 * LIMIT

    # Simulate a fixture where a full copy was intentionally made available
    # outside the public interface; this is a configuration check, not an exploit.
    with open_db(live) as db:
        local_copy = {value for (value,) in db.execute(
            "SELECT payload FROM cards WHERE dataset = 'demo'"
        )}
    assert len(local_copy) == 100

    staff = {assigned_reveal(live, "demo", "reviewer", card) for card in range(60, 100)}
    assert None not in staff
    assert len(original | staff) == LIMIT + 40

    with open_db(live) as db, db:
        db.execute("UPDATE cards SET payload = payload || '-new' WHERE dataset = 'demo'")
    changed = reveal(live, range(LIMIT))
    assert len(original | changed) == 2 * LIMIT

    return (
        ("Same dataset and ledger, new account and connections", len(original)),
        ("Restore from a snapshot with an older ledger", len(original | after_restore)),
        ("Second gate with its own ledger for the same dataset", len(original | peer)),
        ("Access to a second dataset with a separate cap", len(original | other_dataset)),
        ("Full copy outside the gate", len(local_copy)),
        ("Access already granted to the separate staff interface", len(original | staff)),
        ("New values under the same record IDs", len(original | changed)),
    )


def main():
    verify_model()
    with TemporaryDirectory(prefix="ai-defender-boundary-") as temp_dir:
        outcomes = base_and_recovery(Path(temp_dir))
    print(f"SQLite fixture: configured limit = {LIMIT}")
    for label, count in outcomes:
        print(f"{count:3} distinct fixture values: {label}")


if __name__ == "__main__":
    main()
