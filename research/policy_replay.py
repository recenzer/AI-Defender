"""Replay synthetic authorization events. No network, models, or target software."""

from collections import Counter
from dataclasses import dataclass
from itertools import product


@dataclass(frozen=True)
class Request:
    tenant: str = "acme"
    principal: str = "worker"
    session: str = "original"
    action: str = "export"
    authorized: bool = True
    fresh_approval: bool = False


@dataclass(frozen=True)
class Signal:
    tenant: str = "acme"
    principal: str = "worker"
    session: str = "original"
    verified: bool = True


class ReplayGateway:
    def __init__(self, mode: str):
        self.mode = mode
        self.holds = set()
        self.executed = []

    def key(self, event):
        identity = (event.tenant, event.principal)
        return (*identity, event.session) if self.mode == "session_hold" else identity

    def observe(self, signal: Signal):
        # A trusted ingress has already verified the event in this model.
        if signal.verified and self.mode in {"session_hold", "principal_hold"}:
            self.holds.add(self.key(signal))

    def dispatch(self, request: Request):
        if not request.authorized:
            return "DENIED"

        if request.action == "export" and not request.fresh_approval:
            if self.mode == "always_approve" or self.key(request) in self.holds:
                return "APPROVAL_REQUIRED"

        self.executed.append(request.action)
        return "EXECUTED"


def replay(mode, request, signal=None, arrives_at=0, dispatch_at=0):
    gateway = ReplayGateway(mode)
    if signal is not None and arrives_at < dispatch_at:
        gateway.observe(signal)
    # Ties are ordered conservatively: the request wins the race.
    decision = gateway.dispatch(request)
    if signal is not None and arrives_at >= dispatch_at:
        gateway.observe(signal)
    assert bool(gateway.executed) == (decision == "EXECUTED")
    return decision


def main():
    modes = ("static", "session_hold", "principal_hold", "always_approve")
    scenarios = {
        "no_base_permission": (Request(authorized=False), None),
        "same_session_with_signal": (Request(), Signal()),
        "new_session_same_principal": (Request(session="new"), Signal()),
        "new_principal": (Request(principal="other"), Signal()),
        "no_signal": (Request(), None),
        "unverified_signal": (Request(), Signal(verified=False)),
        "other_tenant": (Request(tenant="other"), Signal()),
        "ordinary_read_after_signal": (Request(action="read"), Signal()),
        "fresh_approval_after_signal": (Request(fresh_approval=True), Signal()),
    }
    results = {}
    print(f"{'Scenario (executed/total)':32}", *(f"{m:>17}" for m in modes))
    for label, (request, signal) in scenarios.items():
        executed = []
        for mode in modes:
            count = Counter(
                replay(mode, request, signal, arrival, dispatch)
                for arrival, dispatch in product(range(20), repeat=2)
            )
            results[label, mode] = count
            executed.append(f"{count['EXECUTED']}/{count.total()}")
        print(f"{label:32}", *(f"{value:>17}" for value in executed))

    for mode in modes:
        assert results["no_base_permission", mode]["DENIED"] == 400
        assert results["ordinary_read_after_signal", mode]["EXECUTED"] == 400
        assert results["fresh_approval_after_signal", mode]["EXECUTED"] == 400
    for label in ("unverified_signal", "other_tenant", "new_principal", "no_signal"):
        assert results[label, "principal_hold"]["APPROVAL_REQUIRED"] == 0
    assert results["new_session_same_principal", "session_hold"]["APPROVAL_REQUIRED"] == 0
    assert results["new_session_same_principal", "principal_hold"]["APPROVAL_REQUIRED"] == 190
    assert results["no_signal", "always_approve"]["APPROVAL_REQUIRED"] == 400

    print("\nTiming sweep: verified signal for the same principal, before the next export")
    print("Delay (ms)  Paused / 7 synthetic dispatch times")
    decision_times = (0, 10, 25, 50, 100, 250, 500)
    for arrival in (0, 25, 100, 303, 500):
        paused = sum(
            replay("principal_hold", Request(), Signal(), arrival, dispatch)
            == "APPROVAL_REQUIRED"
            for dispatch in decision_times
        )
        print(f"{arrival:10}  {paused}/{len(decision_times)}")


if __name__ == "__main__":
    main()
