"""automation/execution_history.py — read helpers over the ledger history."""
from __future__ import annotations


def history_for(state: dict, key: str) -> list:
    """Return the recorded execution history (oldest first) for a ledger key."""
    return list(state.get("entries", {}).get(key, {}).get("history", []))


def worst_exit_code(outcomes: list) -> int:
    """Worst exit code across runs. Order of severity: 2 (config) > 1 > 0.

    2 (authorization/config failure) ranks worst, then 1 (findings), then 0.
    """
    rank = {2: 2, 1: 1, 0: 0}
    worst = 0
    worst_rank = -1
    for code in outcomes:
        r = rank.get(int(code), 1)
        if r > worst_rank:
            worst_rank, worst = r, int(code)
    return worst
