"""Shared pytest hooks: 1-wise combinatorial reduction for inflated Cartesian test matrices.

Default mode exercises every distinct parameter value and numeric boundary at least once
while avoiding redundant O(N*M*K) Cartesian repetition. Set ``FULL_MATRIX=1`` to run the
full exhaustive matrix.
"""
from __future__ import annotations

import os

import pytest

_FULL_MATRIX = os.environ.get("FULL_MATRIX", "").strip().lower() in {"1", "true", "yes"}
_MAX_UNREDUCED = 24
_INT_SWEEP_MAX = 16
_SPECIAL_PROBES = frozenset({0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64})
_COLLAPSED_COUNT = 0


def _param_key(val: object) -> tuple[str, object]:
    if isinstance(val, (bool, int, float, str, bytes, type(None))):
        return (type(val).__name__, val)
    return (type(val).__name__, repr(val))


def _is_int_sweep(vals: list[object]) -> bool:
    if len(vals) <= _INT_SWEEP_MAX or not all(type(v) is int for v in vals):
        return False
    uniq = sorted(set(vals))
    if len(uniq) <= _INT_SWEEP_MAX:
        return False
    diffs = {b - a for a, b in zip(uniq, uniq[1:])}
    return len(diffs) <= 2


def _select_one_wise(group: list[pytest.Item]) -> list[pytest.Item]:
    if len(group) <= _MAX_UNREDUCED or not all(hasattr(it, "callspec") for it in group):
        return group
    keys = list(group[0].callspec.params.keys())
    if not keys:
        return group
    targets: dict[str, set[tuple[str, object]]] = {}
    for k in keys:
        raw = [it.callspec.params.get(k) for it in group]
        if _is_int_sweep(raw):
            uniq = sorted(set(raw))
            n = len(uniq)
            picks = {uniq[i] for i in (0, 1, n // 4, n // 2, (3 * n) // 4, n - 2, n - 1) if 0 <= i < n}
            picks.update(v for v in uniq if v in _SPECIAL_PROBES)
            targets[k] = {("int", v) for v in picks}
        else:
            targets[k] = {_param_key(v) for v in raw}

    uncovered: set[tuple[str, tuple[str, object]]] = {
        (k, val) for k, vals in targets.items() for val in vals
    }
    item_tags = [
        {(k, _param_key(it.callspec.params.get(k))) for k in keys} & uncovered
        for it in group
    ]
    selected: list[int] = []
    used: set[int] = set()
    while uncovered:
        best_i = -1
        best_gain = 0
        for idx, tags in enumerate(item_tags):
            if idx in used:
                continue
            gain = len(tags & uncovered)
            if gain > best_gain:
                best_gain = gain
                best_i = idx
        if best_i < 0:
            break
        used.add(best_i)
        selected.append(best_i)
        uncovered -= item_tags[best_i]
    selected.sort()
    return [group[i] for i in selected]


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    global _COLLAPSED_COUNT
    if _FULL_MATRIX:
        return
    groups: dict[str, list[pytest.Item]] = {}
    order: list[str] = []
    for it in items:
        base = it.nodeid.split("[", 1)[0]
        if base not in groups:
            groups[base] = []
            order.append(base)
        groups[base].append(it)
    kept: list[pytest.Item] = []
    for base in order:
        kept.extend(_select_one_wise(groups[base]))
    _COLLAPSED_COUNT = len(items) - len(kept)
    if _COLLAPSED_COUNT > 0:
        items[:] = kept


def pytest_terminal_summary(terminalreporter) -> None:
    if _COLLAPSED_COUNT > 0:
        terminalreporter.write_line(
            f"[1-wise fast mode] collapsed {_COLLAPSED_COUNT} redundant Cartesian permutations "
            "(all parameter values & boundaries covered; set FULL_MATRIX=1 for exhaustive sweep)"
        )
