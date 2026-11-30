"""Rates, confidence intervals and the statistical tests used by scripts/evaluate.py."""

from __future__ import annotations

import math
import random
from typing import Iterable


def confusion(y_true: Iterable[int], y_pred: Iterable[int]) -> dict[str, int]:
    tp = fp = tn = fn = 0
    for t, p in zip(y_true, y_pred, strict=True):
        if t == 1 and p == 1:
            tp += 1
        elif t == 0 and p == 1:
            fp += 1
        elif t == 0 and p == 0:
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": tp + fp + tn + fn}


def rates(c: dict[str, int]) -> dict[str, float | None]:
    """Ratios with a zero denominator are undefined and returned as None (N/A),
    never as 0: e.g. precision when a stage flags nothing."""
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = None if prec is None or rec is None else (2 * prec * rec / (prec + rec) if (prec + rec) else 0.0)
    return {
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "fn_rate": None if rec is None else 1.0 - rec,
        "identified_pct": None if rec is None else rec * 100.0,
    }


def wilson_ci(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    phat = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    centre = phat + z2 / (2 * n)
    adj = z * math.sqrt((phat * (1 - phat) + z2 / (4 * n)) / n)
    lo = (centre - adj) / denom
    hi = (centre + adj) / denom
    return (max(0.0, lo), min(1.0, hi))


def mcnemar(b: int, c: int) -> dict[str, float]:
    """McNemar exact (binomial) two-sided p on discordant pairs b, c."""
    n = b + c
    if n == 0:
        return {"b": float(b), "c": float(c), "p_two_sided": 1.0}
    k = min(b, c)
    # P(X <= k) + P(X >= n-k) for X ~ Binom(n, 0.5)
    p_tail = 0.0
    for i in range(0, k + 1):
        p_tail += math.comb(n, i)
    p = min(1.0, 2.0 * p_tail / (2**n))
    return {"b": float(b), "c": float(c), "p_two_sided": p}


def paired_diff_ci(b: int, c: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    """Difference in recall of two stages on the same n modules, (b - c) / n, with a
    Wald 95% CI for paired proportions (b, c = discordant counts)."""
    if n == 0:
        return (float("nan"), float("nan"), float("nan"))
    d = (b - c) / n
    se = math.sqrt(max(0.0, (b + c) - (b - c) ** 2 / n)) / n
    return (d, d - z * se, d + z * se)


def chi2_sf(x: float, df: int) -> float:
    """Upper tail of the chi-square distribution, exact closed form for any positive integer df."""
    if df <= 0:
        raise ValueError("chi2_sf: df must be a positive integer")
    x = max(x, 0.0)
    if df % 2:  # odd df: erfc term plus a finite series (df = 1 leaves only the erfc term)
        term = math.sqrt(2 * x / math.pi) * math.exp(-x / 2)
        total = math.erfc(math.sqrt(x / 2))
        for j in range(1, (df - 1) // 2 + 1):
            total += term
            term *= x / (2 * j + 1)
        return min(1.0, total)
    term = total = 1.0
    for i in range(1, df // 2):
        term *= (x / 2) / i
        total += term
    return min(1.0, math.exp(-x / 2) * total)


def cochran_q(table: list[list[int]]) -> dict[str, float]:
    """Cochran's Q: do k stages flag the same modules at different rates?
    table: one row per module, one 0/1 column per stage."""
    k = len(table[0])
    cols = [sum(r[j] for r in table) for j in range(k)]
    rows = [sum(r) for r in table]
    total = sum(rows)
    denom = k * total - sum(r * r for r in rows)
    q = 0.0 if denom == 0 else (k - 1) * (k * sum(c * c for c in cols) - total * total) / denom
    return {"q": q, "df": k - 1, "p_two_sided": chi2_sf(q, k - 1) if denom else 1.0}


def holm_bonferroni(
    tests: list[dict], alpha: float = 0.05
) -> list[dict]:
    """Holm–Bonferroni step-down on pre-registered tests (α default 0.05).

    Each input dict must include ``p_two_sided``. Returns the same dicts
    annotated with holm_rank, holm_threshold, holm_adjusted_p, and
    holm_reject_alpha_0_05. Adjusted p uses the standard cumulative max of
    (m−j+1)·p_(j), capped at 1.
    """
    m = len(tests)
    if m == 0:
        return []
    order = sorted(range(m), key=lambda i: float(tests[i]["p_two_sided"]))
    out: list[dict | None] = [None] * m
    adj_run = 0.0
    still_rejecting = True
    for rank0, idx in enumerate(order):
        j = rank0 + 1
        raw = float(tests[idx]["p_two_sided"])
        thresh = alpha / (m - j + 1)
        adj = min(1.0, (m - j + 1) * raw)
        adj_run = max(adj_run, adj)
        reject = still_rejecting and raw <= thresh
        if not reject:
            still_rejecting = False
        out[idx] = {
            **tests[idx],
            "holm_rank": j,
            "holm_threshold": thresh,
            "holm_adjusted_p": adj_run,
            "holm_reject_alpha_0_05": reject,
        }
    return [r for r in out if r is not None]  # type: ignore[misc]


def friedman(blocks: list[list[float]]) -> dict[str, float]:
    """Friedman test with tie correction (Conover): do k matched treatments differ?
    blocks: one row per block (here a pattern), one value per treatment (here a tier).
    Effect size: Kendall's W."""
    n, k = len(blocks), len(blocks[0])
    sums = [0.0] * k
    a = 0.0
    for row in blocks:
        order = sorted(range(k), key=lambda j: row[j])
        ranks = [0.0] * k
        i = 0
        while i < k:  # average ranks over ties
            j = i
            while j + 1 < k and row[order[j + 1]] == row[order[i]]:
                j += 1
            for m in range(i, j + 1):
                ranks[order[m]] = (i + j) / 2 + 1
            i = j + 1
        sums = [s + r for s, r in zip(sums, ranks)]
        a += sum(r * r for r in ranks)
    c = n * k * (k + 1) ** 2 / 4
    q = 0.0 if a == c else (k - 1) * sum((s - n * (k + 1) / 2) ** 2 for s in sums) / (a - c)
    return {"friedman_q": q, "df": k - 1, "p_two_sided": chi2_sf(q, k - 1) if a != c else 1.0,
            "kendalls_w": q / (n * (k - 1)), "n_blocks": n}


def cluster_bootstrap_ci(clusters: list[tuple[float, float]], b: int = 100000, seed: int = 20261011) -> tuple:
    """Percentile 95% CI of sum(x)/sum(n), resampling whole clusters (patterns) with replacement.
    clusters: (x, n) per cluster, e.g. (hits, insecure modules) or (b - c, insecure modules)."""
    if not clusters:
        return (None, None)
    rng = random.Random(seed)
    stats = []
    for _ in range(b):
        draw = rng.choices(clusters, k=len(clusters))
        tot = sum(n for _, n in draw)
        if tot:
            stats.append(sum(x for x, _ in draw) / tot)
    stats.sort()
    return (stats[int(0.025 * len(stats))], stats[min(len(stats) - 1, int(0.975 * len(stats)))])
