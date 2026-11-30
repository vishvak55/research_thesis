"""Scoring invariants."""

from src.metrics import (
    chi2_sf, cluster_bootstrap_ci, cochran_q, confusion, friedman, holm_bonferroni, mcnemar, paired_diff_ci, rates, wilson_ci,
)


def test_perfect_detection():
    c = confusion([1, 1, 0, 0], [1, 1, 0, 0])
    r = rates(c)
    assert c["tp"] == 2 and c["tn"] == 2
    assert r["precision"] == 1
    assert r["recall"] == 1
    assert r["f1"] == 1
    assert r["fn_rate"] == 0


def test_all_missed():
    c = confusion([1, 1, 0], [0, 0, 0])
    r = rates(c)
    assert r["recall"] == 0
    assert r["fn_rate"] == 1
    assert r["precision"] is None  # nothing flagged: undefined, reported as N/A


def test_wilson_bounds():
    lo, hi = wilson_ci(9, 10)
    assert 0 <= lo <= 0.9 <= hi <= 1


def test_mcnemar_symmetric():
    s = mcnemar(5, 5)
    assert s["p_two_sided"] > 0.5


def test_holm_rejects_only_smallest_when_others_above():
    tests = [
        {"pair": "a", "p_two_sided": 1e-9},
        {"pair": "b", "p_two_sided": 0.053},
        {"pair": "c", "p_two_sided": 0.058},
        {"pair": "d", "p_two_sided": 0.23},
    ]
    out = holm_bonferroni(tests, alpha=0.05)
    by_pair = {r["pair"]: r for r in out}
    assert by_pair["a"]["holm_reject_alpha_0_05"] is True
    assert by_pair["b"]["holm_reject_alpha_0_05"] is False
    assert by_pair["c"]["holm_reject_alpha_0_05"] is False
    assert by_pair["d"]["holm_reject_alpha_0_05"] is False
    assert by_pair["a"]["holm_rank"] == 1


def test_tool_error_kept_in_denominator_and_counted():
    from scripts.evaluate import score

    rows = [
        {"module_id": "a", "category": "c", "label": "insecure", "pattern_id": "p", "sibling_id": "s"},
        {"module_id": "b", "category": "c", "label": "insecure", "pattern_id": "p", "sibling_id": "s"},
        {"module_id": "s", "category": "c", "label": "secure", "pattern_id": "p", "sibling_id": "s"},
    ]
    preds = {"x": {"a": 1, "b": 0, "s": 0}}
    errors = {"x": {"a": False, "b": True, "s": False}}
    evidence = {"x": {"a": {"r1"}, "b": set(), "s": {"r1"}}}
    row = score(rows, preds, errors, evidence, "x")
    assert row["n"] == 3  # nothing dropped
    assert row["recall"] == 0.5  # error counted as a miss
    assert row["n_error"] == 1 and row["n_error_insecure"] == 1
    assert row["recall_excluding_errors"] == 1.0
    assert row["separating_tp"] == 0  # the hit's only evidence is also raised on the secure sibling


def test_omnibus_and_tier_tests():
    assert abs(chi2_sf(5.991, 2) - 0.05) < 1e-3 and abs(chi2_sf(3.841, 1) - 0.05) < 1e-3
    assert abs(chi2_sf(7.815, 3) - 0.05) < 1e-3 and abs(chi2_sf(11.070, 5) - 0.05) < 1e-3  # odd df (Cochran Q, 4 stages)
    assert cochran_q([[1, 1, 1], [0, 0, 0]])["q"] == 0.0  # stages agree on every module
    # Q equals the McNemar chi-square (b - c)^2 / (b + c) when there are two stages
    assert abs(cochran_q([[1, 0]] * 9 + [[0, 1]] * 3 + [[1, 1]] * 5)["q"] - 36 / 12) < 1e-9
    # Friedman: identical ranks in every block give W = 1; tied values give Q = 0 (checked against scipy 1.17.1)
    assert friedman([[0, 0.5, 1]] * 2)["friedman_q"] == 4.0 and friedman([[0, 0.5, 1]] * 2)["kendalls_w"] == 1.0
    assert friedman([[1, 1, 1]] * 5)["p_two_sided"] == 1.0
    assert abs(friedman([[0, 0.5, 1], [0.5, 0.5, 0], [1, 0, 0], [0, 1, 1]])["friedman_q"] - 2 / 13) < 1e-9
    lo, hi = cluster_bootstrap_ci([(1, 2), (2, 2), (0, 2)] * 10)
    assert lo < 0.5 < hi
    diff, lo, hi = paired_diff_ci(9, 3, 17)
    assert abs(diff - 6 / 17) < 1e-12 and lo < diff < hi


def test_coverage_and_pattern_sign_test():
    from scripts.evaluate import OMNIBUS, coverage, paired_mcnemar

    rows = [{"module_id": f"{p}{i}", "label": "insecure", "pattern_id": p, "tier": "obvious", "category": "c"}
            for p in "ab" for i in range(2)] + [{"module_id": "s", "label": "secure", "pattern_id": "a", "tier": "obvious", "category": "c"}]
    preds = {s: {r["module_id"]: 0 for r in rows} for s in OMNIBUS}
    preds["checkov"].update({"a0": 1, "a1": 1, "s": 1})
    cov = {(c["row"], c["stages"]): c for c in coverage(rows, preds)}
    assert cov[("missed_by_all", "all")]["insecure_flagged"] == 2  # pattern b caught by no stage
    assert cov[("caught_only_by", "checkov")]["insecure_flagged"] == 2
    assert cov[("combination", "checkov")]["precision"] == 2 / 3
    assert ("pattern_missed_by_all", "b") in cov
    m = paired_mcnemar(rows, preds, "checkov", "opa")
    assert (m["patterns_a_higher"], m["patterns_b_higher"]) == (1, 0)  # pattern b ties: not counted


def test_indirect_follow_counts_only_patterns_with_a_literal_hit():
    from scripts.evaluate import OMNIBUS, indirect_follow

    rows = [{"module_id": f"{p}-{v}", "pattern_id": p, "variant_id": v}
            for p in "ab" for v in ("o01", "o02", "n01", "n02")]
    preds = {s: {r["module_id"]: 0 for r in rows} for s in OMNIBUS}
    preds["tfsec"].update({"a-o02": 1, "a-n02": 1, "b-n01": 1})  # b has no literal hit: not counted
    out = {(r["stage"], r["form"]): r for r in indirect_follow(rows, preds)}
    assert out[("tfsec", "n02")]["literal_flagged"] == 1 and out[("tfsec", "n02")]["indirect_also_flagged"] == 1
    assert out[("tfsec", "n01")]["indirect_also_flagged"] == 0
    assert out[("opa", "n01")]["share_followed"] is None


def test_precision_interval_and_na_when_nothing_flagged():
    from scripts.evaluate import score

    rows = [
        {"module_id": "a", "category": "c", "label": "insecure", "pattern_id": "p", "sibling_id": "s"},
        {"module_id": "s", "category": "c", "label": "secure", "pattern_id": "p", "sibling_id": "s"},
    ]
    errors = {"x": {"a": False, "s": False}}
    evidence = {"x": {"a": {"r1"}, "s": set()}}
    row = score(rows, {"x": {"a": 1, "s": 0}}, errors, evidence, "x")
    assert row["precision"] == 1.0
    assert (row["precision_ci95_lo"], row["precision_ci95_hi"]) == wilson_ci(1, 1)  # tp=1, tp+fp=1
    none = score(rows, {"x": {"a": 0, "s": 0}}, errors, evidence, "x")
    assert none["precision_ci95_lo"] is None and none["precision_ci95_hi"] is None


def test_friedman_across_stages_on_pattern_blocks():
    from src.metrics import friedman
    blocks = [[0.0, 1.0, 0.5, 1.0]] * 10  # four treatments, same ranking in every block
    r = friedman(blocks)
    assert r["df"] == 3 and r["p_two_sided"] < 0.001
    assert abs(r["kendalls_w"] - 1.0) < 1e-9
