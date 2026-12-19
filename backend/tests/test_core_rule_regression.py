import json
from dataclasses import replace
from pathlib import Path

from app.detection.core_rules import evaluate_rule, load_catalog


def test_windows_candidate_positive_and_benign_negative_regressions():
    fixture_path = Path(__file__).parent / "fixtures" / "core_rule_regression.json"
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
    catalog = load_catalog()

    assert fixtures["notice"].startswith("Synthetic regression fixtures")
    for case in fixtures["cases"]:
        draft = catalog[case["rule_id"]]
        # Exercise candidate logic without changing the production catalog lifecycle.
        test_rule = replace(
            draft,
            lifecycle="production",
            enabled=True,
            reviewed_by="synthetic-test-reviewer",
            last_tested="2026-10-20",
            playbook="Synthetic regression-only test playbook.",
            evaluation={
                "positive_samples": 1,
                "benign_negative_samples": 1,
                "precision": 1.0,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
        )
        match = evaluate_rule(test_rule, case["event"])
        assert (match is not None) is case["expected_match"], case["rule_id"]


def test_all_core_catalog_entries_remain_disabled_until_review():
    catalog = load_catalog()
    assert len(catalog) == 303
    assert not [rule.id for rule in catalog.values() if rule.enabled]
    assert all(rule.lifecycle != "production" for rule in catalog.values())
