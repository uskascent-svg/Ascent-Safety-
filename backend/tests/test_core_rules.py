import json

import pytest

from app.detection.core_rules import (
    MAX_RULES,
    Rule,
    evaluate_catalog,
    evaluate_rule,
    load_catalog,
    load_rules,
    normalize_event,
)


def production_rule(**overrides):
    row = {
        "id": "AS-CORE-0001",
        "title": "Repeated failed authentication",
        "source": "auth",
        "severity": "high",
        "confidence": 0.8,
        "conditions": [
            {"field": "event.action", "op": "eq", "value": "login_failed"},
            {"field": "event.count", "op": "gte", "value": 5},
        ],
        "mitre_techniques": ["T1110"],
        "owner": "ascent-detection",
        "reviewed_by": "independent-reviewer",
        "last_tested": "2026-10-20",
        "playbook": "Investigate authentication burst and verify account owner.",
        "evaluation": {
            "positive_samples": 100,
            "benign_negative_samples": 1000,
            "precision": 0.98,
            "recall": 0.95,
            "false_positive_rate": 0.01,
        },
        "lifecycle": "production",
        "enabled": True,
    }
    row.update(overrides)
    return Rule.from_dict(row)


def test_normalizer_maps_ecs_timestamp_without_inventing_values():
    result = normalize_event({"@timestamp": "2026-10-20T10:00:00Z", "source": "auth"})
    assert result["timestamp"] == "2026-10-20T10:00:00Z"
    assert result["event"] == {}
    assert "host" not in result


def test_rule_matches_expected_event():
    hit = evaluate_rule(
        production_rule(),
        {"source": "auth", "event": {"action": "login_failed", "count": 7}},
    )
    assert hit is not None
    assert hit["rule_id"] == "AS-CORE-0001"
    assert hit["mitre_techniques"] == ["T1110"]


def test_rule_does_not_match_other_source_or_low_count():
    rule = production_rule()
    assert (
        evaluate_rule(
            rule, {"source": "web", "event": {"action": "login_failed", "count": 8}}
        )
        is None
    )
    assert (
        evaluate_rule(
            rule, {"source": "auth", "event": {"action": "login_failed", "count": 2}}
        )
        is None
    )


def test_draft_rules_never_fire():
    row = {
        "id": "AS-CORE-0002", "title": "Draft", "source": "*", "severity": "low",
        "confidence": 0.5, "conditions": [{"field": "event.action", "op": "eq", "value": "x"}],
    }
    assert evaluate_rule(Rule.from_dict(row), {"event": {"action": "x"}}) is None


def test_enabled_non_production_rule_is_rejected():
    with pytest.raises(ValueError, match="only production"):
        production_rule(lifecycle="draft", enabled=True)


def test_unknown_operator_is_rejected():
    row = {
        "id": "AS-CORE-0003", "title": "Bad", "source": "*", "severity": "low",
        "confidence": 0.5, "conditions": [{"field": "event.action", "op": "regex", "value": "x"}],
    }
    with pytest.raises(ValueError, match="unsupported operator"):
        Rule.from_dict(row)


def test_duplicate_rule_ids_are_rejected():
    row = {
        "id": "AS-CORE-0004", "title": "Test", "source": "*", "severity": "low",
        "confidence": 0.5, "conditions": [{"field": "event.action", "op": "eq", "value": "x"}],
    }
    with pytest.raises(ValueError, match="duplicate rule id"):
        load_rules([row, row])


def test_missing_fields_fail_closed():
    with pytest.raises(ValueError, match="missing required"):
        Rule.from_dict({"id": "broken"})


def test_missing_event_fields_do_not_match():
    rule = production_rule()
    assert evaluate_rule(rule, {"source": "auth", "event": {}}) is None



def test_catalog_evaluates_ten_thousand_rules_with_source_filtering():
    rows = [
        {
            "id": f"AS-SCALE-{i:05d}",
            "title": f"Rule candidate {i}",
            "source": "auth" if i == 0 else "dns",
            "severity": "high",
            "confidence": 0.8,
            "conditions": [
                {"field": "event.action", "op": "eq", "value": "login_failed"}
            ],
            "mitre_techniques": ["T1110"] if i == 0 else [],
            "reviewed_by": "independent-reviewer" if i == 0 else None,
            "last_tested": "2026-10-20" if i == 0 else None,
            "playbook": "Investigate authentication burst." if i == 0 else None,
            "evaluation": {
                "positive_samples": 100, "benign_negative_samples": 1000,
                "precision": 0.98, "recall": 0.95, "false_positive_rate": 0.01,
            } if i == 0 else None,
            "lifecycle": "production" if i == 0 else "draft",
            "enabled": i == 0,
        }
        for i in range(MAX_RULES)
    ]

    catalog = load_rules(rows)
    matches = evaluate_catalog(
        catalog, {"source": "auth", "event": {"action": "login_failed"}}
    )

    assert len(catalog) == MAX_RULES
    assert [match["rule_id"] for match in matches] == ["AS-SCALE-00000"]


def test_catalog_rejects_more_than_ten_thousand_rules():
    row = {
        "id": "AS-SCALE-00000",
        "title": "Rule candidate",
        "source": "auth",
        "severity": "low",
        "confidence": 0.5,
        "conditions": [{"field": "event.action", "op": "eq", "value": "test"}],
    }
    with pytest.raises(ValueError, match="10000-rule limit"):
        load_rules([row] * (MAX_RULES + 1))



def test_catalog_metadata_count_must_match_actual_rules(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps({"schema_version": 1, "count": 2, "rules": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="count mismatch"):
        load_catalog(catalog_path)


def test_catalog_metadata_count_must_be_integer_not_boolean(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps({"schema_version": 1, "count": True, "rules": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="count must be an integer"):
        load_catalog(catalog_path)


def test_catalog_rules_field_must_be_a_list(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps({"schema_version": 1, "count": 0, "rules": {}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="rules must be a list"):
        load_catalog(catalog_path)


def test_production_rule_requires_independent_review_and_evaluation():
    with pytest.raises(ValueError, match="distinct human reviewer"):
        production_rule(reviewed_by=None)
    with pytest.raises(ValueError, match="evaluation report"):
        production_rule(evaluation=None)
    with pytest.raises(ValueError, match="valid false_positive_rate"):
        production_rule(evaluation={
            "positive_samples": 20, "benign_negative_samples": 100,
            "precision": 0.9, "recall": 0.8, "false_positive_rate": 1.2,
        })
