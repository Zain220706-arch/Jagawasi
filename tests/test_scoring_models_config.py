import pytest
from dataclasses import fields, is_dataclass

from jagawasi.scoring import grade, score_findings, WEIGHTS, ORDER
from jagawasi.models import Result
from jagawasi.config import USER_AGENT
from jagawasi import __version__


@pytest.mark.parametrize("score,expected", [
    (100, "A"), (99, "A"), (90, "A"),
    (89, "B"), (80, "B"), (79, "C"),
    (70, "C"), (69, "D"), (60, "D"),
    (59, "F"), (0, "F"), (-1, "F"),
])
def test_grade_boundaries(score, expected):
    assert grade(score) == expected


@pytest.mark.parametrize("severity,weight", [
    ("critical", 25), ("high", 15), ("medium", 8),
    ("low", 3), ("info", 0),
])
def test_severity_weights(severity, weight):
    assert WEIGHTS[severity] == weight


@pytest.mark.parametrize("severity,weight", [
    ("critical", 25), ("high", 15), ("medium", 8),
    ("low", 3), ("info", 0),
])
def test_single_failure_score(severity, weight):
    result = score_findings([{
        "status": "fail",
        "severity": severity,
        "category": "Test",
    }])
    assert result["score"] == 100 - weight


@pytest.mark.parametrize("severity,expected", [
    ("critical", 50), ("high", 70), ("medium", 84),
    ("low", 94), ("info", 100),
])
def test_single_failure_category_score(severity, expected):
    result = score_findings([{
        "status": "fail",
        "severity": severity,
        "category": "Test",
    }])
    assert result["categories"]["Test"] == expected


@pytest.mark.parametrize("status", ["pass", "skip"])
def test_non_failure_does_not_reduce_score(status):
    result = score_findings([{
        "status": status,
        "severity": "critical",
        "category": "Test",
    }])
    assert result["score"] == 100
    assert result["categories"]["Test"] == 100


def test_empty_findings_returns_perfect_score():
    result = score_findings([])
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert result["outcome"] == "Pass"
    assert result["categories"] == {}


def test_empty_findings_counts_all_severities_as_zero():
    result = score_findings([])
    assert result["counts"] == {severity: 0 for severity in ORDER}


def test_critical_failure_forces_fail_outcome():
    result = score_findings([{
        "status": "fail", "severity": "critical", "category": "TLS"
    }])
    assert result["outcome"] == "Fail"


def test_high_failure_forces_conditional_pass():
    result = score_findings([{
        "status": "fail", "severity": "high", "category": "TLS"
    }])
    assert result["outcome"] == "Conditional pass"


def test_medium_failure_can_still_pass():
    result = score_findings([{
        "status": "fail", "severity": "medium", "category": "TLS"
    }])
    assert result["outcome"] == "Pass"


def test_low_failure_can_still_pass():
    result = score_findings([{
        "status": "fail", "severity": "low", "category": "TLS"
    }])
    assert result["outcome"] == "Pass"


def test_multiple_failures_floor_overall_score_at_zero():
    findings = [
        {"status": "fail", "severity": "critical", "category": "TLS"}
        for _ in range(10)
    ]
    assert score_findings(findings)["score"] == 0


def test_category_score_floors_at_zero():
    findings = [
        {"status": "fail", "severity": "critical", "category": "TLS"}
        for _ in range(10)
    ]
    assert score_findings(findings)["categories"]["TLS"] == 0


def test_same_category_accumulates_penalties():
    findings = [
        {"status": "fail", "severity": "high", "category": "TLS"},
        {"status": "fail", "severity": "medium", "category": "TLS"},
    ]
    assert score_findings(findings)["categories"]["TLS"] == 54


def test_same_severity_failures_are_counted():
    findings = [
        {"status": "fail", "severity": "low", "category": "A"},
        {"status": "fail", "severity": "low", "category": "B"},
        {"status": "fail", "severity": "low", "category": "C"},
    ]
    assert score_findings(findings)["counts"]["low"] == 3


def test_category_order_follows_first_appearance():
    findings = [
        {"status": "pass", "severity": "low", "category": "Cookies"},
        {"status": "pass", "severity": "low", "category": "TLS"},
    ]
    assert list(score_findings(findings)["categories"]) == ["Cookies", "TLS"]


def test_result_is_dataclass():
    assert is_dataclass(Result)


def test_result_declares_expected_fields():
    assert [field.name for field in fields(Result)] == [
        "id", "status", "evidence"
    ]


def test_result_default_evidence_is_empty():
    assert Result("HDR-001", "pass").evidence == ""


def test_result_preserves_values():
    result = Result("TLS-001", "fail", "certificate expired")
    assert result.id == "TLS-001"
    assert result.status == "fail"
    assert result.evidence == "certificate expired"


def test_result_equality():
    assert Result("A", "pass") == Result("A", "pass")


def test_result_inequality():
    assert Result("A", "pass") != Result("A", "fail")


def test_result_is_not_equal_to_unrelated_object():
    assert Result("A", "pass") != "A"


def test_user_agent_contains_version():
    assert __version__ in USER_AGENT


def test_user_agent_identifies_jagawasi():
    assert USER_AGENT.startswith("Jagawasi/")


def test_user_agent_declares_passive_audit():
    assert "passive security posture audit" in USER_AGENT


def test_user_agent_declares_authorised_use():
    assert "authorised use only" in USER_AGENT
