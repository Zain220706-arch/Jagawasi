import pytest

from jagawasi.scoring import score_findings


@pytest.mark.parametrize("count,expected_score,expected_outcome", [
    (1, 92, "Pass"),
    (2, 84, "Pass"),
    (3, 76, "Conditional pass"),
    (4, 68, "Fail"),
    (5, 60, "Fail"),
    (6, 52, "Fail"),
])
def test_outcome_at_medium_severity_boundaries(
    count, expected_score, expected_outcome
):
    findings = [
        {"status": "fail", "severity": "medium", "category": "TLS"}
        for _ in range(count)
    ]
    result = score_findings(findings)

    assert result["score"] == expected_score
    assert result["outcome"] == expected_outcome


def test_critical_failure_forces_fail_even_with_grade_c():
    result = score_findings([
        {"status": "fail", "severity": "critical", "category": "TLS"}
    ])
    assert result["grade"] == "C"
    assert result["outcome"] == "Fail"


def test_high_failure_forces_conditional_pass_with_grade_b():
    result = score_findings([
        {"status": "fail", "severity": "high", "category": "TLS"}
    ])
    assert result["grade"] == "B"
    assert result["outcome"] == "Conditional pass"


@pytest.mark.parametrize("status", ["pass", "skip"])
def test_nonfailed_critical_does_not_force_fail(status):
    result = score_findings([
        {"status": status, "severity": "critical", "category": "TLS"}
    ])
    assert result["outcome"] == "Pass"


@pytest.mark.parametrize("status,severity,expected", [
    ("pass", "critical", 100),
    ("fail", "medium", 84),
    ("fail", "low", 94),
])
def test_category_score_for_mixed_status_and_severity(
    status, severity, expected
):
    result = score_findings([
        {"status": status, "severity": severity, "category": "Transport"}
    ])
    assert result["categories"]["Transport"] == expected


@pytest.mark.parametrize("status", ["pass", "skip"])
def test_nonfailed_findings_are_excluded_from_severity_counts(status):
    result = score_findings([
        {"status": status, "severity": "high", "category": "Headers"}
    ])
    assert result["counts"]["high"] == 0


def test_mixed_status_counts_only_failed_findings():
    findings = [
        {"status": "fail", "severity": "high", "category": "A"},
        {"status": "pass", "severity": "low", "category": "B"},
        {"status": "skip", "severity": "medium", "category": "C"},
    ]
    result = score_findings(findings)

    assert result["counts"]["high"] == 1
    assert result["counts"]["low"] == 0
    assert result["counts"]["medium"] == 0


def test_scoring_result_has_exact_expected_keys():
    result = score_findings([])
    assert set(result) == {
        "score", "grade", "outcome", "categories", "counts"
    }


def test_repeated_category_is_initialized_only_once():
    findings = [
        {"status": "pass", "severity": "low", "category": "TLS"},
        {"status": "skip", "severity": "low", "category": "TLS"},
    ]
    result = score_findings(findings)

    assert list(result["categories"]) == ["TLS"]
    assert result["categories"]["TLS"] == 100


def test_multiple_categories_keep_independent_scores():
    findings = [
        {"status": "fail", "severity": "high", "category": "TLS"},
        {"status": "fail", "severity": "low", "category": "Cookies"},
        {"status": "pass", "severity": "critical", "category": "Headers"},
    ]
    result = score_findings(findings)

    assert result["categories"] == {
        "TLS": 70,
        "Cookies": 94,
        "Headers": 100,
    }
from jagawasi.scoring import score_findings


def test_category_score_never_becomes_negative():
    findings = [
        {"status": "fail", "severity": "critical", "category": "TLS"}
        for _ in range(20)
    ]

    result = score_findings(findings)

    assert result["categories"]["TLS"] == 0
