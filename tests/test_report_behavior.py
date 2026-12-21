import pytest

from jagawasi.report import _reason, _when, render_html


def make_report(**overrides):
    report = {
        "target": "https://example.com",
        "scanned_at": "2026-12-21T10:30:00",
        "tool": "Jagawasi 1.0",
        "risk": {
            "score": 90,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }
    report.update(overrides)
    return report


def make_finding(**overrides):
    finding = {
        "status": "fail",
        "severity": "high",
        "category": "Transport Security",
        "title": "Finding",
        "evidence": "Evidence",
        "attacker_story": "Attacker story",
        "remediation": "Apply remediation",
        "fix_snippet": "secure = True",
        "owasp": ["A01"],
        "iso27001": ["A.8.5"],
        "cis": ["4.1"],
    }
    finding.update(overrides)
    return finding


def test_reason_counts_only_checked_findings():
    report = make_report(findings=[
        make_finding(status="pass"),
        make_finding(status="skip"),
        make_finding(status="pass"),
    ])
    assert "All 2 checks passed" in _reason(report)


def test_reason_counts_failed_findings():
    report = make_report(findings=[
        make_finding(status="pass"),
        make_finding(status="fail", title="TLS issue"),
        make_finding(status="skip"),
    ])
    reason = _reason(report)
    assert "1 of 2 checks need attention" in reason
    assert "TLS issue" in reason


def test_reason_uses_first_failed_finding():
    report = make_report(findings=[
        make_finding(title="First issue"),
        make_finding(title="Second issue"),
    ])
    assert "First issue" in _reason(report)
    assert "Second issue" not in _reason(report)


def test_reason_handles_no_findings():
    assert "All 0 checks passed" in _reason(make_report())


@pytest.mark.parametrize("outcome,css_class", [
    ("Fail", "o-fail"),
    ("Conditional pass", "o-cond"),
    ("Pass", "o-pass"),
])
def test_render_html_outcome_classes(outcome, css_class):
    report = make_report()
    report["risk"]["outcome"] = outcome
    assert f"stamp {css_class}" in render_html(report)


def test_render_html_unknown_outcome_has_no_outcome_class():
    report = make_report()
    report["risk"]["outcome"] = "Unknown"
    html = render_html(report)
    assert 'class="stamp "' in html


def test_render_html_displays_skipped_count():
    report = make_report(findings=[
        make_finding(status="skip"),
        make_finding(status="skip"),
    ])
    assert "2 check(s) did not apply" in render_html(report)


def test_render_html_excludes_skipped_finding_rows():
    report = make_report(findings=[
        make_finding(status="skip", title="Skipped secret"),
    ])
    html = render_html(report)
    assert "Skipped secret" not in html


def test_render_html_excludes_unsupported_status():
    report = make_report(findings=[
        make_finding(status="unknown", title="Unsupported finding"),
    ])
    html = render_html(report)
    assert "Unsupported finding" not in html


def test_render_html_shows_fix_section_when_failures_exist():
    report = make_report(findings=[make_finding()])
    assert "Fix these first" in render_html(report)


def test_render_html_hides_fix_section_without_failures():
    report = make_report(findings=[
        make_finding(status="pass"),
    ])
    assert "Fix these first" not in render_html(report)


def test_render_html_limits_priority_fixes_to_three():
    findings = [
        make_finding(title=f"Issue {i}", remediation=f"Fix {i}")
        for i in range(5)
    ]
    html = render_html(make_report(findings=findings))
    priority = html.split('<ol class="first">')[1].split("</ol>")[0]

    assert "Fix 0" in priority
    assert "Fix 1" in priority
    assert "Fix 2" in priority
    assert "Fix 3" not in priority
    assert "Fix 4" not in priority


def test_render_html_preserves_defined_category_order():
    findings = [
        make_finding(category="Governance"),
        make_finding(category="Transport Security"),
        make_finding(category="Browser Hardening"),
    ]
    html = render_html(make_report(findings=findings))
    positions = [
        html.index("Transport security"),
        html.index("Browser hardening"),
        html.index("Governance"),
    ]
    assert positions == sorted(positions)


def test_render_html_sorts_custom_categories():
    findings = [
        make_finding(category="Zebra"),
        make_finding(category="Alpha"),
    ]
    html = render_html(make_report(findings=findings))
    assert html.index("Alpha") < html.index("Zebra")


def test_render_html_uses_default_category_score():
    report = make_report(findings=[
        make_finding(category="Custom Category"),
    ])
    html = render_html(report)
    assert "100 / 100" in html


def test_render_html_uses_configured_category_score():
    report = make_report(findings=[
        make_finding(category="Transport Security"),
    ])
    report["risk"]["categories"] = {"Transport Security": 72}
    assert "72 / 100" in render_html(report)


def test_render_html_escapes_custom_category():
    report = make_report(findings=[
        make_finding(category="<script>alert(1)</script>"),
    ])
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_html_escapes_tool_name():
    report = make_report(tool='<img src=x onerror="alert(1)">')
    html = render_html(report)
    assert '<img src=x onerror="alert(1)">' not in html
    assert "&lt;img" in html


def test_render_html_escapes_notes():
    report = make_report(notes=[
        '<script>alert("note")</script>',
    ])
    html = render_html(report)
    assert '<script>alert("note")</script>' not in html
    assert "&lt;script&gt;" in html


def test_render_html_displays_grade():
    report = make_report()
    report["risk"]["grade"] = "B"
    html = render_html(report)
    assert 'aria-label="Grade B"' in html
    assert '<span class="on">B</span>' in html


def test_render_html_displays_score():
    report = make_report()
    report["risk"]["score"] = 73
    assert ">73<" in render_html(report)


def test_render_html_includes_valid_iso_heatmap():
    report = make_report(iso_heatmap={"A.8 Access Control": 3})
    html = render_html(report)
    assert "ISO/IEC 27001:2022 controls affected" in html
    assert "Access Control" in html
    assert "<i></i>" in html


@pytest.mark.parametrize("key", [
    "",
    "A8",
    " A.8",
    "A.8 ",
])
def test_render_html_ignores_invalid_heatmap_keys(key):
    report = make_report(iso_heatmap={key: 1})
    assert "ISO/IEC 27001:2022 controls affected" not in render_html(report)


@pytest.mark.parametrize("value", [
    -1,
    True,
    False,
    1.5,
    "3",
    None,
])
def test_render_html_ignores_invalid_heatmap_values(value):
    report = make_report(iso_heatmap={"A.8 Control": value})
    assert "ISO/IEC 27001:2022 controls affected" not in render_html(report)


def test_render_html_ignores_non_string_heatmap_key():
    report = make_report(iso_heatmap={123: 2})
    assert "ISO/IEC 27001:2022 controls affected" not in render_html(report)


def test_render_html_ignores_zero_heatmap_count():
    report = make_report(iso_heatmap={"A.8 Control": 0})
    html = render_html(report)
    assert "ISO/IEC 27001:2022 controls affected" in html
    assert "<i></i>" not in html


def test_when_formats_valid_iso_datetime():
    assert _when("2026-12-21T10:30:00") == "21 Dec 2026, 10:30 UTC"


def test_when_preserves_non_string_invalid_input():
    with pytest.raises(TypeError):
        _when(None)


def test_render_html_escapes_finding_compliance_mapping():
    report = make_report(findings=[
        make_finding(owasp=["<script>alert(1)</script>"]),
    ])
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_html_contains_passive_inspection_notice():
    html = render_html(make_report())
    assert "Passive inspection, no changes made to the target" in html


def test_render_html_contains_authorization_warning():
    html = render_html(make_report())
    assert "written permission to test" in html
