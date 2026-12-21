import pytest
from jagawasi.report import _row


def finding(**overrides):
    data = {
        "status": "fail",
        "severity": "high",
        "title": "Test finding",
        "evidence": "Evidence",
        "attacker_story": "Attacker story",
        "remediation": "Apply remediation",
        "fix_snippet": "secure_setting = True",
        "owasp": ["A01"],
        "iso27001": ["A.8.5"],
        "cis": ["4.1"],
    }
    data.update(overrides)
    return data


def test_row_pass_renders_successful_check():
    html = _row(finding(status="pass"))

    assert 'class="chk pass"' in html
    assert "Test finding" in html
    assert "Evidence" in html


def test_row_fail_renders_all_compliance_mappings():
    html = _row(finding())

    assert "OWASP A01" in html
    assert "ISO 27001 A.8.5" in html
    assert "CIS 4.1" in html


def test_row_fail_without_compliance_mappings():
    html = _row(finding(owasp=[], iso27001=[], cis=[]))

    assert "Maps to OWASP ; ISO 27001 ; CIS ." in html
    assert "What an attacker could do" in html


@pytest.mark.parametrize("field,value", [
    ("title", "<script>alert(1)</script>"),
    ("evidence", "<img src=x onerror=alert(1)>"),
    ("attacker_story", "<script>alert(2)</script>"),
    ("remediation", "<svg onload=alert(3)>"),
    ("fix_snippet", "</pre><script>alert(4)</script>"),
])
def test_row_escapes_untrusted_finding_content(field, value):
    html = _row(finding(**{field: value}))

    assert value not in html
    assert "&lt;" in html


@pytest.mark.parametrize("severity,expected", [
    ("critical", "Critical"),
    ("high", "High"),
    ("medium", "Medium"),
    ("low", "Low"),
    ("info", "Advisory"),
])
def test_row_renders_supported_severity(severity, expected):
    html = _row(finding(severity=severity))

    assert expected in html


def test_when_handles_invalid_iso_value():
    from jagawasi.report import _when

    assert _when("not-a-valid-date") == "not-a-valid-date"


def test_save_reports_creates_files_and_increments_collision(tmp_path):
    import json
    from jagawasi.report import save_reports

    report = {
        "target": "https://example.com",
        "scanned_at": "2026-12-21T10:30:00",
        "risk": {
            "score": 90,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
        "tool": "Jagawasi 1.0",
    }

    first_json, first_html = save_reports(report, str(tmp_path))
    second_json, second_html = save_reports(report, str(tmp_path))

    assert first_json.exists()
    assert first_html.exists()
    assert second_json.exists()
    assert second_html.exists()
    assert first_json != second_json
    assert second_json.stem.endswith("_1")
    assert json.loads(first_json.read_text(encoding="utf-8")) == report


def test_save_reports_handles_existing_json_collision(tmp_path):
    from jagawasi.report import save_reports

    report = {
        "target": "https://example.com",
        "scanned_at": "2026-12-21T10:30:00",
        "risk": {
            "score": 90,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
        "tool": "Jagawasi 1.0",
    }

    (tmp_path / "jagawasi_example_com_20261221T103000.json").write_text(
        "existing",
        encoding="utf-8",
    )

    json_path, html_path = save_reports(report, str(tmp_path))

    assert json_path.stem.endswith("_1")
    assert html_path.exists()


def test_api_main_block_executes_localhost(monkeypatch):
    import runpy
    from flask import Flask

    calls = []
    monkeypatch.setattr(
        Flask, "run",
        lambda self, **kwargs: calls.append(kwargs)
    )
    import sys
    name = "jagawasi.api"
    original = sys.modules.pop(name, None)
    try:
        runpy.run_module(name, run_name="__main__")
    finally:
        if original is not None:
            sys.modules[name] = original
    assert calls == [{"host": "127.0.0.1", "port": 8001}]


def test_dashboard_main_block_executes_localhost(monkeypatch):
    import runpy
    from flask import Flask

    calls = []
    monkeypatch.setattr(
        Flask, "run",
        lambda self, **kwargs: calls.append(kwargs)
    )
    import sys
    name = "jagawasi.dashboard"
    original = sys.modules.pop(name, None)
    try:
        runpy.run_module(name, run_name="__main__")
    finally:
        if original is not None:
            sys.modules[name] = original
    assert calls == [{"host": "127.0.0.1", "port": 8000}]


def test_report_row_ignores_unsupported_status():
    from jagawasi.report import _row
    assert _row({"status": "unknown"}) == ""

