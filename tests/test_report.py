from jagawasi.report import render_html, save_reports
from pathlib import Path
import json


def test_render_html_escapes_untrusted_target():
    report = {
        "target": '<script>alert("xss")</script>',
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report)

    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html


def test_render_html_escapes_back_link():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(
        report,
        back_link='" onmouseover="alert(1)',
    )

    assert 'onmouseover="alert(1)' not in html
    assert "Back to inspections" not in html
def test_render_html_rejects_javascript_back_link():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report, back_link="javascript:alert(1)")

    assert "javascript:" not in html
    assert "Back to inspections" not in html


def test_render_html_accepts_local_back_link():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report, back_link="/dashboard")

    assert 'href="/dashboard"' in html
def test_render_html_handles_unknown_outcome():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "UNKNOWN",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report)

    assert "UNKNOWN" in html
def test_save_reports_sanitizes_target_filename(tmp_path):
    report = {
        "target": "https://example.com/../../evil<script>",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    json_path, html_path = save_reports(report, str(tmp_path))

    assert json_path.parent == tmp_path
    assert html_path.parent == tmp_path
    assert json_path.exists()
    assert html_path.exists()
    assert "<" not in json_path.name
    assert ".." not in json_path.name


def test_save_reports_creates_valid_json(tmp_path):
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    json_path, _ = save_reports(report, str(tmp_path))

    saved = json.loads(json_path.read_text(encoding="utf-8"))

    assert saved["target"] == report["target"]
    assert saved["risk"]["score"] == 100

def test_save_reports_does_not_overwrite_existing_files(tmp_path):
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {},
        "notes": [],
    }

    first_json, first_html = save_reports(report, str(tmp_path))
    first_json_content = first_json.read_text(encoding="utf-8")

    second_json, second_html = save_reports(report, str(tmp_path))

    assert first_json != second_json
    assert first_html != second_html
    assert first_json.exists()
    assert first_html.exists()
    assert second_json.exists()
    assert second_html.exists()
    assert first_json.read_text(encoding="utf-8") == first_json_content

def test_render_html_handles_unknown_severity():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 80,
            "grade": "B",
            "outcome": "Pass",
            "categories": {"Browser Hardening": 80},
        },
        "findings": [{
            "status": "fail",
            "severity": "unknown",
            "category": "Browser Hardening",
            "title": "Test finding",
            "evidence": "Test evidence",
            "attacker_story": "Test story",
            "remediation": "Test remediation",
            "fix_snippet": "",
            "owasp": [],
            "iso27001": [],
            "cis": [],
        }],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report)

    assert "Advisory" in html
    assert "sev-info" in html

def test_render_html_handles_unknown_status():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {"Browser Hardening": 100},
        },
        "findings": [{
            "status": "unknown",
            "severity": "low",
            "category": "Browser Hardening",
            "title": "Test finding",
            "evidence": "Test evidence",
            "attacker_story": "Test story",
            "remediation": "Test remediation",
            "fix_snippet": "",
            "owasp": [],
            "iso27001": [],
            "cis": [],
        }],
        "iso_heatmap": {},
        "notes": [],
    }

    html = render_html(report)

    assert "Test finding" not in html
    assert "Test evidence" not in html

def test_render_html_handles_malformed_iso_heatmap_key():
    report = {
        "target": "https://example.com",
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T00:00:00+00:00",
        "risk": {
            "score": 100,
            "grade": "A",
            "outcome": "Pass",
            "categories": {},
        },
        "findings": [],
        "iso_heatmap": {"A": 2},
        "notes": [],
    }

    html = render_html(report)

    assert isinstance(html, str)
    assert "Web security posture inspection" in html
