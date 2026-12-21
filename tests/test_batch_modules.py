import json
import pytest
from types import SimpleNamespace

from jagawasi import cli, config, dashboard, scanner
from jagawasi.checks import transport
from jagawasi.models import Result


# =========================
# CLI TESTS
# =========================

def fake_report():
    finding = {
        "id": "HDR-CSP",
        "status": "fail",
        "severity": "high",
        "evidence": "header absent",
        "title": "Test finding",
        "category": "Browser Hardening",
        "attacker_story": "A test attacker story.",
        "remediation": "Add a secure Content-Security-Policy.",
        "fix_snippet": "Content-Security-Policy: default-src 'self'",
        "owasp": ["A05:2021"],
        "iso27001": ["A.8.23 Web filtering"],
        "cis": ["CIS 16"],
    }
    return {
        "tool": "Jagawasi 1.0",
        "scanned_at": "2026-12-21T08:00:00+00:00",
        "target": "https://example.com",
        "risk": {
            "score": 90,
            "grade": "A",
            "counts": {"fail": 1},
            "outcome": "Conditional pass",
            "categories": {"Browser Hardening": 90},
        },
        "iso_heatmap": {"A.8.23 Web filtering": 1},
        "notes": [],
        "findings": [
            finding,
            {
                **finding,
                "id": "HDR-HSTS",
                "status": "pass",
                "severity": "low",
                "title": "Passed finding",
            },
        ],
    }


@pytest.mark.parametrize("error", [
    PermissionError("Permission denied"),
    RuntimeError("Connection failed"),
])
def test_cli_scan_errors(monkeypatch, capsys, error):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(cli, "scan", fail)
    assert cli.main(["https://example.com"]) == 2
    assert str(error) in capsys.readouterr().out


@pytest.mark.parametrize("score,threshold,expected", [
    (90, 80, 0),
    (80, 80, 0),
    (79, 80, 1),
    (0, 1, 1),
    (100, 100, 0),
])
def test_cli_fail_under(monkeypatch, score, threshold, expected):
    report = fake_report()
    report["risk"]["score"] = score
    monkeypatch.setattr(cli, "scan", lambda *a, **k: report)
    monkeypatch.setattr(cli, "save_reports", lambda *a: ("a.json", "a.html"))
    assert cli.main([
        "https://example.com",
        "--i-have-permission",
        "--fail-under", str(threshold),
    ]) == expected


def test_cli_passes_output_directory(monkeypatch):
    captured = {}
    monkeypatch.setattr(cli, "scan", lambda *a, **k: fake_report())
    def save(report, output):
        captured["output"] = output
        return "a.json", "a.html"
    monkeypatch.setattr(cli, "save_reports", save)
    cli.main(["https://example.com", "--i-have-permission", "--out", "custom"])
    assert captured["output"] == "custom"


def test_cli_passes_consent(monkeypatch):
    captured = {}
    def fake_scan(url, consent=False):
        captured["consent"] = consent
        return fake_report()
    monkeypatch.setattr(cli, "scan", fake_scan)
    monkeypatch.setattr(cli, "save_reports", lambda *a: ("a.json", "a.html"))
    cli.main(["https://example.com", "--i-have-permission"])
    assert captured["consent"] is True


# =========================
# CONFIG TESTS
# =========================

def test_user_agent_contains_version():
    assert config.__version__ in config.USER_AGENT


def test_user_agent_identifies_authorised_use():
    assert "authorised use only" in config.USER_AGENT


# =========================
# TRANSPORT TESTS
# =========================

class FakeResponse:
    def __init__(self, status=200, location="", text=""):
        self.status_code = status
        self.headers = {"Location": location}
        self.text = text
        self.closed = False

    def close(self):
        self.closed = True


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirect_accepts_valid_https_status(monkeypatch, status):
    response = FakeResponse(status, "https://example.com/")
    monkeypatch.setattr(transport, "safe_get", lambda *a, **k: response)
    result = transport.check_redirect("example.com")
    assert result.status == "pass"
    assert response.closed


@pytest.mark.parametrize("status", [200, 201, 400, 403, 404, 500])
def test_redirect_rejects_non_redirect_status(monkeypatch, status):
    response = FakeResponse(status)
    monkeypatch.setattr(transport, "safe_get", lambda *a, **k: response)
    result = transport.check_redirect("example.com")
    assert result.status == "fail"
    assert response.closed


@pytest.mark.parametrize("location", [
    "http://example.com/",
    "https://evil.example/",
    "//evil.example/",
    "",
])
def test_redirect_rejects_invalid_destination(monkeypatch, location):
    response = FakeResponse(301, location)
    monkeypatch.setattr(transport, "safe_get", lambda *a, **k: response)
    result = transport.check_redirect("example.com")
    assert result.status == "fail"
    assert response.closed


def test_redirect_handles_safe_http_exception(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("blocked")
    monkeypatch.setattr(transport, "safe_get", fail)
    assert transport.check_redirect("example.com").status == "fail"


def test_redirect_uses_expected_request_limits(monkeypatch):
    captured = {}
    response = FakeResponse(301, "https://example.com/")
    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return response
    monkeypatch.setattr(transport, "safe_get", fake_get)
    transport.check_redirect("example.com", timeout=5)
    assert captured["timeout"] == 5
    assert captured["max_redirects"] == 0
    assert captured["max_bytes"] == 65536
    assert captured["return_redirect"] is True


@pytest.mark.parametrize("body", [
    "Contact: security@example.com",
    "contact: mailto:security@example.com",
])
def test_security_txt_accepts_contact(monkeypatch, body):
    response = FakeResponse(200, text=body)
    monkeypatch.setattr(transport, "safe_get", lambda *a, **k: response)
    result = transport.check_security_txt("https://example.com")
    assert result.status == "pass"
    assert response.closed


@pytest.mark.parametrize("status,body", [
    (404, "Contact: security@example.com"),
    (500, "Contact: security@example.com"),
    (200, "No contact information"),
    (200, ""),
])
def test_security_txt_rejects_missing_or_invalid_content(monkeypatch, status, body):
    response = FakeResponse(status, text=body)
    monkeypatch.setattr(transport, "safe_get", lambda *a, **k: response)
    result = transport.check_security_txt("https://example.com")
    assert result.status == "fail"
    assert response.closed


def test_security_txt_handles_request_exception(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("network failure")
    monkeypatch.setattr(transport, "safe_get", fail)
    assert transport.check_security_txt("https://example.com").status == "fail"


def test_security_txt_requests_well_known_path(monkeypatch):
    captured = {}
    response = FakeResponse(200, text="Contact: security@example.com")
    def fake_get(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return response
    monkeypatch.setattr(transport, "safe_get", fake_get)
    transport.check_security_txt("https://example.com", timeout=4)
    assert captured["url"] == "https://example.com/.well-known/security.txt"
    assert captured["timeout"] == 4
    assert captured["max_redirects"] == 3


# =========================
# DASHBOARD TESTS
# =========================

@pytest.fixture
def dashboard_client():
    dashboard.app.config.update(TESTING=True)
    dashboard.HISTORY.clear()
    return dashboard.app.test_client()


def test_dashboard_index_returns_200(dashboard_client):
    response = dashboard_client.get("/")
    assert response.status_code == 200
    assert b"Jagawasi" in response.data


def test_dashboard_index_contains_consent_checkbox(dashboard_client):
    response = dashboard_client.get("/")
    assert b'name="consent"' in response.data


def test_dashboard_index_contains_scan_form(dashboard_client):
    response = dashboard_client.get("/")
    assert b'action="/scan"' in response.data


def test_dashboard_index_shows_empty_history(dashboard_client):
    response = dashboard_client.get("/")
    assert b"No inspections yet" in response.data


def test_dashboard_index_displays_history(dashboard_client):
    dashboard.HISTORY.append(fake_report())
    response = dashboard_client.get("/")
    assert response.status_code == 200
    assert b"example.com" in response.data


def test_dashboard_index_escapes_error_message(dashboard_client):
    response = dashboard_client.get("/?err=%3Cscript%3Ealert(1)%3C/script%3E")
    assert b"&lt;script&gt;" in response.data
    assert b"<script>alert(1)</script>" not in response.data


def test_dashboard_scan_requires_consent(dashboard_client, monkeypatch):
    def fail(*args, **kwargs):
        raise PermissionError("Permission required")
    monkeypatch.setattr(dashboard, "scan", fail)
    response = dashboard_client.post("/scan", data={"url": "https://example.com"})
    assert response.status_code == 302
    assert "err=" in response.location


def test_dashboard_scan_handles_runtime_error(dashboard_client, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("Connection failed")
    monkeypatch.setattr(dashboard, "scan", fail)
    response = dashboard_client.post(
        "/scan",
        data={"url": "https://example.com", "consent": "1"},
    )
    assert response.status_code == 302
    assert "err=" in response.location


def test_dashboard_scan_success_adds_history(dashboard_client, monkeypatch):
    monkeypatch.setattr(dashboard, "scan", lambda *a, **k: fake_report())
    response = dashboard_client.post(
        "/scan",
        data={"url": "https://example.com", "consent": "1"},
    )
    assert response.status_code == 302
    assert len(dashboard.HISTORY) == 1
    assert "/report/0" in response.location


def test_dashboard_scan_strips_url(dashboard_client, monkeypatch):
    captured = {}
    def fake_scan(url, consent=False):
        captured["url"] = url
        return fake_report()
    monkeypatch.setattr(dashboard, "scan", fake_scan)
    dashboard_client.post(
        "/scan",
        data={"url": "  https://example.com  ", "consent": "1"},
    )
    assert captured["url"] == "https://example.com"


def test_dashboard_report_returns_html(dashboard_client):
    dashboard.HISTORY.append(fake_report())
    response = dashboard_client.get("/report/0")
    assert response.status_code == 200
    assert b"example.com" in response.data


def test_dashboard_report_returns_json(dashboard_client):
    dashboard.HISTORY.append(fake_report())
    response = dashboard_client.get("/report/0.json")
    assert response.status_code == 200
    assert response.is_json
    assert response.json["target"] == "https://example.com"


@pytest.mark.parametrize("path", ["/report/0", "/report/0.json", "/report/5"])
def test_dashboard_report_returns_404_for_missing_history(dashboard_client, path):
    response = dashboard_client.get(path)
    assert response.status_code == 404


def test_dashboard_report_json_has_correct_mimetype(dashboard_client):
    dashboard.HISTORY.append(fake_report())
    response = dashboard_client.get("/report/0.json")
    assert "application/json" in response.content_type


def test_dashboard_history_is_newest_first(dashboard_client):
    first = fake_report()
    second = fake_report()
    first["target"] = "https://first.example"
    second["target"] = "https://second.example"
    dashboard.HISTORY.extend([first, second])
    response = dashboard_client.get("/")
    assert response.data.index(b"second.example") < response.data.index(b"first.example")


def test_dashboard_page_escapes_history_target(dashboard_client):
    report = fake_report()
    report["target"] = '<script>alert("x")</script>'
    dashboard.HISTORY.append(report)
    response = dashboard_client.get("/")
    assert b"&lt;script&gt;" in response.data
    assert b'<script>alert("x")</script>' not in response.data


def test_dashboard_run_binds_localhost(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        dashboard.app,
        "run",
        lambda **kwargs: captured.update(kwargs),
    )
    dashboard.run()
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8000


# =========================
# SCANNER TESTS
# =========================

def test_scanner_requires_consent():
    with pytest.raises(PermissionError):
        scanner.scan("https://example.com")


@pytest.mark.parametrize("url", [
    "ftp://example.com",
    "file:///etc/passwd",
    "javascript://alert(1)",
])
def test_scanner_rejects_unsupported_schemes(url):
    with pytest.raises(ValueError):
        scanner.scan(url, consent=True)


@pytest.mark.parametrize("url", ["https://", "http://"])
def test_scanner_rejects_missing_hostname(url):
    with pytest.raises(ValueError):
        scanner.scan(url, consent=True)


def test_scanner_adds_https_when_scheme_missing(monkeypatch):
    captured = {}
    class Response:
        url = "https://example.com/"
        headers = {}
        class Raw:
            class Headers:
                def getlist(self, name):
                    return []
            headers = Headers()
        raw = Raw()
        def close(self):
            pass
    monkeypatch.setattr(scanner, "safe_get", lambda url, **kw: (captured.update(url=url) or Response()))
    monkeypatch.setattr(scanner, "check_tls", lambda *a: [])
    monkeypatch.setattr(scanner, "check_redirect", lambda *a: Result("NET-REDIRECT", "pass", "ok"))
    monkeypatch.setattr(scanner, "check_headers", lambda *a: [])
    monkeypatch.setattr(scanner, "check_cookies", lambda *a: [])
    monkeypatch.setattr(scanner, "check_security_txt", lambda *a: Result("WEB-SECURITYTXT", "pass", "ok"))
    scanner.scan("example.com", consent=True)
    assert captured["url"] == "https://example.com"


def test_scanner_wraps_safe_http_value_error(monkeypatch):
    monkeypatch.setattr(scanner, "safe_get", lambda *a, **k: (_ for _ in ()).throw(ValueError("invalid")))
    with pytest.raises(RuntimeError, match="Could not safely reach target"):
        scanner.scan("https://example.com", consent=True)


def test_scanner_wraps_safe_http_runtime_error(monkeypatch):
    monkeypatch.setattr(scanner, "safe_get", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("blocked")))
    with pytest.raises(RuntimeError, match="Could not safely reach target"):
        scanner.scan("https://example.com", consent=True)


def test_scanner_wraps_unexpected_safe_http_error(monkeypatch):
    monkeypatch.setattr(scanner, "safe_get", lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
    with pytest.raises(RuntimeError, match="Could not reach target"):
        scanner.scan("https://example.com", consent=True)


def test_scanner_closes_response_after_check_failure(monkeypatch):
    class Response:
        url = "https://example.com/"
        headers = {}
        class Raw:
            class Headers:
                def getlist(self, name):
                    return []
            headers = Headers()
        raw = Raw()
        closed = False
        def close(self):
            self.closed = True
    response = Response()
    monkeypatch.setattr(scanner, "safe_get", lambda *a, **k: response)
    monkeypatch.setattr(scanner, "check_tls", lambda *a: [])
    monkeypatch.setattr(scanner, "check_redirect", lambda *a: Result("NET-REDIRECT", "pass", "ok"))
    monkeypatch.setattr(scanner, "check_headers", lambda *a: (_ for _ in ()).throw(RuntimeError("test failure")))
    with pytest.raises(RuntimeError):
        scanner.scan("https://example.com", consent=True)
    assert response.closed


def test_scanner_passes_timeout_to_safe_get(monkeypatch):
    captured = {}
    class Response:
        url = "http://example.com/"
        headers = {}
        class Raw:
            class Headers:
                def getlist(self, name):
                    return []
            headers = Headers()
        raw = Raw()
        def close(self):
            pass
    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return Response()
    monkeypatch.setattr(scanner, "safe_get", fake_get)
    monkeypatch.setattr(scanner, "check_redirect", lambda *a: Result("NET-REDIRECT", "pass", "ok"))
    monkeypatch.setattr(scanner, "check_headers", lambda *a: [])
    monkeypatch.setattr(scanner, "check_cookies", lambda *a: [])
    monkeypatch.setattr(scanner, "check_security_txt", lambda *a: Result("WEB-SECURITYTXT", "pass", "ok"))
    scanner.scan("http://example.com", consent=True, timeout=3)
    assert captured["timeout"] == 3

def test_main_module_executes_cli_main(monkeypatch):
    import runpy
    import sys
    import jagawasi.cli

    called = []

    monkeypatch.setattr(
        jagawasi.cli,
        "main",
        lambda: called.append(True) or 0,
    )

    monkeypatch.setattr(
        sys,
        "exit",
        lambda code=0: (_ for _ in ()).throw(SystemExit(code)),
    )

    with pytest.raises(SystemExit) as exc:
        runpy.run_module("jagawasi.__main__", run_name="__main__")

    assert exc.value.code == 0
    assert called == [True]


@pytest.mark.parametrize("threshold,expected", [
    (80, 0),
    (95, 1),
])
def test_cli_module_execution(monkeypatch, capsys, threshold, expected):
    import runpy
    import sys
    from jagawasi import scanner, report

    monkeypatch.setattr(scanner, "scan", lambda *a, **k: fake_report())
    monkeypatch.setattr(
        report,
        "save_reports",
        lambda *a: ("report.json", "report.html"),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "jagawasi",
            "https://example.com",
            "--i-have-permission",
            "--fail-under",
            str(threshold),
        ],
    )

    name = "jagawasi.cli"
    original = sys.modules.pop(name, None)
    try:
        with pytest.raises(SystemExit) as exc:
            runpy.run_module(name, run_name="__main__")
    finally:
        if original is not None:
            sys.modules[name] = original

    assert exc.value.code == expected
    assert "J A G A W A S I" in capsys.readouterr().out



def test_dashboard_run_uses_localhost_and_port_8000(monkeypatch):
    from jagawasi import dashboard

    captured = []

    monkeypatch.setattr(
        dashboard.app,
        "run",
        lambda **kwargs: captured.append(kwargs),
    )

    dashboard.run()

    assert captured == [{
        "host": "127.0.0.1",
        "port": 8000,
    }]

