
import pytest
from jagawasi import scanner


def test_scan_requires_consent():
    with pytest.raises(PermissionError, match="written permission"):
        scanner.scan("https://example.com")


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "file://example.com",
    ],
)
def test_scan_rejects_unsupported_scheme(url):
    with pytest.raises(ValueError, match="Only HTTP and HTTPS"):
        scanner.scan(url, consent=True)


@pytest.mark.parametrize(
    "url",
    [
        "https://",
        "http:///path",
    ],
)
def test_scan_rejects_missing_hostname(url):
    with pytest.raises(ValueError, match="Invalid target hostname"):
        scanner.scan(url, consent=True)


def test_scan_adds_https_when_scheme_missing(monkeypatch):
    class FakeResponse:
        url = "https://example.com"
        headers = {}
        raw = type("Raw", (), {
            "headers": type("Headers", (), {
                "getlist": lambda self, name: []
            })()
        })()

        def close(self):
            pass

    calls = []

    def fake_safe_get(url, **kwargs):
        calls.append(url)
        return FakeResponse()

    monkeypatch.setattr(scanner, "safe_get", fake_safe_get)
    monkeypatch.setattr(scanner, "check_tls", lambda *args: [])
    monkeypatch.setattr(
        scanner,
        "check_redirect",
        lambda *args: scanner.Result("REDIRECT-HTTPS", "pass", "OK"),
    )
    monkeypatch.setattr(scanner, "check_headers", lambda *args: [])
    monkeypatch.setattr(scanner, "check_cookies", lambda *args: [])
    monkeypatch.setattr(
        scanner,
        "check_security_txt",
        lambda *args: scanner.Result("SECURITY-TXT", "info", "Not found"),
    )
    monkeypatch.setattr(
        scanner,
        "build_result",
        lambda target, results, notes: {"target": target},
    )

    scanner.scan("example.com", consent=True)

    assert calls == ["https://example.com"]
