import pytest

from jagawasi import scanner


class FakeHeaders:
    def __init__(self, cookies=None):
        self.cookies = cookies or []

    def getlist(self, name):
        assert name == "Set-Cookie"
        return self.cookies


class FakeResponse:
    def __init__(self, url="https://example.com", headers=None, raw_headers=None):
        self.url = url
        self.headers = headers or {}
        self.raw = type(
            "Raw",
            (),
            {"headers": raw_headers if raw_headers is not None else FakeHeaders()},
        )()
        self.closed = False

    def close(self):
        self.closed = True


def install_pipeline(monkeypatch, response=None):
    response = response or FakeResponse()
    calls = {
        "safe_get": [],
        "tls": [],
        "redirect": [],
        "headers": [],
        "cookies": [],
        "security_txt": [],
        "build_result": [],
    }

    def fake_safe_get(url, **kwargs):
        calls["safe_get"].append((url, kwargs))
        return response

    def fake_tls(*args):
        calls["tls"].append(args)
        return []

    def fake_redirect(*args):
        calls["redirect"].append(args)
        return scanner.Result("REDIRECT-HTTPS", "pass", "OK")

    def fake_headers(*args):
        calls["headers"].append(args)
        return []

    def fake_cookies(*args):
        calls["cookies"].append(args)
        return []

    def fake_security_txt(*args):
        calls["security_txt"].append(args)
        return scanner.Result("SECURITY-TXT", "info", "Not found")

    def fake_build_result(target, results, notes):
        calls["build_result"].append((target, results, notes))
        return {"target": target, "findings": len(results)}

    monkeypatch.setattr(scanner, "safe_get", fake_safe_get)
    monkeypatch.setattr(scanner, "check_tls", fake_tls)
    monkeypatch.setattr(scanner, "check_redirect", fake_redirect)
    monkeypatch.setattr(scanner, "check_headers", fake_headers)
    monkeypatch.setattr(scanner, "check_cookies", fake_cookies)
    monkeypatch.setattr(scanner, "check_security_txt", fake_security_txt)
    monkeypatch.setattr(scanner, "build_result", fake_build_result)

    return response, calls


def test_scan_passes_timeout_and_safety_limits(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com", consent=True, timeout=7)

    assert calls["safe_get"][0][1] == {
        "timeout": 7,
        "max_redirects": 3,
        "max_bytes": 1_000_000,
    }


def test_scan_uses_default_timeout(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com", consent=True)

    assert calls["safe_get"][0][1]["timeout"] == 10


def test_scan_builds_base_url_without_path(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com/path?q=1", consent=True)

    assert calls["safe_get"][0][0] == "https://example.com"


def test_scan_preserves_explicit_http_scheme(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("http://example.com/path", consent=True)

    assert calls["safe_get"][0][0] == "http://example.com"


def test_scan_adds_https_to_scheme_less_target(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("example.com/path", consent=True)

    assert calls["safe_get"][0][0] == "https://example.com"


def test_scan_does_not_run_tls_for_http(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("http://example.com", consent=True)

    assert calls["tls"] == []


def test_scan_runs_tls_for_https(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com", consent=True)

    assert calls["tls"] == [("example.com", 443, 10)]


def test_scan_uses_explicit_https_port_for_tls(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com:443", consent=True)

    assert calls["tls"] == [("example.com", 443, 10)]


def test_scan_passes_redirect_hostname_and_timeout(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com:443", consent=True, timeout=5)

    assert calls["redirect"] == [("example.com:443", 5)]


def test_scan_checks_headers_using_response_headers(monkeypatch):
    response = FakeResponse(headers={"X-Test": "value"})
    _, calls = install_pipeline(monkeypatch, response)

    scanner.scan("https://example.com", consent=True)

    assert calls["headers"] == [({"X-Test": "value"}, True)]


def test_scan_uses_final_response_scheme_for_header_check(monkeypatch):
    response = FakeResponse(url="http://example.com")
    _, calls = install_pipeline(monkeypatch, response)

    scanner.scan("https://example.com", consent=True)

    assert calls["headers"] == [({}, False)]


def test_scan_passes_cookie_headers_to_cookie_check(monkeypatch):
    raw_headers = FakeHeaders(["a=1; Secure", "b=2; HttpOnly"])
    response = FakeResponse(raw_headers=raw_headers)
    _, calls = install_pipeline(monkeypatch, response)

    scanner.scan("https://example.com", consent=True)

    assert calls["cookies"] == [
        (["a=1; Secure", "b=2; HttpOnly"], True)
    ]


def test_scan_uses_empty_cookie_list_without_getlist(monkeypatch):
    response = FakeResponse(raw_headers=object())
    _, calls = install_pipeline(monkeypatch, response)

    scanner.scan("https://example.com", consent=True)

    assert calls["cookies"] == [([], True)]


def test_scan_checks_security_txt_on_base_url(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com/path", consent=True, timeout=4)

    assert calls["security_txt"] == [("https://example.com", 4)]


def test_scan_builds_result_using_final_response_url(monkeypatch):
    response = FakeResponse(url="https://example.com/final")
    _, calls = install_pipeline(monkeypatch, response)

    result = scanner.scan("https://example.com", consent=True)

    assert result["target"] == "https://example.com/final"
    assert calls["build_result"][0][0] == "https://example.com/final"


def test_scan_passes_empty_notes_to_result_builder(monkeypatch):
    _, calls = install_pipeline(monkeypatch)

    scanner.scan("https://example.com", consent=True)

    assert calls["build_result"][0][2] == []


def test_scan_closes_response_after_success(monkeypatch):
    response, _ = install_pipeline(monkeypatch)

    scanner.scan("https://example.com", consent=True)

    assert response.closed is True


@pytest.mark.parametrize(
    "error",
    [
        ValueError("invalid response"),
        RuntimeError("request failed"),
        OSError("network unavailable"),
    ],
)
def test_scan_wraps_safe_get_errors(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(scanner, "safe_get", fail)

    with pytest.raises(RuntimeError, match="Could not safely reach target|Could not reach target"):
        scanner.scan("https://example.com", consent=True)


def test_scan_preserves_safe_get_exception_as_cause(monkeypatch):
    original = RuntimeError("connection refused")

    def fail(*args, **kwargs):
        raise original

    monkeypatch.setattr(scanner, "safe_get", fail)

    with pytest.raises(RuntimeError) as exc:
        scanner.scan("https://example.com", consent=True)

    assert exc.value.__cause__ is original


@pytest.mark.parametrize(
    "check_name",
    [
        "check_tls",
        "check_redirect",
        "check_headers",
        "check_cookies",
        "check_security_txt",
    ],
)
def test_scan_closes_response_when_check_fails(monkeypatch, check_name):
    response, _ = install_pipeline(monkeypatch)

    def fail(*args, **kwargs):
        raise RuntimeError("check failed")

    monkeypatch.setattr(scanner, check_name, fail)

    with pytest.raises(RuntimeError, match="check failed"):
        scanner.scan("https://example.com", consent=True)

    assert response.closed is True


def test_scan_closes_response_when_result_builder_fails(monkeypatch):
    response, _ = install_pipeline(monkeypatch)

    def fail(*args, **kwargs):
        raise RuntimeError("result failed")

    monkeypatch.setattr(scanner, "build_result", fail)

    with pytest.raises(RuntimeError, match="result failed"):
        scanner.scan("https://example.com", consent=True)

    assert response.closed is True


@pytest.mark.parametrize(
    "consent",
    [False, None, 0, "", "yes"],
)
def test_scan_rejects_non_true_consent(consent):
    with pytest.raises(PermissionError):
        scanner.scan("https://example.com", consent=consent)


def test_scan_rejects_scheme_less_empty_target():
    with pytest.raises(ValueError):
        scanner.scan("", consent=True)


def test_scan_rejects_scheme_less_path_without_hostname():
    with pytest.raises(ValueError, match="Invalid target hostname"):
        scanner.scan("/", consent=True)
