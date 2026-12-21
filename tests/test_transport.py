import pytest

from jagawasi.checks import transport


class FakeResponse:
    def __init__(self, status_code=301, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.closed = False

    def close(self):
        self.closed = True


def test_redirect_accepts_same_host_https(monkeypatch):
    response = FakeResponse(
        301,
        {"Location": "https://example.com/login"},
    )
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_redirect("example.com")

    assert result.status == "pass"
    assert response.closed


@pytest.mark.parametrize(
    "location",
    [
        "https://example.com:8443/",
        "https://user:password@example.com/",
        "https://attacker.example/",
        "http://example.com/",
        "//attacker.example/",
    ],
)
def test_redirect_rejects_unsafe_destination(monkeypatch, location):
    response = FakeResponse(301, {"Location": location})
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_redirect("example.com")

    assert result.status == "fail"
    assert response.closed


def test_redirect_rejects_missing_location(monkeypatch):
    response = FakeResponse(301)
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_redirect("example.com")

    assert result.status == "fail"
    assert response.closed


@pytest.mark.parametrize("status", [200, 201, 400, 404, 500])
def test_redirect_rejects_non_redirect_status(monkeypatch, status):
    response = FakeResponse(status, {"Location": "https://example.com"})
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_redirect("example.com")

    assert result.status == "fail"
    assert response.closed


def test_redirect_handles_safe_get_error(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("network error")

    monkeypatch.setattr(transport, "safe_get", fail)

    result = transport.check_redirect("example.com")

    assert result.status == "fail"


def test_security_txt_accepts_contact_field(monkeypatch):
    response = FakeResponse(
        200,
        text="Contact: mailto:security@example.com\n",
    )
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_security_txt("https://example.com")

    assert result.status == "pass"
    assert response.closed


@pytest.mark.parametrize(
    "body",
    [
        "",
        "This website has no security contact.",
        "Contact information is available elsewhere.",
        "Policy: security reporting",
    ],
)
def test_security_txt_rejects_missing_contact_field(monkeypatch, body):
    response = FakeResponse(200, text=body)
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_security_txt("https://example.com")

    assert result.status == "fail"
    assert response.closed


def test_security_txt_rejects_non_200_status(monkeypatch):
    response = FakeResponse(
        404,
        text="Contact: mailto:security@example.com",
    )
    monkeypatch.setattr(
        transport, "safe_get", lambda *a, **kw: response
    )

    result = transport.check_security_txt("https://example.com")

    assert result.status == "fail"
    assert response.closed


def test_security_txt_handles_safe_get_error(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("network error")

    monkeypatch.setattr(transport, "safe_get", fail)

    result = transport.check_security_txt("https://example.com")

    assert result.status == "fail"
