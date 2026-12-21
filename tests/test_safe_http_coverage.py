import pytest
import jagawasi.safe_http as sh


def test_resolve_dns_invalid_ip_address(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("invalid-ip", 443))]
    )

    with pytest.raises(ValueError):
        sh.resolve_public_ips("example.com", 443)


def test_safe_get_redirect_limit_with_location(monkeypatch):
    class Response:
        status_code = 302
        headers = {"Location": "https://example.org"}

        def close(self):
            self.closed = True

    response = Response()
    response.closed = False

    class Session:
        def __init__(self):
            self.trust_env = True

        def mount(self, *args):
            pass

        def get(self, *args, **kwargs):
            return response

        def close(self):
            pass

    monkeypatch.setattr(sh.requests, "Session", Session)
    monkeypatch.setattr(
        sh,
        "_validate_and_resolve",
        lambda url: ("https", "example.com", 443, ["93.184.216.34"])
    )

    result = sh.safe_get(
        "https://example.com",
        max_redirects=0,
        return_redirect=True,
    )

    assert result is response
    assert response.closed is False


def test_safe_get_closes_response_when_max_bytes_exceeded(monkeypatch):
    class Response:
        status_code = 200
        headers = {}

        def __init__(self):
            self.closed = False

        def iter_content(self, chunk_size):
            yield b"12345"

        def close(self):
            self.closed = True

    response = Response()

    class Session:
        def __init__(self):
            self.trust_env = True
            self.closed = False

        def mount(self, *args):
            pass

        def get(self, *args, **kwargs):
            return response

        def close(self):
            self.closed = True

    session = Session()

    monkeypatch.setattr(sh.requests, "Session", lambda: session)
    monkeypatch.setattr(
        sh,
        "_validate_and_resolve",
        lambda url: ("https", "example.com", 443, ["93.184.216.34"]),
    )

    with pytest.raises(ValueError, match="Ukuran respons melebihi batas"):
        sh.safe_get("https://example.com", max_bytes=4)

    assert response.closed is True
    assert session.closed is True

import pytest
import jagawasi.safe_http as safe_http


@pytest.mark.parametrize("url", [
    "https://example.com:invalid",
    "https://example.com:99999",
    "https://[invalid]",
    "https://[::1",
])
def test_validate_resolve_rejects_malformed_url_formats(url):
    with pytest.raises(ValueError, match="Format URL tidak valid"):
        safe_http._validate_and_resolve(url)


def test_validate_resolve_preserves_original_parse_error():
    with pytest.raises(ValueError) as exc:
        safe_http._validate_and_resolve("https://example.com:invalid")

    assert exc.value.__cause__ is not None
    assert isinstance(exc.value.__cause__, ValueError)


def test_safe_get_fallback_when_redirect_loop_does_not_iterate(monkeypatch):
    monkeypatch.setattr(safe_http, "range", lambda *args: [], raising=False)

    with pytest.raises(ValueError, match="Batas redirect terlampaui"):
        safe_http.safe_get("https://example.com")

