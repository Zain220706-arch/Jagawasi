from jagawasi.safe_http import safe_get
import jagawasi.safe_http as safe_http


class FakeResponse:
    status_code = 200
    headers = {}
    url = "https://example.com"

    def iter_content(self, chunk_size=16384):
        yield b"OK"

    def close(self):
        pass


class FakeSession:
    def __init__(self):
        self.trust_env = True

    def mount(self, prefix, adapter):
        pass

    def get(self, *args, **kwargs):
        return FakeResponse()

    def close(self):
        pass


def test_safe_get_resolves_dns_once(monkeypatch):
    calls = []

    def fake_resolve(hostname, port):
        calls.append((hostname, port))
        return ["93.184.216.34"]

    monkeypatch.setattr(
        safe_http,
        "resolve_public_ips",
        fake_resolve,
    )
    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    response = safe_get("https://example.com")

    assert response.status_code == 200
    assert calls == [("example.com", 443)]

import pytest


def test_dns_rejects_private_ip(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [
            (None, None, None, None, ("192.168.1.10", 443))
        ]

    monkeypatch.setattr(
        safe_http.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(ValueError, match="nonpublik"):
        safe_http.resolve_public_ips("example.com", 443)


def test_dns_rejects_empty_records(monkeypatch):
    monkeypatch.setattr(
        safe_http.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [],
    )

    with pytest.raises(ValueError, match="tidak memiliki alamat IP"):
        safe_http.resolve_public_ips("example.com", 443)


def test_dns_rejects_unresolvable_domain(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        raise safe_http.socket.gaierror("not found")

    monkeypatch.setattr(
        safe_http.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(ValueError, match="tidak dapat ditemukan"):
        safe_http.resolve_public_ips("example.com", 443)


def test_validate_url_rejects_credentials():
    with pytest.raises(ValueError, match="kredensial"):
        safe_http.validate_url("https://user:pass@example.com")


def test_validate_url_rejects_disallowed_port():
    with pytest.raises(ValueError, match="Port tidak diperbolehkan"):
        safe_http.validate_url("https://example.com:8080")
