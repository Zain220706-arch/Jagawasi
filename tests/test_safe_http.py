import pytest

import jagawasi.safe_http as safe_http


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://169.254.169.254",
        "http://localhost",
        "http://internal.localhost",
        "http://[::1]",
        "ftp://example.com",
        "http://user:pass@example.com",
        "http://example.com:8080",
    ],
)
def test_rejects_unsafe_urls(url):
    with pytest.raises(ValueError):
        safe_http.validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "x" * 2049,
        "not-a-valid-url",
    ],
)
def test_rejects_invalid_urls(url):
    with pytest.raises(ValueError):
        safe_http.validate_url(url)


def test_accepts_public_domain(monkeypatch):
    monkeypatch.setattr(
        safe_http,
        "resolve_public_ips",
        lambda hostname, port: ["93.184.216.34"],
    )

    scheme, hostname, port = safe_http.validate_url(
        "https://example.com"
    )

    assert scheme == "https"
    assert hostname == "example.com"
    assert port == 443


def test_rejects_dns_with_private_address(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [
            (2, 1, 6, "", ("93.184.216.34", port)),
            (2, 1, 6, "", ("192.168.1.10", port)),
        ]

    monkeypatch.setattr(
        safe_http.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(ValueError):
        safe_http.resolve_public_ips("example.com", 443)


def test_accepts_public_dns_address(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [
            (2, 1, 6, "", ("93.184.216.34", port)),
        ]

    monkeypatch.setattr(
        safe_http.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    result = safe_http.resolve_public_ips("example.com", 443)

    assert result == ["93.184.216.34"]
