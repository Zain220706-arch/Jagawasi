import ipaddress
import pytest

import jagawasi.safe_http as sh


PUBLIC_IP = "93.184.216.34"


def dns_record(ip, port=443):
    return (2, 1, 6, "", (ip, port))


# 1. DNS rejects mixed public/private records.
def test_dns_rejects_mixed_public_and_private_records(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda *a, **k: [
            dns_record(PUBLIC_IP),
            dns_record("10.0.0.5"),
        ],
    )
    with pytest.raises(ValueError, match="nonpublik"):
        sh.resolve_public_ips("mixed.example", 443)


# 2. IPv4-mapped IPv6 must not bypass private-IP filtering.
def test_dns_rejects_ipv4_mapped_private_ipv6():
    with pytest.raises(ValueError, match="nonpublik"):
        sh.resolve_public_ips("::ffff:192.168.1.10", 443)


# 3. Multicast addresses are not valid public targets.
def test_dns_rejects_multicast_literal():
    with pytest.raises(ValueError, match="nonpublik"):
        sh.resolve_public_ips("224.0.0.1", 443)


# 4. Public IPv6 literal is accepted and normalized.
def test_dns_accepts_public_ipv6_literal():
    address = "2606:4700:4700:0:0:0:0:1111"
    result = sh.resolve_public_ips(address, 443)
    assert result == [str(ipaddress.ip_address(address))]


# 5. Public IPv6 DNS records are accepted.
def test_dns_accepts_public_ipv6_dns_record(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda *a, **k: [dns_record("2606:4700:4700::1111")],
    )
    assert sh.resolve_public_ips("ipv6.example", 443) == [
        "2606:4700:4700::1111"
    ]


# 6. DNS result order is preserved after duplicate removal.
def test_dns_preserves_unique_address_order(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda *a, **k: [
            dns_record("1.1.1.1"),
            dns_record("8.8.8.8"),
            dns_record("1.1.1.1"),
        ],
    )
    assert sh.resolve_public_ips("ordered.example", 443) == [
        "1.1.1.1",
        "8.8.8.8",
    ]


# 7. Hostname is normalized to lowercase.
def test_url_normalizes_uppercase_hostname(monkeypatch):
    monkeypatch.setattr(
        sh,
        "resolve_public_ips",
        lambda *a: [PUBLIC_IP],
    )
    assert sh.validate_url("https://EXAMPLE.COM") == (
        "https",
        "example.com",
        443,
    )


# 8. Trailing DNS dot is removed.
def test_url_removes_trailing_hostname_dot(monkeypatch):
    monkeypatch.setattr(
        sh,
        "resolve_public_ips",
        lambda *a: [PUBLIC_IP],
    )
    assert sh.validate_url("https://example.com.") == (
        "https",
        "example.com",
        443,
    )


# 9. Nested localhost names are rejected.
def test_url_rejects_nested_localhost_hostname():
    with pytest.raises(ValueError, match="lokal"):
        sh.validate_url("http://service.internal.localhost")


# 10. Explicit default HTTP port is accepted.
def test_url_accepts_explicit_default_http_port(monkeypatch):
    monkeypatch.setattr(
        sh,
        "resolve_public_ips",
        lambda *a: [PUBLIC_IP],
    )
    assert sh.validate_url("http://example.com:80") == (
        "http",
        "example.com",
        80,
    )


class FakeResponse:
    def __init__(self, status=200, headers=None, chunks=None, error=None):
        self.status_code = status
        self.headers = headers or {}
        self.chunks = chunks or []
        self.error = error
        self.closed = False
        self._content = b""
        self._content_consumed = False

    def iter_content(self, chunk_size=16384):
        for chunk in self.chunks:
            yield chunk
        if self.error:
            raise self.error

    def close(self):
        self.closed = True


def install_fake_http(monkeypatch, responses, validator=None):
    class FakeSession:
        instances = []

        def __init__(self):
            self.trust_env = True
            self.mounted = []
            self.closed = False
            self.__class__.instances.append(self)

        def mount(self, prefix, adapter):
            self.mounted.append((prefix, adapter))

        def get(self, *args, **kwargs):
            self.last_args = args
            self.last_kwargs = kwargs
            return responses.pop(0)

        def close(self):
            self.closed = True

    monkeypatch.setattr(sh.requests, "Session", FakeSession)

    if validator is None:
        validator = lambda url: ("https", "example.com", 443, [PUBLIC_IP])

    monkeypatch.setattr(sh, "_validate_and_resolve", validator)
    return FakeSession


# 11. Environment proxy settings are disabled.
def test_safe_get_disables_environment_proxy(monkeypatch):
    fake = install_fake_http(monkeypatch, [FakeResponse()])
    sh.safe_get("https://example.com")
    assert fake.instances[0].trust_env is False


# 12. Adapter receives the validated hostname, port and IP.
def test_safe_get_adapter_uses_validated_connection_details(monkeypatch):
    fake = install_fake_http(
        monkeypatch,
        [FakeResponse()],
        lambda url: ("https", "target.example", 443, ["1.1.1.1"]),
    )
    sh.safe_get("https://target.example")

    adapter = fake.instances[0].mounted[0][1]
    assert adapter.hostname == "target.example"
    assert adapter.port == 443
    assert adapter.ip == "1.1.1.1"


# 13. Session is closed if streaming raises an exception.
def test_safe_get_closes_session_when_streaming_fails(monkeypatch):
    fake = install_fake_http(
        monkeypatch,
        [FakeResponse(error=RuntimeError("stream failed"))],
    )
    with pytest.raises(RuntimeError, match="stream failed"):
        sh.safe_get("https://example.com")

    assert fake.instances[0].closed is True


# 14. Relative redirect is resolved against the current URL.
def test_safe_get_resolves_relative_redirect(monkeypatch):
    first = FakeResponse(
        status=302,
        headers={"Location": "/next"},
    )
    second = FakeResponse(chunks=[b"OK"])
    visited = []

    def validate(url):
        visited.append(url)
        return ("https", "example.com", 443, [PUBLIC_IP])

    install_fake_http(monkeypatch, [first, second], validate)
    result = sh.safe_get("https://example.com/start")

    assert result._content == b"OK"
    assert visited == [
        "https://example.com/start",
        "https://example.com/next",
    ]


# 15. Every redirect hop is independently validated.
def test_safe_get_validates_each_redirect_hop(monkeypatch):
    first = FakeResponse(
        status=302,
        headers={"Location": "https://second.example/path"},
    )
    second = FakeResponse(
        status=302,
        headers={"Location": "https://third.example/path"},
    )
    third = FakeResponse(chunks=[b"done"])
    visited = []

    def validate(url):
        visited.append(url)
        host = url.split("/")[2]
        return ("https", host, 443, [PUBLIC_IP])

    install_fake_http(monkeypatch, [first, second, third], validate)
    sh.safe_get("https://first.example", max_redirects=2)

    assert visited == [
        "https://first.example",
        "https://second.example/path",
        "https://third.example/path",
    ]


# 16. Redirect across schemes mounts a new adapter for the new scheme.
def test_safe_get_remounts_adapter_after_scheme_change(monkeypatch):
    first = FakeResponse(
        status=302,
        headers={"Location": "http://example.com/next"},
    )
    second = FakeResponse(chunks=[b"OK"])

    fake = install_fake_http(
        monkeypatch,
        [first, second],
        lambda url: (
            "https" if url.startswith("https:") else "http",
            "example.com",
            443 if url.startswith("https:") else 80,
            [PUBLIC_IP],
        ),
    )
    sh.safe_get("https://example.com")

    prefixes = [
        prefix
        for session in fake.instances
        for prefix, adapter in session.mounted
    ]
    assert prefixes == ["https://", "http://"]


# 17. Exactly the configured number of redirects is allowed.
def test_safe_get_allows_exact_redirect_limit(monkeypatch):
    first = FakeResponse(
        status=302,
        headers={"Location": "https://example.com/next"},
    )
    second = FakeResponse(chunks=[b"OK"])

    install_fake_http(monkeypatch, [first, second])
    result = sh.safe_get("https://example.com", max_redirects=1)

    assert result._content == b"OK"


# 18. Redirects beyond the configured limit are rejected.
def test_safe_get_rejects_redirects_beyond_limit(monkeypatch):
    first = FakeResponse(
        status=302,
        headers={"Location": "https://example.com/second"},
    )
    second = FakeResponse(
        status=302,
        headers={"Location": "https://example.com/third"},
    )

    install_fake_http(monkeypatch, [first, second])
    with pytest.raises(ValueError, match="Batas redirect"):
        sh.safe_get("https://example.com", max_redirects=1)

    assert second.closed is True


# 19. Response size limit applies across multiple chunks.
def test_safe_get_enforces_cumulative_chunk_size_limit(monkeypatch):
    response = FakeResponse(chunks=[b"123", b"456"])
    install_fake_http(monkeypatch, [response])

    with pytest.raises(ValueError, match="Ukuran respons"):
        sh.safe_get("https://example.com", max_bytes=5)

    assert response.closed is True


# 20. A zero-byte limit permits an empty response body.
def test_safe_get_accepts_empty_body_with_zero_byte_limit(monkeypatch):
    install_fake_http(monkeypatch, [FakeResponse(chunks=[])])
    result = sh.safe_get("https://example.com", max_bytes=0)

    assert result._content == b""
    assert result._content_consumed is True
