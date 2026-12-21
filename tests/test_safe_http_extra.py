import ipaddress
import pytest
import requests

import jagawasi.safe_http as sh


PUBLIC_IP = "93.184.216.34"


def dns_record(ip, port=443):
    return (2, 1, 6, "", (ip, port))


# DNS resolution

def test_resolve_literal_public_ipv4():
    assert sh.resolve_public_ips(PUBLIC_IP, 443) == [PUBLIC_IP]


def test_resolve_literal_public_ipv6():
    ip = "2606:4700:4700::1111"
    assert sh.resolve_public_ips(ip, 443) == [str(ipaddress.ip_address(ip))]


@pytest.mark.parametrize("ip", [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.1.1",
    "0.0.0.0",
    "::1",
    "fc00::1",
    "fe80::1",
])
def test_resolve_rejects_nonpublic_literal_ips(ip):
    with pytest.raises(ValueError, match="nonpublik"):
        sh.resolve_public_ips(ip, 443)


def test_resolve_dns_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise sh.socket.gaierror("DNS failure")

    monkeypatch.setattr(sh.socket, "getaddrinfo", fail)

    with pytest.raises(ValueError, match="Domain tidak dapat ditemukan"):
        sh.resolve_public_ips("missing.example", 443)


def test_resolve_empty_dns_results(monkeypatch):
    monkeypatch.setattr(sh.socket, "getaddrinfo", lambda *a, **k: [])

    with pytest.raises(ValueError, match="tidak memiliki alamat"):
        sh.resolve_public_ips("empty.example", 443)


def test_resolve_deduplicates_addresses(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda host, port, type: [
            dns_record(PUBLIC_IP, port),
            dns_record(PUBLIC_IP, port),
        ],
    )

    assert sh.resolve_public_ips("example.com", 443) == [PUBLIC_IP]


def test_resolve_returns_multiple_public_addresses(monkeypatch):
    monkeypatch.setattr(
        sh.socket,
        "getaddrinfo",
        lambda host, port, type: [
            dns_record("93.184.216.34", port),
            dns_record("1.1.1.1", port),
        ],
    )

    assert sh.resolve_public_ips("example.com", 443) == [
        "93.184.216.34",
        "1.1.1.1",
    ]


def test_resolve_passes_hostname_and_port_to_dns(monkeypatch):
    calls = []

    def fake(host, port, type):
        calls.append((host, port, type))
        return [dns_record(PUBLIC_IP, port)]

    monkeypatch.setattr(sh.socket, "getaddrinfo", fake)
    sh.resolve_public_ips("example.com", 8443)

    assert calls == [("example.com", 8443, sh.socket.SOCK_STREAM)]


# URL validation

@pytest.mark.parametrize("url", [
    "https://",
    "http://",
    "https:///path",
    "https://user@example.com",
    "https://:password@example.com",
    "file:///etc/passwd",
    "//example.com",
    "mailto:test@example.com",
])
def test_validate_url_rejects_malformed_urls(url):
    with pytest.raises(ValueError):
        sh.validate_url(url)


@pytest.mark.parametrize("url,expected", [
    ("http://example.com", ("http", "example.com", 80)),
    ("https://example.com", ("https", "example.com", 443)),
    ("http://example.com:80", ("http", "example.com", 80)),
])
def test_validate_url_accepts_valid_public_targets(monkeypatch, url, expected):
    monkeypatch.setattr(
        sh,
        "resolve_public_ips",
        lambda hostname, port: [PUBLIC_IP],
    )

    assert sh.validate_url(url) == expected


def test_validate_url_normalizes_hostname(monkeypatch):
    monkeypatch.setattr(
        sh,
        "resolve_public_ips",
        lambda hostname, port: [PUBLIC_IP],
    )

    assert sh.validate_url("HTTPS://Example.COM.") == (
        "https",
        "example.com",
        443,
    )


def test_validate_url_rejects_empty_string():
    with pytest.raises(ValueError):
        sh.validate_url("")


def test_validate_url_rejects_url_over_limit():
    with pytest.raises(ValueError):
        sh.validate_url("https://example.com/" + "a" * 2050)


def test_validate_url_propagates_dns_validation_error(monkeypatch):
    def fail(*args):
        raise ValueError("DNS blocked")

    monkeypatch.setattr(sh, "resolve_public_ips", fail)

    with pytest.raises(ValueError, match="DNS blocked"):
        sh.validate_url("https://example.com")


# IP-pinned adapter

def test_adapter_rejects_proxy():
    adapter = sh.PinnedIPAdapter("example.com", 443, "https", PUBLIC_IP)

    with pytest.raises(ValueError, match="Proxy"):
        adapter.get_connection("https://example.com", proxies={"https": "http://proxy"})


def test_adapter_creates_http_pool(monkeypatch):
    calls = []

    def fake_pool(**kwargs):
        calls.append(kwargs)
        return "http-pool"

    monkeypatch.setattr(sh, "HTTPConnectionPool", fake_pool)

    adapter = sh.PinnedIPAdapter("example.com", 80, "http", PUBLIC_IP)

    assert adapter.get_connection("http://example.com") == "http-pool"
    assert calls[0]["host"] == PUBLIC_IP
    assert calls[0]["port"] == 80


def test_adapter_creates_https_pool(monkeypatch):
    calls = []

    def fake_pool(**kwargs):
        calls.append(kwargs)
        return "https-pool"

    monkeypatch.setattr(sh, "HTTPSConnectionPool", fake_pool)

    adapter = sh.PinnedIPAdapter("example.com", 443, "https", PUBLIC_IP)

    assert adapter.get_connection("https://example.com") == "https-pool"
    assert calls[0]["host"] == PUBLIC_IP
    assert calls[0]["server_hostname"] == "example.com"
    assert calls[0]["assert_hostname"] == "example.com"


def test_adapter_sets_http_host_header(monkeypatch):
    captured = {}

    def fake_send(self, request, **kwargs):
        captured["host"] = request.headers.get("Host")
        return "sent"

    monkeypatch.setattr(sh.HTTPAdapter, "send", fake_send)

    adapter = sh.PinnedIPAdapter("example.com", 80, "http", PUBLIC_IP)
    request = requests.Request("GET", "http://example.com").prepare()

    assert adapter.send(request) == "sent"
    assert captured["host"] == "example.com"


def test_adapter_sets_https_custom_port_header(monkeypatch):
    captured = {}

    def fake_send(self, request, **kwargs):
        captured["host"] = request.headers.get("Host")
        return "sent"

    monkeypatch.setattr(sh.HTTPAdapter, "send", fake_send)

    adapter = sh.PinnedIPAdapter("example.com", 443, "https", PUBLIC_IP)
    request = requests.Request("GET", "https://example.com").prepare()
    adapter.send(request)

    assert captured["host"] == "example.com"


def test_adapter_sets_nondefault_port_header(monkeypatch):
    captured = {}

    def fake_send(self, request, **kwargs):
        captured["host"] = request.headers.get("Host")
        return "sent"

    monkeypatch.setattr(sh.HTTPAdapter, "send", fake_send)

    adapter = sh.PinnedIPAdapter("example.com", 80, "https", PUBLIC_IP)
    request = requests.Request("GET", "https://example.com").prepare()
    adapter.send(request)

    assert captured["host"] == "example.com:80"


# safe_get response handling

class Response:
    def __init__(self, status=200, headers=None, chunks=None):
        self.status_code = status
        self.headers = headers or {}
        self.chunks = chunks or []
        self.closed = False
        self._content = b""
        self._content_consumed = False

    def iter_content(self, chunk_size=16384):
        yield from self.chunks

    def close(self):
        self.closed = True


class Session:
    responses = []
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
        return self.responses.pop(0)

    def close(self):
        self.closed = True


@pytest.fixture
def mocked_http(monkeypatch):
    Session.responses = []
    Session.instances = []

    monkeypatch.setattr(sh.requests, "Session", Session)
    monkeypatch.setattr(
        sh,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            [PUBLIC_IP],
        ),
    )

    return Session


def test_safe_get_returns_empty_body(mocked_http):
    response = Response(chunks=[])
    mocked_http.responses = [response]

    result = sh.safe_get("https://example.com")

    assert result._content == b""


def test_safe_get_returns_exact_max_bytes(mocked_http):
    response = Response(chunks=[b"12345"])
    mocked_http.responses = [response]

    result = sh.safe_get("https://example.com", max_bytes=5)

    assert result._content == b"12345"


def test_safe_get_combines_multiple_chunks(mocked_http):
    response = Response(chunks=[b"abc", b"def", b"ghi"])
    mocked_http.responses = [response]

    result = sh.safe_get("https://example.com")

    assert result._content == b"abcdefghi"


def test_safe_get_marks_content_consumed(mocked_http):
    response = Response(chunks=[b"OK"])
    mocked_http.responses = [response]

    result = sh.safe_get("https://example.com")

    assert result._content_consumed is True


def test_safe_get_uses_streaming_and_disables_redirects(mocked_http):
    response = Response()
    mocked_http.responses = [response]

    sh.safe_get("https://example.com")

    kwargs = mocked_http.instances[0].last_kwargs

    assert kwargs["stream"] is True
    assert kwargs["allow_redirects"] is False


def test_safe_get_passes_timeout(mocked_http):
    mocked_http.responses = [Response()]

    sh.safe_get("https://example.com", timeout=7)

    assert mocked_http.instances[0].last_kwargs["timeout"] == 7


def test_safe_get_passes_user_agent(mocked_http):
    mocked_http.responses = [Response()]

    sh.safe_get("https://example.com")

    headers = mocked_http.instances[0].last_kwargs["headers"]

    assert headers["User-Agent"] == "Jagawasi/1.0"


def test_safe_get_closes_session_after_success(mocked_http):
    mocked_http.responses = [Response()]

    sh.safe_get("https://example.com")

    assert mocked_http.instances[0].closed is True


def test_safe_get_closes_session_after_request_exception(mocked_http):
    class BrokenSession(Session):
        def get(self, *args, **kwargs):
            raise requests.Timeout("timeout")

    monkeypatch = mocked_http
    original = sh.requests.Session
    sh.requests.Session = BrokenSession

    try:
        with pytest.raises(requests.Timeout):
            sh.safe_get("https://example.com")

        assert BrokenSession.instances[-1].closed is True
    finally:
        sh.requests.Session = original


def test_safe_get_returns_redirect_without_location(mocked_http):
    response = Response(status=302)
    mocked_http.responses = [response]

    result = sh.safe_get("https://example.com")

    assert result is response


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_safe_get_handles_redirect_status_without_location(mocked_http, status):
    response = Response(status=status)
    mocked_http.responses = [response]

    assert sh.safe_get("https://example.com") is response


def test_safe_get_returns_redirect_at_limit_when_requested(mocked_http):
    response = Response(
        status=302,
        headers={"Location": "https://other.example"},
    )
    mocked_http.responses = [response]

    result = sh.safe_get(
        "https://example.com",
        max_redirects=0,
        return_redirect=True,
    )

    assert result is response


def test_safe_get_closes_response_when_redirect_limit_exceeded(mocked_http):
    response = Response(
        status=302,
        headers={"Location": "https://other.example"},
    )
    mocked_http.responses = [response]

    with pytest.raises(ValueError, match="Batas redirect"):
        sh.safe_get("https://example.com", max_redirects=0)

    assert response.closed is True


def test_safe_get_revalidates_redirect_destination(mocked_http, monkeypatch):
    response1 = Response(
        status=302,
        headers={"Location": "https://other.example"},
    )
    response2 = Response(chunks=[b"OK"])
    mocked_http.responses = [response1, response2]

    visited = []

    def validate(url):
        visited.append(url)
        return ("https", "example.com", 443, [PUBLIC_IP])

    monkeypatch.setattr(sh, "_validate_and_resolve", validate)

    sh.safe_get("https://example.com")

    assert visited == [
        "https://example.com",
        "https://other.example",
    ]


@pytest.mark.parametrize("kwargs", [
    {"max_redirects": -1},
    {"max_bytes": -1},
    {"timeout": 0},
    {"timeout": -5},
])
def test_safe_get_rejects_invalid_connection_settings(kwargs):
    with pytest.raises(ValueError, match="Parameter koneksi"):
        sh.safe_get("https://example.com", **kwargs)


def test_safe_get_rejects_invalid_redirect_destination(mocked_http, monkeypatch):
    response = Response(
        status=302,
        headers={"Location": "https://other.example"},
    )
    mocked_http.responses = [response]

    def validate(url):
        if "other.example" in url:
            raise ValueError("Private IP blocked")
        return ("https", "example.com", 443, [PUBLIC_IP])

    monkeypatch.setattr(sh, "_validate_and_resolve", validate)

    with pytest.raises(ValueError, match="Private IP blocked"):
        sh.safe_get("https://example.com")


def test_safe_get_uses_first_validated_ip(mocked_http, monkeypatch):
    mocked_http.responses = [Response()]

    monkeypatch.setattr(
        sh,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            ["1.1.1.1", "8.8.8.8"],
        ),
    )

    sh.safe_get("https://example.com")

    adapter = mocked_http.instances[0].mounted[0][1]

    assert adapter.ip == "1.1.1.1"


def test_safe_get_mounts_adapter_for_scheme(mocked_http):
    mocked_http.responses = [Response()]

    sh.safe_get("https://example.com")

    assert mocked_http.instances[0].mounted[0][0] == "https://"


def test_safe_get_closes_response_after_oversize(mocked_http):
    response = Response(chunks=[b"123456"])
    mocked_http.responses = [response]

    with pytest.raises(ValueError, match="Ukuran respons"):
        sh.safe_get("https://example.com", max_bytes=5)

    assert response.closed is True
