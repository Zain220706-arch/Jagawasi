import socket

import pytest

from jagawasi import api


@pytest.fixture
def client():
    api.app.config["TESTING"] = True
    return api.app.test_client()


def public_dns(monkeypatch, addresses=None):
    if addresses is None:
        addresses = ["93.184.216.34"]

    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
        for ip in addresses
    ]

    monkeypatch.setattr(
        api.socket,
        "getaddrinfo",
        lambda *args, **kwargs: records,
    )


def post_scan(client, payload):
    return client.post("/api/scan", json=payload)


def test_health_returns_service_name(client):
    response = client.get("/health")
    assert response.json["service"] == "Jagawasi API"


def test_health_returns_exact_status(client):
    response = client.get("/health")
    assert response.json == {
        "status": "ok",
        "service": "Jagawasi API",
    }


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_validate_target_uses_default_port(monkeypatch, scheme):
    captured = {}

    def fake_dns(host, port, **kwargs):
        captured["host"] = host
        captured["port"] = port
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ]

    monkeypatch.setattr(api.socket, "getaddrinfo", fake_dns)

    url = f"{scheme}://example.com"
    assert api.validate_target(url) == url
    assert captured["port"] == (443 if scheme == "https" else 80)


@pytest.mark.parametrize("port", [80, 443])
def test_validate_target_accepts_allowed_ports(monkeypatch, port):
    public_dns(monkeypatch)
    url = f"https://example.com:{port}"
    assert api.validate_target(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:22",
        "https://example.com:8080",
        "http://example.com:3000",
    ],
)
def test_validate_target_rejects_other_ports(url):
    with pytest.raises(ValueError, match="Port tidak diperbolehkan"):
        api.validate_target(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:invalid",
        "https://example.com:99999",
        "https://[invalid-ipv6]/",
    ],
)
def test_validate_target_rejects_malformed_authority(url):
    with pytest.raises(ValueError):
        api.validate_target(url)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.com",
        "//example.com/path",
    ],
)
def test_validate_target_rejects_non_http_schemes(url):
    with pytest.raises(ValueError):
        api.validate_target(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.",
        "https://LOCALHOST",
        "https://service.localhost",
        "http://test.localhost.",
    ],
)
def test_validate_target_rejects_localhost_variants(url):
    with pytest.raises(ValueError, match="Target lokal"):
        api.validate_target(url)


def test_validate_target_normalizes_dns_lookup_hostname(monkeypatch):
    captured = {}

    def fake_dns(host, port, **kwargs):
        captured["host"] = host
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ]

    monkeypatch.setattr(api.socket, "getaddrinfo", fake_dns)

    api.validate_target("https://EXAMPLE.COM.")
    assert captured["host"] == "example.com"


def test_validate_target_rejects_private_second_dns_answer(monkeypatch):
    public_dns(monkeypatch, ["93.184.216.34", "10.0.0.5"])

    with pytest.raises(ValueError, match="IP privat"):
        api.validate_target("https://example.com")


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "0.0.0.0",
    ],
)
def test_validate_target_rejects_non_global_addresses(monkeypatch, ip):
    public_dns(monkeypatch, [ip])

    with pytest.raises(ValueError, match="IP privat"):
        api.validate_target("https://example.com")


def test_validate_target_accepts_multiple_public_dns_answers(monkeypatch):
    public_dns(monkeypatch, ["93.184.216.34", "8.8.8.8"])

    assert api.validate_target("https://example.com") == "https://example.com"


def test_validate_target_rejects_empty_dns_answer(monkeypatch):
    monkeypatch.setattr(api.socket, "getaddrinfo", lambda *a, **k: [])

    assert api.validate_target("https://example.com") == "https://example.com"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"url": "https://example.com"},
        {"url": "https://example.com", "consent": False},
        {"url": "https://example.com", "consent": 1},
        {"url": "https://example.com", "consent": "true"},
        {"url": "https://example.com", "consent": None},
    ],
)
def test_scan_endpoint_rejects_missing_or_invalid_consent(client, payload):
    response = post_scan(client, payload)

    assert response.status_code == 400
    assert response.json["error"] == "Persetujuan pemindaian diperlukan."


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        ["https://example.com", True],
        "https://example.com",
        123,
        True,
    ],
)
def test_scan_endpoint_rejects_non_object_json(client, payload):
    response = post_scan(client, payload)

    assert response.status_code == 400
    assert "error" in response.json


def test_scan_endpoint_rejects_invalid_json(client):
    response = client.post(
        "/api/scan",
        data="{invalid-json",
        content_type="application/json",
    )

    assert response.status_code == 400
    assert "error" in response.json


def test_scan_endpoint_rejects_unsupported_content_type(client):
    response = client.post(
        "/api/scan",
        data="url=https://example.com&consent=true",
        content_type="application/x-www-form-urlencoded",
    )

    assert response.status_code == 400


def test_scan_endpoint_rejects_oversized_request(client):
    response = client.post(
        "/api/scan",
        data=" " * 5000,
        content_type="application/json",
    )

    assert response.status_code == 413


def test_scan_endpoint_passes_expected_arguments(client, monkeypatch):
    public_dns(monkeypatch)
    captured = {}

    def fake_scan(target, **kwargs):
        captured["target"] = target
        captured.update(kwargs)
        return {"target": target, "findings": []}

    monkeypatch.setattr(api, "scan", fake_scan)

    response = post_scan(
        client,
        {"url": " https://example.com ", "consent": True},
    )

    assert response.status_code == 200
    assert captured == {
        "target": "https://example.com",
        "consent": True,
        "timeout": api.SCAN_TIMEOUT,
    }


def test_scan_endpoint_returns_scan_result_unchanged(client, monkeypatch):
    public_dns(monkeypatch)
    expected = {
        "target": "https://example.com",
        "score": 85,
        "findings": [{"severity": "low"}],
    }

    monkeypatch.setattr(api, "scan", lambda *a, **k: expected)

    response = post_scan(
        client,
        {"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 200
    assert response.json == expected


def test_scan_endpoint_handles_value_error_from_scan(client, monkeypatch):
    public_dns(monkeypatch)

    def fail(*args, **kwargs):
        raise ValueError("Invalid scan input")

    monkeypatch.setattr(api, "scan", fail)

    response = post_scan(
        client,
        {"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert response.json["error"] == "Invalid scan input"


def test_scan_endpoint_handles_permission_error(client, monkeypatch):
    public_dns(monkeypatch)

    def fail(*args, **kwargs):
        raise PermissionError("Not authorized")

    monkeypatch.setattr(api, "scan", fail)

    response = post_scan(
        client,
        {"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert response.json["error"] == "Not authorized"


def test_scan_endpoint_does_not_call_scan_for_invalid_target(client, monkeypatch):
    called = []

    monkeypatch.setattr(
        api,
        "scan",
        lambda *a, **k: called.append(True),
    )

    response = post_scan(
        client,
        {"url": "ftp://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert called == []


def test_scan_endpoint_does_not_call_scan_without_consent(client, monkeypatch):
    called = []

    monkeypatch.setattr(
        api,
        "scan",
        lambda *a, **k: called.append(True),
    )

    response = post_scan(
        client,
        {"url": "https://example.com", "consent": False},
    )

    assert response.status_code == 400
    assert called == []
