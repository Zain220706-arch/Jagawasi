import socket
import pytest

from jagawasi import api


@pytest.fixture
def client():
    api.app.config["TESTING"] = True
    return api.app.test_client()


def fake_dns(monkeypatch, ip="93.184.216.34"):
    monkeypatch.setattr(
        api.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
        ],
    )


def test_api_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "ok"


def test_validate_target_accepts_https(monkeypatch):
    fake_dns(monkeypatch)
    assert api.validate_target("https://example.com") == "https://example.com"


def test_validate_target_accepts_http(monkeypatch):
    fake_dns(monkeypatch)
    assert api.validate_target("http://example.com") == "http://example.com"


@pytest.mark.parametrize("url", ["", "x" * 2049])
def test_validate_target_rejects_invalid_length(url):
    with pytest.raises(ValueError, match="URL tidak valid"):
        api.validate_target(url)


def test_validate_target_rejects_unsupported_scheme():
    with pytest.raises(ValueError, match="Hanya HTTP dan HTTPS"):
        api.validate_target("ftp://example.com")


def test_validate_target_rejects_credentials():
    with pytest.raises(ValueError, match="Format URL"):
        api.validate_target("https://user:pass@example.com")


def test_validate_target_rejects_disallowed_port():
    with pytest.raises(ValueError, match="Port tidak diperbolehkan"):
        api.validate_target("https://example.com:8080")


@pytest.mark.parametrize(
    "url",
    ["http://localhost", "http://test.localhost"],
)
def test_validate_target_rejects_localhost(url):
    with pytest.raises(ValueError, match="Target lokal"):
        api.validate_target(url)


def test_validate_target_rejects_private_ip(monkeypatch):
    fake_dns(monkeypatch, "192.168.1.10")
    with pytest.raises(ValueError, match="IP privat"):
        api.validate_target("https://example.com")


def test_validate_target_rejects_dns_failure(monkeypatch):
    def fail_dns(*args, **kwargs):
        raise socket.gaierror("DNS failure")

    monkeypatch.setattr(api.socket, "getaddrinfo", fail_dns)
    with pytest.raises(ValueError, match="Domain tidak dapat ditemukan"):
        api.validate_target("https://example.com")


def test_scan_endpoint_requires_consent(client):
    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 400


def test_scan_endpoint_success(client, monkeypatch):
    fake_dns(monkeypatch)
    monkeypatch.setattr(
        api, "scan", lambda *args, **kwargs: {"target": "https://example.com"}
    )

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 200
    assert response.json["target"] == "https://example.com"


def test_scan_endpoint_handles_scan_runtime_error(client, monkeypatch):
    fake_dns(monkeypatch)

    def fail_scan(*args, **kwargs):
        raise RuntimeError("Connection failed")

    monkeypatch.setattr(api, "scan", fail_scan)

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert "Connection failed" in response.json["error"]


def test_scan_endpoint_handles_unexpected_error(client, monkeypatch):
    fake_dns(monkeypatch)

    def fail_scan(*args, **kwargs):
        raise Exception("Unexpected")

    monkeypatch.setattr(api, "scan", fail_scan)

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 500
    assert response.json["error"] == "Pemindaian gagal diproses."

def test_scan_endpoint_handles_permission_error(client, monkeypatch):
    fake_dns(monkeypatch)

    def fail_scan(*args, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(api, "scan", fail_scan)

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert response.json["error"] == "Permission denied"


def test_scan_endpoint_handles_value_error(client, monkeypatch):
    monkeypatch.setattr(
        api,
        "validate_target",
        lambda url: (_ for _ in ()).throw(ValueError("Invalid target")),
    )

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400
    assert response.json["error"] == "Invalid target"
