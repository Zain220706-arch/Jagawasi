import pytest
import ssl

from jagawasi.checks import tls


def test_check_tls_rejects_private_ip(monkeypatch):
    monkeypatch.setattr(
        tls,
        "resolve_public_ips",
        lambda host, port: (_ for _ in ()).throw(
            ValueError("IP privat ditolak")
        ),
    )

    results = tls.check_tls("localhost")

    assert results[0].id == "TLS-CERT-VALID"
    assert results[0].status == "fail"


def test_check_tls_rejects_empty_ip(monkeypatch):
    monkeypatch.setattr(
        tls,
        "resolve_public_ips",
        lambda host, port: [],
    )

    results = tls.check_tls("example.com")

    assert results[0].status == "fail"
def run_mock_tls(monkeypatch, version, days):
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getpeercert(self):
            return {
                "notAfter": "20991231235959Z",
                "issuer": ((("organizationName", "Test CA"),),),
            }

        def version(self):
            return version

    class FakeContext:
        def wrap_socket(self, sock, server_hostname):
            return FakeSocket()

    monkeypatch.setattr(
        tls,
        "resolve_public_ips",
        lambda host, port: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        tls.ssl,
        "create_default_context",
        lambda **kwargs: FakeContext(),
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda *args, **kwargs: FakeSocket(),
    )
    monkeypatch.setattr(
        tls.ssl,
        "cert_time_to_seconds",
        lambda value: days * 86400,
    )
    monkeypatch.setattr(tls.time, "time", lambda: 0)

    return tls.check_tls("example.com")


def test_check_tls_detects_expiring_certificate(monkeypatch):
    results = run_mock_tls(monkeypatch, "TLSv1.3", 10)

    expiry = next(r for r in results if r.id == "TLS-CERT-EXPIRY")
    assert expiry.status == "fail"


def test_check_tls_rejects_legacy_version(monkeypatch):
    results = run_mock_tls(monkeypatch, "TLSv1.1", 90)

    version = next(r for r in results if r.id == "TLS-VERSION")
    assert version.status == "fail"


def test_check_tls_accepts_valid_configuration(monkeypatch):
    results = run_mock_tls(monkeypatch, "TLSv1.3", 90)

    assert all(r.status == "pass" for r in results)
@pytest.mark.parametrize(
    "version,expected",
    [
        ("TLSv1.2", "pass"),
        ("TLSv1.0", "fail"),
    ],
)
def test_check_tls_version_boundaries(monkeypatch, version, expected):
    results = run_mock_tls(monkeypatch, version, 90)

    result = next(r for r in results if r.id == "TLS-VERSION")
    assert result.status == expected


@pytest.mark.parametrize(
    "days,expected",
    [
        (29, "fail"),
        (30, "pass"),
    ],
)
def test_check_tls_expiry_boundary(monkeypatch, days, expected):
    results = run_mock_tls(monkeypatch, "TLSv1.3", days)

    result = next(r for r in results if r.id == "TLS-CERT-EXPIRY")
    assert result.status == expected


def test_check_tls_rejects_missing_certificate_expiry(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getpeercert(self):
            return {}

        def version(self):
            return "TLSv1.3"

    class FakeContext:
        def wrap_socket(self, sock, server_hostname):
            return FakeSocket()

    monkeypatch.setattr(
        tls,
        "resolve_public_ips",
        lambda host, port: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        tls.ssl,
        "create_default_context",
        lambda **kwargs: FakeContext(),
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda *args, **kwargs: FakeSocket(),
    )

    results = tls.check_tls("example.com")

    assert results[0].status == "fail"
    assert "Certificate information unavailable" in results[0].evidence


def test_check_tls_handles_certificate_verification_error(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeContext:
        def wrap_socket(self, sock, server_hostname):
            raise ssl.SSLCertVerificationError(
                "certificate verify failed"
            )

    monkeypatch.setattr(
        tls,
        "resolve_public_ips",
        lambda host, port: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        tls.ssl,
        "create_default_context",
        lambda **kwargs: FakeContext(),
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda *args, **kwargs: FakeSocket(),
    )

    results = tls.check_tls("example.com")

    assert results[0].id == "TLS-CERT-VALID"
    assert results[0].status == "fail"

