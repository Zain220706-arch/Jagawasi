
import socket
import ssl
import time

import certifi

from ..models import Result
from ..safe_http import resolve_public_ips


def check_tls(host: str, port: int = 443, timeout: int = 8) -> list[Result]:
    try:
        ips = resolve_public_ips(host, port)

        if not ips:
            raise ValueError("No public IP address available.")

        # Use Certifi's trusted CA bundle instead of the
        # potentially misconfigured system CA store.
        ctx = ssl.create_default_context(cafile=certifi.where())

        with socket.create_connection(
            (ips[0], port),
            timeout=timeout,
        ) as sock:
            with ctx.wrap_socket(
                sock,
                server_hostname=host,
            ) as tls_sock:
                cert = tls_sock.getpeercert()
                version = tls_sock.version()

        if not cert or "notAfter" not in cert:
            raise ssl.SSLError("Certificate information unavailable.")

        days = int(
            (
                ssl.cert_time_to_seconds(cert["notAfter"])
                - time.time()
            ) / 86400
        )

        issuer = dict(
            item[0] for item in cert.get("issuer", ())
        ).get("organizationName", "unknown CA")

        return [
            Result(
                "TLS-CERT-VALID",
                "pass",
                f"Certificate trusted; issued by {issuer}",
            ),
            Result(
                "TLS-CERT-EXPIRY",
                "pass" if days >= 30 else "fail",
                f"expires in {days} days",
            ),
            Result(
                "TLS-VERSION",
                "pass" if version in ("TLSv1.2", "TLSv1.3") else "fail",
                f"negotiated {version}",
            ),
        ]

    except ssl.SSLCertVerificationError as exc:
        return [
            Result(
                "TLS-CERT-VALID",
                "fail",
                getattr(exc, "verify_message", None) or str(exc),
            )
        ]

    except (OSError, ssl.SSLError, ValueError) as exc:
        return [
            Result(
                "TLS-CERT-VALID",
                "fail",
                f"TLS check failed: {exc}",
            )
        ]

