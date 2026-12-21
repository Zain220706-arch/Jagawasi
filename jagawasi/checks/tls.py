import socket, ssl, time
from ..models import Result


def check_tls(host: str, port: int = 443, timeout: int = 8) -> list[Result]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert, version = s.getpeercert(), s.version()
    except ssl.SSLCertVerificationError as e:
        return [Result("TLS-CERT-VALID", "fail", e.verify_message or str(e))]
    except (OSError, ssl.SSLError) as e:
        return [Result("TLS-CERT-VALID", "fail", f"TLS handshake failed: {e}")]

    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "unknown CA")
    return [
        Result("TLS-CERT-VALID", "pass", f"issued by {issuer}"),
        Result("TLS-CERT-EXPIRY", "pass" if days >= 30 else "fail", f"expires in {days} days"),
        Result("TLS-VERSION", "pass" if version in ("TLSv1.2", "TLSv1.3") else "fail", f"negotiated {version}"),
    ]
