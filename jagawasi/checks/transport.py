
from urllib.parse import urljoin, urlsplit

from ..models import Result
from ..safe_http import safe_get


def check_redirect(host: str, timeout: int = 8) -> Result:
    try:
        source_url = f"http://{host}"

        response = safe_get(
            source_url,
            timeout=timeout,
            max_redirects=0,
            max_bytes=65536,
            return_redirect=True,
        )

        try:
            location = response.headers.get("Location", "")
            destination_url = urljoin(source_url, location)
            destination = urlsplit(destination_url)

            source = urlsplit(source_url)

            if (
                response.status_code in (301, 302, 307, 308)
                and destination.scheme.lower() == "https"
                and destination.hostname is not None
                and destination.hostname.lower() == source.hostname.lower()
                and destination.port in (None, 443)
                and destination.username is None
                and destination.password is None
            ):
                return Result(
                    "NET-REDIRECT",
                    "pass",
                    f"{response.status_code} -> {destination_url[:80]}"
                )

            return Result(
                "NET-REDIRECT",
                "fail",
                f"HTTP {response.status_code}, no valid HTTPS redirect"
            )
        finally:
            response.close()

    except Exception:
        return Result(
            "NET-REDIRECT",
            "fail",
            "HTTP redirect check could not be completed safely"
        )


def check_security_txt(base: str, timeout: int = 8) -> Result:
    try:
        response = safe_get(
            f"{base}/.well-known/security.txt",
            timeout=timeout,
            max_redirects=3,
            max_bytes=65536,
        )

        try:
            if (
                response.status_code == 200
                and "contact:" in response.text.lower()
            ):
                return Result(
                    "WEB-SECURITYTXT",
                    "pass",
                    "security.txt found"
                )
        finally:
            response.close()

    except Exception:
        pass

    return Result(
        "WEB-SECURITYTXT",
        "fail",
        "no accessible /.well-known/security.txt"
    )

