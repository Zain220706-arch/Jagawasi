"""Safe active assessment checks for explicitly authorized staging targets."""

from urllib.parse import urlsplit, urlunsplit, urlencode

from ..models import Result
from ..safe_http import safe_get


MAX_BYTES = 262144
MARKER = "JAGAWASI_STAGING_REFLECTION_7F31"

SQL_SIGNATURES = (
    "sql syntax",
    "sqlite_error",
    "sequelize database error",
    "unterminated quoted string",
    "syntax error at or near",
    "sqlstate[",
    "er_parse_error",
)


def validate_target(base: str) -> str:
    parsed = urlsplit(base)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS targets are allowed")

    if not parsed.hostname:
        raise ValueError("Target hostname is required")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target credentials are prohibited")

    if parsed.port not in (None, 80, 443):
        raise ValueError("Target port is not allowed")

    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        "",
        "",
        "",
    )).rstrip("/")


def request_target(origin: str, path: str, params=None, timeout=8):
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("Endpoint must be an absolute path")

    if path.startswith("//"):
        raise ValueError("Protocol-relative paths are prohibited")

    parsed = urlsplit(path)

    if parsed.scheme or parsed.netloc:
        raise ValueError("External URLs are prohibited")

    url = origin + path

    if params:
        url += "?" + urlencode(params)

    return safe_get(
        url,
        timeout=timeout,
        max_redirects=0,
        max_bytes=MAX_BYTES,
    )


def check_sqli_indicator(origin, path, timeout=8):
    response = None

    try:
        response = request_target(
            origin,
            path,
            {"q": "'"},
            timeout,
        )

        body = response.text.lower()

        if any(signature in body for signature in SQL_SIGNATURES):
            return Result(
                "WEB-SQLI",
                "fail",
                "Database error signature detected. Manual validation required.",
            )

        return Result(
            "WEB-SQLI",
            "pass",
            "No recognized database error signature detected.",
        )

    except Exception:
        return Result(
            "WEB-SQLI",
            "fail",
            "SQL injection indicator check could not complete safely.",
        )

    finally:
        if response is not None:
            response.close()


def check_reflection(origin, path, timeout=8):
    response = None

    try:
        response = request_target(
            origin,
            path,
            {"q": MARKER},
            timeout,
        )

        if MARKER in response.text:
            return Result(
                "WEB-XSS",
                "fail",
                "Inert marker reflected. This does not prove XSS; "
                "output encoding and HTML context require manual validation.",
            )

        return Result(
            "WEB-XSS",
            "pass",
            "Inert marker not reflected in response.",
        )

    except Exception:
        return Result(
            "WEB-XSS",
            "fail",
            "Reflection check could not complete safely.",
        )

    finally:
        if response is not None:
            response.close()


def check_auth_boundary(origin, path, timeout=8):
    response = None

    try:
        response = request_target(origin, path, timeout=timeout)

        if response.status_code in (401, 403):
            return Result(
                "WEB-AUTH",
                "pass",
                "Unauthenticated request rejected.",
            )

        if response.status_code == 200:
            return Result(
                "WEB-AUTH",
                "fail",
                "Endpoint returned HTTP 200 without credentials. "
                "Review response for protected information; "
                "this alone does not prove authentication bypass.",
            )

        return Result(
            "WEB-AUTH",
            "fail",
            f"Unexpected authentication endpoint status: "
            f"{response.status_code}.",
        )

    except Exception:
        return Result(
            "WEB-AUTH",
            "fail",
            "Authentication boundary check could not complete safely.",
        )

    finally:
        if response is not None:
            response.close()


def run_active_checks(
    base,
    consent=False,
    timeout=8,
    endpoints=None,
):
    """Run explicitly configured, non-destructive staging checks."""

    if consent is not True:
        raise PermissionError("Explicit authorization is required")

    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise ValueError("Timeout must be an integer")

    if not 1 <= timeout <= 30:
        raise ValueError("Timeout must be between 1 and 30 seconds")

    origin = validate_target(base)

    endpoints = endpoints or {
        "reflection": "/",
    }

    if not isinstance(endpoints, dict):
        raise ValueError("Endpoints must be a dictionary")

    allowed = {"reflection", "sqli", "auth"}

    if not set(endpoints).issubset(allowed):
        raise ValueError("Unsupported assessment endpoint")

    results = []

    if "sqli" in endpoints:
        results.append(
            check_sqli_indicator(origin, endpoints["sqli"], timeout)
        )

    if "reflection" in endpoints:
        results.append(
            check_reflection(origin, endpoints["reflection"], timeout)
        )

    if "auth" in endpoints:
        results.append(
            check_auth_boundary(origin, endpoints["auth"], timeout)
        )

    return results
