"""Orchestrates passive and authorized active checks."""

from datetime import datetime, timezone
from urllib.parse import urlparse

from .checks.active import run_active_checks
from . import __version__
from .safe_http import safe_get
from .knowledge import KB, ISO
from .scoring import score_findings, ORDER
from .checks.headers import check_headers
from .checks.cookies import check_cookies
from .checks.tls import check_tls
from .checks.transport import check_redirect, check_security_txt
from .models import Result


def build_result(
    target: str,
    results: list[Result],
    notes: list[str] | None = None
) -> dict:
    findings = []

    for r in results:
        meta = KB[r.id]
        findings.append({
            "id": r.id,
            "status": r.status,
            "evidence": r.evidence,
            "title": meta["title"],
            "severity": meta["severity"],
            "category": meta["category"],
            "attacker_story": meta["story"],
            "remediation": meta["remediation"],
            "fix_snippet": meta["snippet"],
            "owasp": meta["owasp"],
            "iso27001": [f"{c} {ISO[c]}" for c in meta["iso"]],
            "cis": meta["cis"],
        })

    findings.sort(
        key=lambda f: (
            f["status"] != "fail",
            ORDER.index(f["severity"])
        )
    )

    heat: dict[str, int] = {}

    for finding in findings:
        if finding["status"] == "fail":
            for category in finding["iso27001"]:
                heat[category] = heat.get(category, 0) + 1

    return {
        "tool": f"Jagawasi {__version__}",
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "risk": score_findings(findings),
        "iso_heatmap": dict(
            sorted(heat.items(), key=lambda x: -x[1])
        ),
        "notes": notes or [],
        "findings": findings,
    }


def scan(
    url: str,
    consent: bool = False,
    timeout: int = 10,
    active: bool = False,
    active_endpoints: dict | None = None,
) -> dict:

    if consent is not True:
        raise PermissionError(
            "Scan refused: confirm you own the target "
            "or have written permission."
        )

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid target hostname.")

    base = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.hostname

    notes = []
    results = []

    try:
        resp = safe_get(
            base,
            timeout=timeout,
            max_redirects=3,
            max_bytes=1_000_000,
        )

    except (ValueError, RuntimeError) as exc:
        raise RuntimeError(
            f"Could not safely reach target: {exc}"
        ) from exc

    except Exception as exc:
        raise RuntimeError(
            f"Could not reach target: {exc}"
        ) from exc

    try:
        final_https = urlparse(resp.url).scheme == "https"

        results.append(
            Result(
                "NET-HTTPS",
                "pass" if final_https else "fail",
                f"final URL: {resp.url}",
            )
        )

        # TLS check is retained temporarily.
        # Its direct socket connection still needs hardening.
        if parsed.scheme == "https":
            results += check_tls(
                host,
                parsed.port or 443,
                timeout
            )

        # These two checks also need safe HTTP integration
        # before public deployment.
        results.append(
            check_redirect(parsed.netloc, timeout)
        )

        results += check_headers(
            resp.headers,
            final_https
        )

        raw = (
            resp.raw.headers.getlist("Set-Cookie")
            if hasattr(resp.raw.headers, "getlist")
            else []
        )

        results += check_cookies(
            raw,
            final_https
        )

        results.append(
            check_security_txt(base, timeout)
        )

        if active:
            results.extend(
                run_active_checks(
                    base,
                    consent=consent,
                    timeout=min(timeout, 30),
                    endpoints=active_endpoints,
                )
            )

        return build_result(
            resp.url,
            results,
            notes
        )

    finally:
        resp.close()
