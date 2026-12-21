from jagawasi.checks.headers import check_headers
from jagawasi.checks.cookies import check_cookies, parse_cookie
from jagawasi.scoring import score_findings, grade
from jagawasi.scanner import build_result


def status(results, rid):
    return next(r.status for r in results if r.id == rid)


def test_missing_headers_fail():
    r = check_headers({})
    assert status(r, "HDR-CSP") == "fail" and status(r, "HDR-HSTS") == "fail"


def test_good_headers_pass():
    r = check_headers({"Content-Security-Policy": "default-src 'self'", "Strict-Transport-Security": "max-age=31536000",
                       "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                       "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()", "Server": "nginx"})
    assert all(x.status == "pass" for x in r)


def test_unsafe_inline_csp_fails():
    assert status(check_headers({"Content-Security-Policy": "script-src 'unsafe-inline'"}), "HDR-CSP") == "fail"


def test_server_version_leak():
    assert status(check_headers({"Server": "Apache/2.2.8"}), "INFO-SERVER") == "fail"


def test_cookie_parser_and_flags():
    assert parse_cookie("sid=1; Secure; HttpOnly; SameSite=Lax")["attrs"]["samesite"] == "Lax"
    r = check_cookies(["sid=1; HttpOnly"])
    assert status(r, "COOKIE-SECURE") == "fail" and status(r, "COOKIE-HTTPONLY") == "pass"


def test_scoring_and_grades():
    f = [{"status": "fail", "severity": "critical", "category": "X"}, {"status": "pass", "severity": "low", "category": "X"}]
    assert score_findings(f)["score"] == 75
    assert grade(95) == "A" and grade(59) == "F"


def test_build_result_maps_frameworks():
    from jagawasi.models import Result
    r = build_result("http://t", [Result("HDR-HSTS", "fail", "absent")])
    assert r["iso_heatmap"] and r["findings"][0]["owasp"]


def test_outcome_rules():
    crit = [{"status": "fail", "severity": "critical", "category": "X"}]
    high = [{"status": "fail", "severity": "high", "category": "X"}]
    assert score_findings(crit)["outcome"] == "Fail"
    assert score_findings(high)["outcome"] == "Conditional pass"
    assert score_findings([])["outcome"] == "Pass"
