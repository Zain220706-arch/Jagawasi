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
def test_grade_boundaries():
    assert grade(90) == "A"
    assert grade(89) == "B"
    assert grade(80) == "B"
    assert grade(79) == "C"
    assert grade(70) == "C"
    assert grade(69) == "D"
    assert grade(60) == "D"
    assert grade(59) == "F"


def test_score_never_below_zero():
    findings = [
        {"status": "fail", "severity": "critical", "category": "X"}
        for _ in range(10)
    ]
    assert score_findings(findings)["score"] == 0


def test_pass_findings_do_not_reduce_score():
    findings = [
        {"status": "pass", "severity": "critical", "category": "X"}
    ]
    assert score_findings(findings)["score"] == 100


def test_category_score_is_bounded():
    findings = [
        {"status": "fail", "severity": "critical", "category": "X"}
        for _ in range(10)
    ]
    assert score_findings(findings)["categories"]["X"] == 0

def test_info_failure_does_not_reduce_score():
    findings = [
        {"status": "fail", "severity": "info", "category": "X"}
    ]
    result = score_findings(findings)

    assert result["score"] == 100
    assert result["counts"]["info"] == 1


def test_multiple_categories_are_scored_independently():
    findings = [
        {"status": "fail", "severity": "high", "category": "Transport"},
        {"status": "fail", "severity": "low", "category": "Cookies"},
    ]
    result = score_findings(findings)

    assert result["categories"]["Transport"] == 70
    assert result["categories"]["Cookies"] == 94


def test_skipped_finding_does_not_reduce_score():
    findings = [
        {"status": "skip", "severity": "critical", "category": "TLS"}
    ]
    result = score_findings(findings)

    assert result["score"] == 100
    assert result["counts"]["critical"] == 0


def test_mixed_severity_counts_are_correct():
    findings = [
        {"status": "fail", "severity": "critical", "category": "A"},
        {"status": "fail", "severity": "high", "category": "B"},
        {"status": "fail", "severity": "medium", "category": "C"},
        {"status": "fail", "severity": "low", "category": "D"},
        {"status": "fail", "severity": "info", "category": "E"},
    ]
    result = score_findings(findings)

    assert result["score"] == 49
    assert result["counts"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
        "info": 1,
    }
