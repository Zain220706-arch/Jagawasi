
from jagawasi.checks.cookies import parse_cookie, check_cookies


def test_parse_cookie_extracts_name():
    result = parse_cookie("sessionid=abc123; Secure; HttpOnly")
    assert result["name"] == "sessionid"


def test_parse_cookie_normalizes_attribute_names():
    result = parse_cookie("sessionid=abc; SECURE; HTTPONLY")
    assert "secure" in result["attrs"]
    assert "httponly" in result["attrs"]


def test_parse_cookie_preserves_samesite_value():
    result = parse_cookie("sessionid=abc; SameSite=Strict")
    assert result["attrs"]["samesite"] == "Strict"


def test_cookie_checker_passes_all_security_attributes():
    results = check_cookies([
        "sessionid=abc; Secure; HttpOnly; SameSite=Strict"
    ])

    assert all(r.status == "pass" for r in results)


def test_cookie_checker_detects_missing_attributes():
    results = check_cookies(["sessionid=abc"])

    assert all(r.status == "fail" for r in results)


def test_cookie_checker_checks_multiple_cookies():
    results = check_cookies([
        "sessionid=abc; Secure; HttpOnly; SameSite=Strict",
        "tracking=xyz; Secure; HttpOnly",
    ])

    by_id = {r.id: r for r in results}
    assert by_id["COOKIE-SECURE"].status == "pass"
    assert by_id["COOKIE-HTTPONLY"].status == "pass"
    assert by_id["COOKIE-SAMESITE"].status == "fail"

def test_cookie_checker_skips_when_no_cookies():
    results = check_cookies([])

    assert len(results) == 3
    assert all(r.status == "skip" for r in results)
    assert {r.id for r in results} == {
        "COOKIE-SECURE",
        "COOKIE-HTTPONLY",
        "COOKIE-SAMESITE",
    }

