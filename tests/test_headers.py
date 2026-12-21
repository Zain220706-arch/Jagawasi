
from jagawasi.checks.headers import check_headers


def test_headers_case_insensitive():
    results = check_headers({
        "CONTENT-SECURITY-POLICY": "default-src 'self'",
        "STRICT-TRANSPORT-SECURITY": "max-age=31536000",
        "X-CONTENT-TYPE-OPTIONS": "nosniff",
    })

    by_id = {r.id: r for r in results}
    assert by_id["HDR-CSP"].status == "pass"
    assert by_id["HDR-HSTS"].status == "pass"
    assert by_id["HDR-XCTO"].status == "pass"


def test_headers_rejects_unsafe_inline_csp():
    results = check_headers({
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"
    })

    csp = next(r for r in results if r.id == "HDR-CSP")
    assert csp.status == "fail"


def test_headers_rejects_unsafe_eval_csp():
    results = check_headers({
        "Content-Security-Policy": "script-src 'unsafe-eval'"
    })

    csp = next(r for r in results if r.id == "HDR-CSP")
    assert csp.status == "fail"


def test_headers_skips_hsts_for_http():
    results = check_headers({}, is_https=False)

    hsts = next(r for r in results if r.id == "HDR-HSTS")
    assert hsts.status == "skip"


def test_headers_accepts_csp_frame_ancestors():
    results = check_headers({
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"
    })

    xfo = next(r for r in results if r.id == "HDR-XFO")
    assert xfo.status == "pass"


def test_headers_detects_server_version_disclosure():
    results = check_headers({
        "Server": "Apache/2.4.58",
    })

    server = next(r for r in results if r.id == "INFO-SERVER")
    assert server.status == "fail"
