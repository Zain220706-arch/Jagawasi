from ..models import Result


def parse_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
    return {"name": name, "attrs": attrs}


def check_cookies(set_cookie_headers: list[str], is_https=True) -> list[Result]:
    if not set_cookie_headers:
        return [Result(i, "skip", "no cookies set on landing page")
                for i in ("COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE")]
    cookies = [parse_cookie(c) for c in set_cookie_headers]
    out = []
    for cid, attr in (("COOKIE-SECURE", "secure"), ("COOKIE-HTTPONLY", "httponly"), ("COOKIE-SAMESITE", "samesite")):
        bad = [c["name"] for c in cookies if attr not in c["attrs"]]
        out.append(Result(cid, "fail", f"missing on: {', '.join(bad)}") if bad
                   else Result(cid, "pass", f"all {len(cookies)} cookie(s) OK"))
    return out
