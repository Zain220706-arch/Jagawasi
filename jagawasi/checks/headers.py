import re
from ..models import Result


def check_headers(headers, is_https=True) -> list[Result]:
    h = {k.lower(): v for k, v in dict(headers).items()}
    out = []

    csp = h.get("content-security-policy")
    if not csp:
        out.append(Result("HDR-CSP", "fail", "header absent"))
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        out.append(Result("HDR-CSP", "fail", f"weak policy: {csp[:120]}"))
    else:
        out.append(Result("HDR-CSP", "pass", csp[:120]))

    if is_https:
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if m and int(m.group(1)) >= 15552000:
            out.append(Result("HDR-HSTS", "pass", hsts))
        else:
            out.append(Result("HDR-HSTS", "fail", hsts or "header absent (or max-age < 180 days)"))
    else:
        out.append(Result("HDR-HSTS", "skip", "site not on HTTPS"))

    xfo = h.get("x-frame-options")
    if xfo or "frame-ancestors" in (csp or ""):
        out.append(Result("HDR-XFO", "pass", xfo or "CSP frame-ancestors"))
    else:
        out.append(Result("HDR-XFO", "fail", "header absent"))

    out.append(Result("HDR-XCTO", "pass", "nosniff") if h.get("x-content-type-options", "").lower() == "nosniff"
               else Result("HDR-XCTO", "fail", "header absent or not nosniff"))
    out.append(Result("HDR-REFERRER", "pass", h["referrer-policy"]) if "referrer-policy" in h
               else Result("HDR-REFERRER", "fail", "header absent"))
    out.append(Result("HDR-PERMISSIONS", "pass", h["permissions-policy"][:100]) if "permissions-policy" in h
               else Result("HDR-PERMISSIONS", "fail", "header absent"))

    server = h.get("server", "")
    if re.search(r"\d", server):
        out.append(Result("INFO-SERVER", "fail", f"Server: {server}"))
    else:
        out.append(Result("INFO-SERVER", "pass", f"Server: {server or 'not disclosed'}"))
    out.append(Result("INFO-POWEREDBY", "fail", f"X-Powered-By: {h['x-powered-by']}") if "x-powered-by" in h
               else Result("INFO-POWEREDBY", "pass", "not disclosed"))
    return out
