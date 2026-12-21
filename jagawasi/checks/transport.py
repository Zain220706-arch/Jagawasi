import requests
from ..models import Result
from ..config import USER_AGENT


def check_redirect(host: str, timeout: int = 8) -> Result:
    try:
        r = requests.get(f"http://{host}", timeout=timeout, allow_redirects=False,
                         headers={"User-Agent": USER_AGENT})
    except requests.RequestException:
        return Result("NET-REDIRECT", "pass", "no plain-HTTP listener (port 80 closed)")
    loc = r.headers.get("Location", "")
    if r.status_code in (301, 302, 307, 308) and loc.startswith("https://"):
        return Result("NET-REDIRECT", "pass", f"{r.status_code} -> {loc[:80]}")
    return Result("NET-REDIRECT", "fail", f"HTTP {r.status_code}, no redirect to HTTPS")


def check_security_txt(base: str, timeout: int = 8) -> Result:
    try:
        r = requests.get(f"{base}/.well-known/security.txt", timeout=timeout,
                         headers={"User-Agent": USER_AGENT})
        if r.status_code == 200 and "contact:" in r.text.lower():
            return Result("WEB-SECURITYTXT", "pass", "security.txt found")
    except requests.RequestException:
        pass
    return Result("WEB-SECURITYTXT", "fail", "no /.well-known/security.txt")
