import argparse, sys
from .scanner import scan
from .report import save_reports

BANNER = """
  J A G A W A S I
  jaga + awasi  |  Web Security Posture Auditor
"""


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="jagawasi", description="Passive web security posture audit.")
    p.add_argument("url")
    p.add_argument("--i-have-permission", action="store_true",
                   help="confirm you own the target or have written authorisation")
    p.add_argument("--out", default="reports", help="output directory (default: reports)")
    p.add_argument("--fail-under", type=int, default=0, help="exit 1 if score is below this (for CI)")
    a = p.parse_args(argv)
    print(BANNER)
    try:
        r = scan(a.url, consent=a.i_have_permission)
    except (PermissionError, RuntimeError) as e:
        print(f"[!] {e}"); return 2
    j, h = save_reports(r, a.out)
    risk = r["risk"]
    print(f"Target : {r['target']}\nScore  : {risk['score']}/100  (grade {risk['grade']})\nFailed : {risk['counts']}")
    for f in r["findings"]:
        if f["status"] == "fail":
            print(f"  [{f['severity'].upper():8}] {f['title']}")
    print(f"\nJSON report: {j}\nHTML report: {h}")
    return 1 if risk["score"] < a.fail_under else 0


if __name__ == "__main__":
    sys.exit(main())
