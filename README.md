# Jagawasi — Web Security Posture & Compliance Intelligence

A passive web security auditor that turns raw HTTP/TLS observations into a **scored, framework-mapped, remediation-ready report**.
Every finding is linked to **OWASP Top 10 (2021)**, **ISO/IEC 27001:2022 Annex A** and **CIS Controls v8**, and explains
*what an attacker could do* and *how to fix it* with a copy-paste config snippet.

> Built by Mikel Muhammad Zain — Cybersecurity student with a law (digital governance) background.
> Use only on systems you own or are explicitly authorised to test.

## What makes it different
| Idea | What it does |
|---|---|
| **Attacker story** | Each failed check explains the real-world impact in plain language |
| **Transparent scoring** | 100 minus fixed weights (critical 25 / high 15 / medium 8 / low 3). No black box |
| **ISO 27001 heatmap** | Shows which Annex A controls your findings affect, so it speaks GRC |
| **Consent gate** | Refuses to scan unless you confirm authorisation (`--i-have-permission`) |
| **Built-in lab** | `labs/vulnerable_site.py` runs a weak and a hardened site for before/after demos |
| **CI friendly** | `--fail-under 80` returns exit code 1 so pipelines can block weak configs |

## Checks (17)
Transport: HTTPS, HTTP→HTTPS redirect, certificate validity, expiry, TLS version ·
Headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy ·
Cookies: Secure, HttpOnly, SameSite · Disclosure: Server, X-Powered-By · Governance: security.txt

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest                                       # 7 tests

# Lab demo (two terminals)
python labs/vulnerable_site.py weak                    # http://127.0.0.1:5000
python labs/vulnerable_site.py hardened                # http://127.0.0.1:5001

python -m jagawasi http://127.0.0.1:5000 --i-have-permission
python -m jagawasi http://127.0.0.1:5001 --i-have-permission

python -m jagawasi.dashboard                         # dashboard at http://127.0.0.1:8000
```
Reports are saved to `reports/` as HTML (for humans) and JSON (for automation).

## Design & safety notes
- Passive only: ~5 normal GET requests, no payloads, no fuzzing, no brute force.
- The dashboard binds to `127.0.0.1` and requires a consent checkbox. Do not expose it publicly (it would act as an SSRF proxy).
- The lab runs on plain HTTP, so the "no HTTPS" findings are expected there; the hardened site still shows the improvement (0 → 60).
- Severity, stories and mappings live in `jagawasi/knowledge.py` so they can be reviewed and challenged.

## Structure
```
jagawasi/  scanner.py  scoring.py  knowledge.py  report.py  cli.py  dashboard.py  checks/
labs/        vulnerable_site.py
tests/       test_core.py
docs/        STEP_BY_STEP.md  LINKEDIN.md  index.html (sample report, GitHub Pages)
```

## Roadmap
- [ ] Remediation tracker (compare scans over time, show score trend)
- [ ] PDF executive summary
- [ ] Cookie prefix / CORS / robots.txt checks
- [ ] GitHub Actions workflow with `--fail-under`
- [ ] Indonesian (UU PDP) mapping alongside ISO 27001
## Before & After Security Audit

Jagawasi was tested against a local Flask lab with weak and hardened security configurations.

| Metric | Before | After |
|---|---:|---:|
| Security Score | 0/100 (F) | 60/100 (D) |
| Failed Checks | 12 | 2 |
| Critical Findings | 1 | 1 |
| High Findings | 2 | 1 |

### Before — Weak Configuration

![Jagawasi Before Audit](docs/images/jagawasi-before.png)

### After — Hardened Configuration

![Jagawasi After Audit](docs/images/jagawasi-after.png)

**Result:** The hardened configuration improved the security score by 60 points and reduced failed checks from 12 to 2. HTTPS and HTTP-to-HTTPS redirection remain outstanding findings in this lab.