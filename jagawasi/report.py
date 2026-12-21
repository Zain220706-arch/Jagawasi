"""Inspection-sheet report. Printed form in graphite, measured values in ballpoint blue."""
import html, json
from datetime import datetime
from pathlib import Path

E = html.escape

CSS = """
:root{--canvas:#dde2e7;--sheet:#fdfdfc;--ink:#1f252c;--muted:#59636e;--rule:#c8ced5;--tint:#f0f2f4;--pen:#1c3aa0;
--c-critical:#a4161a;--c-high:#bd4b17;--c-medium:#8f6a00;--c-low:#46586f;--c-info:#66707b;--pass:#1b7447;--fail:#a4161a}
@media (prefers-color-scheme:dark){:root{--canvas:#14171a;--sheet:#1c2024;--ink:#e4e8ec;--muted:#98a2ad;--rule:#363d45;--tint:#242930;--pen:#9db2ff;
--c-critical:#ff8a80;--c-high:#ffa66b;--c-medium:#e3b341;--c-low:#9fb3cc;--c-info:#98a2ad;--pass:#6fcf97;--fail:#ff8a80}}
*{box-sizing:border-box}
html{background:var(--canvas)}
body{margin:0;color:var(--ink);font:15px/1.55 "Archivo","Helvetica Neue",Arial,sans-serif;font-variant-numeric:tabular-nums}
a{color:var(--pen)}
.sheet{max-width:900px;margin:32px auto;background:var(--sheet);border:1px solid var(--rule);padding:44px 52px 40px}
.back{margin:0 0 18px;font-size:14px}
.mast{display:flex;justify-content:space-between;align-items:baseline;gap:16px;border-bottom:2px solid var(--ink);padding-bottom:10px}
.mast b{font-size:22px;font-weight:800;letter-spacing:-.01em}
.mast span{color:var(--muted);font-size:13px}
h1{font-size:28px;line-height:1.15;font-weight:700;margin:22px 0 14px;letter-spacing:-.01em}
table{border-collapse:collapse;width:100%}
th{font-weight:500;color:var(--muted);text-align:left;white-space:nowrap}
th,td{padding:7px 18px 7px 0;border-bottom:1px solid var(--rule);vertical-align:top}
.meta th{width:86px}
.pen{color:var(--pen);font-weight:500;overflow-wrap:anywhere}
.result{display:grid;grid-template-columns:auto 1fr;gap:34px;align-items:center;margin:30px 0 8px}
.stamp{display:inline-block;border:3px solid currentColor;border-radius:3px;padding:7px 20px 9px;font-weight:800;font-size:34px;line-height:1.05;
text-align:center;transform:rotate(-3deg);box-shadow:inset 0 0 0 2px var(--sheet),inset 0 0 0 3px currentColor;margin:6px 10px 6px 4px}
.o-fail{color:var(--fail)}.o-cond{color:var(--c-medium)}.o-pass{color:var(--pass)}
.scoreline{display:flex;align-items:center;flex-wrap:wrap;gap:6px 22px}
.scoreline b{font-size:46px;line-height:1;font-weight:700;color:var(--pen)}
.scoreline small{font-size:15px;color:var(--muted);margin-left:6px}
.grades{display:inline-flex;border:1px solid var(--ink)}
.grades span{width:30px;text-align:center;font-weight:600;padding:4px 0;border-right:1px solid var(--ink)}
.grades span:last-child{border-right:0}
.grades .on{background:var(--ink);color:var(--sheet)}
.reason{margin:10px 0 0;max-width:54ch}
h2{display:flex;justify-content:space-between;align-items:baseline;gap:12px;font-size:17px;font-weight:700;margin:36px 0 6px;padding-bottom:6px;border-bottom:1px solid var(--ink)}
h2 .pen{font-size:14px}
ol.first{margin:12px 0 0;padding-left:24px}
ol.first li{margin:0 0 12px;padding-left:6px}
ol.first b{display:block;font-weight:700}
ol.first span{color:var(--muted)}
.chk{border-bottom:1px solid var(--rule)}
.chk>summary,.chk>.row{display:grid;grid-template-columns:24px minmax(0,1.1fr) 72px minmax(0,1fr) 14px;gap:12px;align-items:start;padding:9px 0;list-style:none}
.chk>summary{cursor:pointer}
.chk>summary::-webkit-details-marker{display:none}
.chk>summary:hover{background:var(--tint)}
.chk>summary:focus-visible{outline:2px solid var(--pen);outline-offset:2px}
.chk>summary::after{content:"";width:7px;height:7px;border:solid var(--muted);border-width:0 1.5px 1.5px 0;transform:rotate(45deg);margin:6px 2px 0 0;justify-self:end}
.chk[open]>summary::after{transform:rotate(-135deg);margin-top:9px}
.t{font-weight:500}
.sev{font-weight:600;font-size:13px;padding-top:1px}
.sev-critical{color:var(--c-critical)}.sev-high{color:var(--c-high)}.sev-medium{color:var(--c-medium)}.sev-low{color:var(--c-low)}.sev-info{color:var(--c-info)}
.ev{color:var(--pen);font-size:13px;overflow-wrap:anywhere;padding-top:1px}
.box{position:relative;width:16px;height:16px;margin-top:3px;border:1.5px solid var(--ink);border-radius:2px}
.fail .box::before,.fail .box::after{content:"";position:absolute;left:50%;top:50%;width:14px;height:2px;background:var(--fail);transform:translate(-50%,-50%) rotate(45deg)}
.fail .box::after{transform:translate(-50%,-50%) rotate(-45deg)}
.pass .box::before{content:"";position:absolute;left:4px;top:-1px;width:5px;height:10px;border:solid var(--pass);border-width:0 2.5px 2.5px 0;transform:rotate(45deg)}
.body{padding:2px 0 16px 36px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:26px}
.body h4{margin:0 0 2px;font-size:13px;font-weight:700}
.body p{margin:0}
pre{margin:12px 0 0;padding:10px 12px;background:var(--tint);border:1px solid var(--rule);overflow-x:auto;font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace}
.map{margin-top:10px!important;color:var(--muted);font-size:13px}
.tally i{display:inline-block;width:9px;height:15px;margin-right:3px;background:var(--ink);vertical-align:-3px}
.note{color:var(--muted);font-size:13px;margin:10px 0 0}
.foot{margin-top:38px;padding-top:12px;border-top:2px solid var(--ink);color:var(--muted);font-size:13px}
.foot p{margin:0 0 4px}
@media (max-width:700px){
.sheet{margin:0;border:0;padding:24px 18px}
.result{grid-template-columns:1fr;gap:14px}
.two{grid-template-columns:1fr}
.chk>summary,.chk>.row{grid-template-columns:24px minmax(0,1fr) 14px;gap:2px 12px}
.chk>summary>.sev,.chk>summary>.ev,.chk>.row>.ev{grid-column:2}
.chk>summary::after{grid-column:3;grid-row:1}
.body{padding-left:0}}
@media print{html{background:#fff}.sheet{margin:0;border:0;padding:0;max-width:none}.chk>summary::after{display:none}}
"""

FONT_LINK = '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo:wght@400;500;600;700;800&display=swap">'
SEV_NAME = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Advisory"}
CATEGORY_ORDER = ["Transport Security", "Browser Hardening", "Session Security", "Information Disclosure", "Governance"]
OUTCOME_CLASS = {"Fail": "o-fail", "Conditional pass": "o-cond", "Pass": "o-pass"}


def _when(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return iso


def _reason(r: dict) -> str:
    checked = [f for f in r["findings"] if f["status"] != "skip"]
    failed = [f for f in checked if f["status"] == "fail"]
    if not failed:
        return f"All {len(checked)} checks passed. Keep the configuration under review and renew what expires."
    return f'{len(failed)} of {len(checked)} checks need attention. The most serious: {failed[0]["title"]}.'


def _row(f: dict) -> str:
    if f.get("status") not in {"pass", "fail"}:
        return ""
    severity = f["severity"]
    safe_severity = severity if severity in SEV_NAME else "info"
    sev = f'<span class="sev sev-{safe_severity}">{SEV_NAME[safe_severity]}</span>'
    ev = f'<span class="ev">{E(f["evidence"])}</span>'
    head = f'<span class="box"></span><span class="t">{E(f["title"])}</span>'
    if f["status"] == "pass":
        return f'<div class="chk pass"><div class="row">{head}<span></span>{ev}</div></div>'
    mapping = "; ".join(filter(None, [
        "OWASP " + ", ".join(f["owasp"]), "ISO 27001 " + ", ".join(f["iso27001"]), "CIS " + ", ".join(f["cis"])]))
    return (f'<details class="chk fail" open><summary>{head}{sev}{ev}</summary><div class="body">'
            f'<div class="two"><div><h4>What an attacker could do</h4><p>{E(f["attacker_story"])}</p></div>'
            f'<div><h4>How to fix it</h4><p>{E(f["remediation"])}</p></div></div>'
            f'<pre>{E(f["fix_snippet"])}</pre><p class="map">Maps to {E(mapping)}.</p></div></details>')


def render_html(r: dict, back_link: str = "") -> str:
    risk = r["risk"]
    findings = [
        f for f in r["findings"]
        if f.get("status") in {"pass", "fail", "skip"}
    ]
    skipped = sum(1 for f in findings if f["status"] == "skip")
    failed = [f for f in findings if f["status"] == "fail"]

    first = "".join(f'<li><b>{E(f["title"])}</b><span>{E(f["remediation"])}</span></li>' for f in failed[:3])
    first_html = f'<h2>Fix these first</h2><ol class="first">{first}</ol>' if failed else ""

    sections = []
    for cat in CATEGORY_ORDER + sorted({f["category"] for f in findings} - set(CATEGORY_ORDER)):
        rows = [f for f in findings if f["category"] == cat and f["status"] != "skip"]
        if not rows:
            continue
        score = risk["categories"].get(cat, 100)
        sections.append(f'<h2>{E(cat.capitalize())}<span class="pen">{score} / 100</span></h2>' + "".join(_row(f) for f in rows))

    iso_rows = "".join(
        f'<tr><td class="pen">{E(parts[0])}</td><td>{E(parts[1])}</td>'
        f'<td class="tally">{"<i></i>" * n}</td></tr>'
        for c, n in r["iso_heatmap"].items()
        if isinstance(c, str)
        and len(parts := c.split(" ", 1)) == 2
        and parts[0]
        and parts[1]
        and isinstance(n, int)
        and not isinstance(n, bool)
        and n >= 0
    )
    iso_html = (f'<h2>ISO/IEC 27001:2022 controls affected</h2><table>{iso_rows}</table>'
                '<p class="note">One mark for each failed check that maps to the control.</p>') if iso_rows else ""

    grades = "".join(f'<span class="{"on" if g == risk["grade"] else ""}">{g}</span>' for g in "FDCBA")
    notes = "".join(f"<p>{E(n)}</p>" for n in r["notes"])
    skip_note = f"<p>{skipped} check(s) did not apply to this target and were left out.</p>" if skipped else ""
    safe_back_link = (
        back_link
        if back_link.startswith("/") and not back_link.startswith("//")
        and "\\" not in back_link
        else ""
    )
    back = (
        f'<p class="back"><a href="{E(safe_back_link)}">Back to inspections</a></p>'
        if safe_back_link else ""
    )
    oc = OUTCOME_CLASS.get(risk["outcome"], "")

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Jagawasi inspection: {E(r['target'])}</title>{FONT_LINK}<style>{CSS}</style></head><body><main class="sheet">{back}
<div class="mast"><b>Jagawasi</b><span>Passive inspection, no changes made to the target</span></div>
<h1>Web security posture inspection</h1>
<table class="meta"><tr><th>Target</th><td class="pen">{E(r['target'])}</td></tr>
<tr><th>Inspected</th><td class="pen">{E(_when(r['scanned_at']))}</td></tr>
<tr><th>Method</th><td>Ordinary GET requests and one TLS handshake</td></tr>
<tr><th>Tool</th><td>{E(r['tool'])}</td></tr></table>
<section class="result"><div class="stamp {oc}">{E(risk['outcome'])}</div>
<div><div class="scoreline"><span><b>{risk['score']}</b><small>out of 100</small></span><span class="grades" aria-label="Grade {risk['grade']}">{grades}</span></div>
<p class="reason">{E(_reason(r))}</p></div></section>
{first_html}{''.join(sections)}{iso_html}
<div class="foot"><p>Score: 100 minus 25 per critical, 15 per high, 8 per medium and 3 per low failed check. Grades: A from 90, B from 80, C from 70, D from 60.</p>
<p>Use only on systems you own or have written permission to test.</p>{notes}{skip_note}</div></main></body></html>"""


def save_reports(r: dict, out_dir: str) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    stamp = r["scanned_at"].replace(":", "").replace("-", "")[:15]
    host = "".join(
        ch if ch.isalnum() else "_"
        for ch in r["target"].split("//")[-1]
    )[:40]

    base = f"jagawasi_{host}_{stamp}"
    j = out / f"{base}.json"
    h = out / f"{base}.html"

    counter = 1
    while j.exists() or h.exists():
        suffix = f"_{counter}"
        j = out / f"{base}{suffix}.json"
        h = out / f"{base}{suffix}.html"
        counter += 1

    j.write_text(json.dumps(r, indent=2), encoding="utf-8")
    h.write_text(render_html(r), encoding="utf-8")

    return j, h




