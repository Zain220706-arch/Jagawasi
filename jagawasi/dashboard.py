"""Local dashboard. Binds to 127.0.0.1 only; requires a consent checkbox for every scan."""
import html, json
from flask import Flask, request, redirect, url_for, Response, abort
from .scanner import scan
from .report import render_html, CSS, FONT_LINK, OUTCOME_CLASS

app = Flask(__name__)
HISTORY: list[dict] = []   # in-memory; resets on restart
E = html.escape

EXTRA = """
.lead{max-width:58ch;margin:0 0 22px}
label.l{display:block;font-weight:600;margin-bottom:6px}
.field{width:100%;font:inherit;font-weight:500;padding:10px 12px;border:1px solid var(--ink);border-radius:2px;background:var(--sheet);color:var(--pen)}
.field:focus-visible{outline:2px solid var(--pen);outline-offset:2px}
.consent{display:flex;gap:10px;align-items:flex-start;margin:14px 0 18px}
.consent input{width:18px;height:18px;margin-top:2px;accent-color:var(--pen)}
.btn{font:inherit;line-height:1.2;font-weight:700;background:var(--ink);color:var(--sheet);border:0;border-radius:2px;padding:11px 24px;cursor:pointer}
.btn:focus-visible{outline:2px solid var(--pen);outline-offset:2px}
.err{color:var(--fail);font-weight:600;margin:14px 0 0}
.res{font-weight:700}
"""


def page(body: str) -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>Jagawasi</title>{FONT_LINK}<style>{CSS}{EXTRA}</style></head><body><main class="sheet">{body}</main></body></html>')


@app.get("/")
def index():
    rows = "".join(
        f'<tr><td><a href="/report/{i}">{E(r["target"])}</a></td>'
        f'<td class="res {OUTCOME_CLASS[r["risk"]["outcome"]]}">{E(r["risk"]["outcome"])}</td>'
        f'<td class="pen">{r["risk"]["score"]} / 100</td></tr>'
        for i, r in reversed(list(enumerate(HISTORY))))
    history = (f'<table>{rows}</table>' if rows else
               '<p>No inspections yet. Enter an address above to run the first one.</p>')
    err = request.args.get("err", "")
    body = ('<div class="mast"><b>Jagawasi</b><span>Runs on this computer only</span></div>'
            '<h1>Inspect a website</h1>'
            '<p class="lead">Checks transport security, browser headers and cookies with a handful of ordinary requests. Nothing is attacked or changed.</p>'
            '<form method="post" action="/scan"><label class="l" for="url">Website address</label>'
            '<input class="field" id="url" type="text" name="url" placeholder="https://example.com" required>'
            '<label class="consent"><input type="checkbox" name="consent" value="1"><span>I own this website or have written permission to test it.</span></label>'
            '<button class="btn" type="submit">Start inspection</button>'
            + (f'<p class="err" role="alert">{E(err)}</p>' if err else '') + '</form>'
            f'<h2>Past inspections</h2>{history}'
            '<h2>How the score works</h2>'
            '<table><tr><th>Critical</th><td class="pen">25 points</td><th>High</th><td class="pen">15 points</td></tr>'
            '<tr><th>Medium</th><td class="pen">8 points</td><th>Low</th><td class="pen">3 points</td></tr></table>'
            '<p class="note">Every failed check subtracts its points from 100. A is 90 or more, B 80, C 70, D 60, and F is below 60.</p>')
    return page(body)


@app.post("/scan")
def run_scan():
    try:
        r = scan(request.form.get("url", "").strip(), consent=request.form.get("consent") == "1")
    except (PermissionError, RuntimeError) as e:
        return redirect(url_for("index", err=str(e)))
    HISTORY.append(r)
    return redirect(url_for("report", i=len(HISTORY) - 1))


@app.get("/report/<int:i>")
def report(i):
    if i >= len(HISTORY): abort(404)
    return render_html(HISTORY[i], back_link="/")


@app.get("/report/<int:i>.json")
def report_json(i):
    if i >= len(HISTORY): abort(404)
    return Response(json.dumps(HISTORY[i], indent=2), mimetype="application/json")


def run():
    app.run(host="127.0.0.1", port=8000)


if __name__ == "__main__":
    run()
