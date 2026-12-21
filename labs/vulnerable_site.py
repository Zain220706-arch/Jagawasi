"""Practice target for Jagawasi. Run twice: weak (port 5000) and hardened (port 5001).
    python labs/vulnerable_site.py weak
    python labs/vulnerable_site.py hardened
"""
import sys
from flask import Flask, make_response
from werkzeug.serving import WSGIRequestHandler

mode = sys.argv[1] if len(sys.argv) > 1 else "weak"
app = Flask(__name__)


@app.after_request
def headers(resp):
    if mode == "weak":
        resp.headers["Server"] = "Apache/2.2.8 (Ubuntu) PHP/5.2.4"
        resp.headers["X-Powered-By"] = "PHP/5.2.4"
    else:
        resp.headers["Server"] = "webserver"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


@app.get("/")
def home():
    resp = make_response(f"<h1>Jagawasi lab: {mode}</h1>")
    if mode == "weak":
        resp.set_cookie("session", "abc123")
    else:
        resp.set_cookie("session", "abc123", secure=True, httponly=True, samesite="Lax")
    return resp


@app.get("/.well-known/security.txt")
def sec():
    if mode == "weak":
        return "Not found", 404
    return "Contact: mailto:security@lab.local\nExpires: 2027-12-31T00:00:00Z\n"


if __name__ == "__main__":
    if mode != "weak":
        WSGIRequestHandler.server_version, WSGIRequestHandler.sys_version = "webserver", ""
    app.run(host="127.0.0.1", port=5000 if mode == "weak" else 5001)
