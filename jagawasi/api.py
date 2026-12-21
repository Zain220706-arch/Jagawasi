import ipaddress
import socket
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from .scanner import scan

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 4096

ALLOWED_PORTS = {80, 443}
SCAN_TIMEOUT = 10


def validate_target(url: str) -> str:
    if not url or len(url) > 2048:
        raise ValueError("URL tidak valid.")

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Hanya HTTP dan HTTPS yang diperbolehkan.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Format URL tidak diperbolehkan.")

    if parsed.port and parsed.port not in ALLOWED_PORTS:
        raise ValueError("Port tidak diperbolehkan.")

    hostname = parsed.hostname.rstrip(".").lower()

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Target lokal tidak diperbolehkan.")

    try:
        addresses = socket.getaddrinfo(
            hostname, parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Domain tidak dapat ditemukan.")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if not ip.is_global:
            raise ValueError("IP privat atau nonpublik tidak diperbolehkan.")

    return url


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "Jagawasi API"})


@app.post("/api/scan")
def run_scan():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Format JSON tidak valid."}), 400

    if data.get("consent") is not True:
        return jsonify({"error": "Persetujuan pemindaian diperlukan."}), 400

    try:
        target = validate_target(str(data.get("url", "")).strip())
        result = scan(target, consent=True, timeout=SCAN_TIMEOUT)
        return jsonify(result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except (PermissionError, RuntimeError) as exc:
        return jsonify({"error": str(exc)}), 400

    except Exception:
        app.logger.exception("Scan failed")
        return jsonify({"error": "Pemindaian gagal diproses."}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8001)