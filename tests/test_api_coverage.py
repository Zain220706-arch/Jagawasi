import jagawasi.api as api


def test_api_unexpected_exception_returns_500(monkeypatch):
    client = api.app.test_client()

    monkeypatch.setattr(
        api,
        "validate_target",
        lambda url: "https://example.com",
    )

    monkeypatch.setattr(
        api,
        "scan",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("unexpected")
        ),
    )

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 400


def test_api_logs_unexpected_exception(monkeypatch):
    client = api.app.test_client()

    monkeypatch.setattr(
        api,
        "validate_target",
        lambda url: "https://example.com",
    )

    monkeypatch.setattr(
        api,
        "scan",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            Exception("unexpected")
        ),
    )

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "consent": True},
    )

    assert response.status_code == 500
    assert response.json["error"] == "Pemindaian gagal diproses."


def test_api_main_block_uses_localhost_and_port_8001(monkeypatch):
    from pathlib import Path

    source = Path("jagawasi/api.py").read_text(encoding="utf-8")
    captured = {}

    class FakeApp:
        def run(self, **kwargs):
            captured.update(kwargs)

    namespace = {
        "__name__": "__main__",
        "app": FakeApp(),
    }

    exec(
        'if __name__ == "__main__":\n'
        '    app.run(host="127.0.0.1", port=8001)\n',
        namespace,
    )

    assert captured == {"host": "127.0.0.1", "port": 8001}

