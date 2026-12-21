import pytest

import jagawasi.safe_http as safe_http


class FakeResponse:
    def __init__(self, status_code=200, headers=None, chunks=None, url="https://example.com"):
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.chunks = chunks or []
        self.closed = False
        self._content = b""
        self._content_consumed = False

    def iter_content(self, chunk_size=16384):
        yield from self.chunks

    def close(self):
        self.closed = True


class FakeSession:
    responses = []

    def __init__(self):
        self.trust_env = True

    def mount(self, prefix, adapter):
        pass

    def get(self, *args, **kwargs):
        return self.responses.pop(0)

    def close(self):
        pass


def test_safe_get_follows_and_validates_redirect(monkeypatch):
    first = FakeResponse(
        status_code=302,
        headers={"Location": "https://example.org"},
    )
    second = FakeResponse(
        status_code=200,
        chunks=[b"OK"],
        url="https://example.org",
    )

    FakeSession.responses = [first, second]

    validated = []

    def fake_resolve(url):
        validated.append(url)

        hostname = url.split("//")[1]

        return (
            "https",
            hostname,
            443,
            ["93.184.216.34"],
        )

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        fake_resolve,
    )
    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    response = safe_http.safe_get("https://example.com")

    assert response.status_code == 200
    assert validated == [
        "https://example.com",
        "https://example.org",
    ]


def test_safe_get_rejects_redirect_limit(monkeypatch):
    FakeSession.responses = [
        FakeResponse(
            status_code=302,
            headers={"Location": "https://example.org"},
        )
    ]

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            ["93.184.216.34"],
        ),
    )

    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    with pytest.raises(ValueError, match="Batas redirect"):
        safe_http.safe_get(
            "https://example.com",
            max_redirects=0,
        )


def test_safe_get_rejects_oversized_response(monkeypatch):
    FakeSession.responses = [
        FakeResponse(
            status_code=200,
            chunks=[b"A" * 10, b"B" * 10],
        )
    ]

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            ["93.184.216.34"],
        ),
    )

    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    with pytest.raises(ValueError, match="Ukuran respons"):
        safe_http.safe_get(
            "https://example.com",
            max_bytes=15,
        )
def test_safe_get_returns_redirect_when_requested(monkeypatch):
    redirect = FakeResponse(
        status_code=302,
        headers={"Location": "https://example.org"},
    )

    FakeSession.responses = [redirect]

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "http",
            "example.com",
            80,
            ["93.184.216.34"],
        ),
    )

    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    response = safe_http.safe_get(
        "http://example.com",
        max_redirects=0,
        return_redirect=True,
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://example.org"
from jagawasi.checks.transport import check_redirect


@pytest.mark.parametrize(
    "status_code,location,expected",
    [
        (301, "https://example.com/", "pass"),
        (302, "https://example.com/", "pass"),
        (200, "", "fail"),
	(301, "https://evil.example/", "fail"),
        (302, "http://example.com/", "fail"),
	(301, "//example.com/", "fail"),
        (302, "//evil.example/", "fail"),
    ],
)
def test_check_redirect(status_code, location, expected, monkeypatch):
    response = FakeResponse(
        status_code=status_code,
        headers={"Location": location},
    )

    monkeypatch.setattr(
    "jagawasi.checks.transport.safe_get",
    lambda *args, **kwargs: response,
)

    result = check_redirect("example.com")

    assert result.status == expected
@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "javascript://example.com",
        "http://user:password@example.com",
        "http://example.com:8080",
    ],
)
def test_validate_url_rejects_invalid_urls(url):
    with pytest.raises(ValueError):
        safe_http.validate_url(url)

@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": 0},
        {"timeout": -1},
        {"max_redirects": -1},
        {"max_bytes": -1},
    ],
)
def test_safe_get_rejects_invalid_parameters(kwargs):
    with pytest.raises(ValueError, match="Parameter koneksi"):
        safe_http.safe_get("https://example.com", **kwargs)


def test_safe_get_closes_oversized_response(monkeypatch):
    response = FakeResponse(
        status_code=200,
        chunks=[b"A" * 20],
    )
    FakeSession.responses = [response]

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            ["93.184.216.34"],
        ),
    )
    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    with pytest.raises(ValueError, match="Ukuran respons"):
        safe_http.safe_get(
            "https://example.com",
            max_bytes=10,
        )

    assert response.closed


def test_safe_get_disables_environment_proxy(monkeypatch):
    FakeSession.responses = [
        FakeResponse(status_code=200, chunks=[b"OK"])
    ]
    sessions = []

    class InspectSession(FakeSession):
        def __init__(self):
            super().__init__()
            sessions.append(self)

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com",
            443,
            ["93.184.216.34"],
        ),
    )
    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        InspectSession,
    )

    safe_http.safe_get("https://example.com")

    assert sessions[0].trust_env is False


def test_safe_get_closes_redirect_before_following(monkeypatch):
    first = FakeResponse(
        status_code=302,
        headers={"Location": "https://example.org"},
    )
    second = FakeResponse(
        status_code=200,
        chunks=[b"OK"],
        url="https://example.org",
    )
    FakeSession.responses = [first, second]

    monkeypatch.setattr(
        safe_http,
        "_validate_and_resolve",
        lambda url: (
            "https",
            "example.com" if "example.com" in url else "example.org",
            443,
            ["93.184.216.34"],
        ),
    )
    monkeypatch.setattr(
        safe_http.requests,
        "Session",
        FakeSession,
    )

    response = safe_http.safe_get("https://example.com")

    assert first.closed
    assert response.status_code == 200
