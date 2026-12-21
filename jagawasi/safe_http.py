import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool


MAX_RESPONSE_SIZE = 1_000_000
MAX_REDIRECTS = 3
ALLOWED_PORTS = {80, 443}


def resolve_public_ips(hostname: str, port: int) -> list[str]:
    """Resolve hostname and reject non-public IP addresses."""

    try:
        literal_ip = ipaddress.ip_address(hostname)
        addresses = [literal_ip]
    except ValueError:
        try:
            records = socket.getaddrinfo(
                hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise ValueError("Domain tidak dapat ditemukan.") from exc

        addresses = [
            ipaddress.ip_address(record[4][0])
            for record in records
        ]

    if not addresses:
        raise ValueError("Domain tidak memiliki alamat IP.")

    for ip in addresses:
        if not ip.is_global or ip.is_multicast:
            raise ValueError(
                "IP privat atau nonpublik tidak diperbolehkan."
            )

    return list(dict.fromkeys(str(ip) for ip in addresses))


def _validate_and_resolve(url: str) -> tuple[str, str, int, list[str]]:
    """Validate URL and return validated public IP addresses."""

    if not url or len(url) > 2048:
        raise ValueError("URL tidak valid.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError("Format URL tidak valid.") from exc

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Hanya HTTP dan HTTPS diperbolehkan.")

    if not hostname:
        raise ValueError("Hostname tidak ditemukan.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL dengan kredensial tidak diperbolehkan.")

    port = explicit_port if explicit_port is not None else (
        443 if parsed.scheme == "https" else 80
    )

    if port not in ALLOWED_PORTS:
        raise ValueError("Port tidak diperbolehkan.")

    hostname = hostname.rstrip(".").lower()

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Target lokal tidak diperbolehkan.")

    ips = resolve_public_ips(hostname, port)

    return parsed.scheme, hostname, port, ips


def validate_url(url: str) -> tuple[str, str, int]:
    """Validate URL and return scheme, hostname and port."""

    scheme, hostname, port, _ = _validate_and_resolve(url)

    return scheme, hostname, port


class PinnedIPAdapter(HTTPAdapter):
    """Connect to a previously validated IP address."""

    def __init__(
        self,
        hostname: str,
        port: int,
        scheme: str,
        ip: str,
    ):
        super().__init__(max_retries=0)

        self.hostname = hostname
        self.port = port
        self.scheme = scheme
        self.ip = ip

    def get_connection(self, url, proxies=None):
        if proxies:
            raise ValueError("Proxy tidak diperbolehkan.")

        if self.scheme == "https":
            return HTTPSConnectionPool(
                host=self.ip,
                port=self.port,
                server_hostname=self.hostname,
                assert_hostname=self.hostname,
                maxsize=1,
                block=True,
            )

        return HTTPConnectionPool(
            host=self.ip,
            port=self.port,
            maxsize=1,
            block=True,
        )

    def send(self, request, **kwargs):
        host_header = self.hostname

        default_port = 443 if self.scheme == "https" else 80
        if self.port != default_port:
            host_header = f"{host_header}:{self.port}"

        request.headers["Host"] = host_header

        return super().send(request, **kwargs)


def safe_get(
    url: str,
    timeout: int = 10,
    max_redirects: int = MAX_REDIRECTS,
    max_bytes: int = MAX_RESPONSE_SIZE,
    return_redirect: bool = False,
):
    """GET with DNS validation, IP pinning and checked redirects."""

    if max_redirects < 0 or max_bytes < 0 or timeout <= 0:
        raise ValueError("Parameter koneksi tidak valid.")

    current_url = url

    for redirect_count in range(max_redirects + 1):
        scheme, hostname, port, ips = _validate_and_resolve(
            current_url
        )

        selected_ip = ips[0]

        session = requests.Session()
        session.trust_env = False

        adapter = PinnedIPAdapter(
            hostname,
            port,
            scheme,
            selected_ip,
        )

        session.mount(f"{scheme}://", adapter)

        try:
            response = session.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                headers={"User-Agent": "Jagawasi/1.0"},
            )

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("Location")

                if not location:
                    return response

                if redirect_count >= max_redirects:
                    if return_redirect:
                        return response

                    response.close()
                    raise ValueError("Batas redirect terlampaui.")

                response.close()

                current_url = urljoin(current_url, location)
                continue

            content = bytearray()

            for chunk in response.iter_content(chunk_size=16384):
                content.extend(chunk)

                if len(content) > max_bytes:
                    response.close()
                    raise ValueError(
                        "Ukuran respons melebihi batas."
                    )

            response._content = bytes(content)
            response._content_consumed = True

            return response

        finally:
            session.close()

    raise ValueError("Batas redirect terlampaui.")



