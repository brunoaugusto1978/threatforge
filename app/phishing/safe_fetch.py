"""Bounded, SSRF-resistant retrieval of a single untrusted page.

The URL is attacker-controlled, so this module:

* accepts only http/https on ports 80/443, without credentials in the URL;
* resolves the host once, refuses it if ANY address is not publicly routable,
  and connects to the exact address it checked (no DNS-rebinding window);
* follows redirects itself and applies every check again on each hop;
* caps redirects, bytes (also after decompression) and total wall-clock time;
* never executes scripts, loads sub-resources, or sends cookies or credentials.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit

MAX_BYTES = 1024 * 1024
MAX_REDIRECTS = 5
TOTAL_TIMEOUT = 20.0
CONNECT_TIMEOUT = 8.0
MAX_URL = 2048
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$")
_KEEP_HEADERS = ("content-type", "server", "last-modified", "x-powered-by")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class FetchError(Exception):
    """Carries a stable, non-sensitive code. ``blocked`` marks a policy refusal."""

    def __init__(self, code: str, *, blocked: bool = False) -> None:
        self.code = code
        self.blocked = blocked
        super().__init__(code)


@dataclass
class FetchResult:
    requested_url: str
    final_url: str
    host: str
    ip: str
    status: int
    headers: dict
    body: bytes
    truncated: bool = False
    tls_valid: bool | None = None
    redirects: list = field(default_factory=list)


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str


def parse_target(url: str) -> Target:
    raw = str(url or "").strip()
    if not raw or len(raw) > MAX_URL or re.search(r"[\x00-\x20\x7f\\]", raw):
        raise FetchError("invalid_url", blocked=True)
    try:
        parts = urlsplit(raw)
        port = parts.port
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        raise FetchError("invalid_url", blocked=True) from None
    if parts.scheme.lower() not in ("http", "https"):
        raise FetchError("scheme_not_allowed", blocked=True)
    if parts.username is not None or parts.password is not None:
        raise FetchError("credentials_in_url", blocked=True)
    if not host:
        raise FetchError("invalid_url", blocked=True)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii") if not host.isascii() else host
        except UnicodeError:
            raise FetchError("invalid_url", blocked=True) from None
        if not _HOST_RE.match(host):
            raise FetchError("invalid_url", blocked=True) from None
    scheme = parts.scheme.lower()
    port = port or (443 if scheme == "https" else 80)
    if port not in (80, 443):
        raise FetchError("port_not_allowed", blocked=True)
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    if parts.query:
        path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
    netloc = f"[{host}]" if ":" in host else host
    if port != (443 if scheme == "https" else 80):
        netloc += f":{port}"
    return Target(f"{scheme}://{netloc}{path}", scheme, host, port, path)


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public_ip(str(ip.ipv4_mapped))
        # Transition ranges can embed a private IPv4 destination.
        if ip.sixtofour is not None or ip.teredo is not None or ip in _NAT64:
            return False
    return bool(ip.is_global and not ip.is_multicast and not ip.is_reserved)


def absolute(host: str) -> str:
    """A full domain name with the final dot. Without it, a name that does not exist
    is tried again with the search suffix of the local network, and the answer would
    be a different site. Addresses, in any spelling, are left alone."""
    last = host.rsplit(".", 1)[-1]
    return host + "." if "." in host and last[:1].isalpha() else host


def resolve_public(host: str, port: int, resolver=None) -> str:
    try:
        infos = (resolver or socket.getaddrinfo)(absolute(host), port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise FetchError("dns_failure") from None
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips:
        raise FetchError("dns_failure")
    if not all(is_public_ip(ip) for ip in ips):
        raise FetchError("address_not_public", blocked=True)
    return next((ip for ip in ips if ":" not in ip), ips[0])


def _open_socket(target: Target, ip: str, timeout: float):
    """Connect to the vetted IP. Returns (socket, tls_valid)."""
    def dial():
        try:
            return socket.create_connection((ip, target.port), timeout=timeout)
        except (TimeoutError, socket.timeout):
            raise FetchError("timeout") from None
        except OSError:
            raise FetchError("connection_failed") from None

    sock = dial()
    if target.scheme != "https":
        return sock, None
    try:
        verified_ctx = ssl.create_default_context()
        verified_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return verified_ctx.wrap_socket(sock, server_hostname=target.host), True
    except ssl.SSLCertVerificationError:
        sock.close()
    except (OSError, ValueError):
        sock.close()
        raise FetchError("tls_failure") from None
    # An invalid certificate is itself evidence. No secret is ever sent, so the
    # page is still read, and ``tls_valid=False`` records the condition.
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = dial()
    try:
        return ctx.wrap_socket(sock, server_hostname=target.host), False
    except (OSError, ValueError):
        sock.close()
        raise FetchError("tls_failure") from None


def _decode(body: bytes, encoding: str, limit: int) -> tuple[bytes, bool]:
    encoding = encoding.strip().lower()
    if encoding not in ("gzip", "x-gzip", "deflate"):
        return body, False
    decoder = zlib.decompressobj(47 if "gzip" in encoding else 15)
    try:
        out = decoder.decompress(body, limit + 1)
    except zlib.error:
        return body, False
    return out[:limit], len(out) > limit


def _get(target: Target, ip: str, deadline: float, max_bytes: int, accept: str, opener):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchError("timeout")
    sock, tls_valid = opener(target, ip, min(CONNECT_TIMEOUT, remaining))
    expired = threading.Event()

    def _abort():
        # Bounds servers that drip bytes to defeat per-read timeouts.
        expired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    watchdog = threading.Timer(max(0.05, deadline - time.monotonic()), _abort)
    watchdog.daemon = True
    watchdog.start()
    conn = http.client.HTTPConnection(target.host, target.port)
    conn.sock = sock
    try:
        conn.request("GET", target.path, headers={
            "Host": urlsplit(target.url).netloc, "User-Agent": USER_AGENT,
            "Accept": accept, "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.6",
            "Accept-Encoding": "identity", "Connection": "close",
        })
        resp = conn.getresponse()
        body = resp.read(max_bytes + 1)
        if expired.is_set():
            raise FetchError("timeout")
        truncated = len(body) > max_bytes
        body, inflated = _decode(body[:max_bytes],
                                 resp.getheader("Content-Encoding") or "", max_bytes)
        headers = {k: str(resp.getheader(k))[:200] for k in _KEEP_HEADERS if resp.getheader(k)}
        return resp.status, headers, resp.getheader("Location"), body, truncated or inflated, tls_valid
    except FetchError:
        raise
    except (TimeoutError, socket.timeout):
        raise FetchError("timeout") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise FetchError("timeout" if expired.is_set() else "invalid_response") from None
    finally:
        watchdog.cancel()
        conn.close()
        sock.close()


def fetch(url: str, *, max_bytes: int = MAX_BYTES, total_timeout: float = TOTAL_TIMEOUT,
          accept: str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
          resolver=None, opener=None) -> FetchResult:
    """Fetch one resource. ``resolver`` and ``opener`` exist for tests only."""
    deadline = time.monotonic() + total_timeout
    first = target = parse_target(url)
    redirects: list[dict] = []
    while True:
        ip = resolve_public(target.host, target.port, resolver)
        status, headers, location, body, truncated, tls_valid = _get(
            target, ip, deadline, max_bytes, accept, opener or _open_socket)
        if status in (301, 302, 303, 307, 308) and location:
            if len(redirects) >= MAX_REDIRECTS:
                raise FetchError("too_many_redirects")
            redirects.append({"url": target.url, "status": status, "ip": ip})
            target = parse_target(urljoin(target.url, location.strip()))
            continue
        return FetchResult(
            requested_url=first.url, final_url=target.url, host=target.host, ip=ip,
            status=status, headers=headers, body=body, truncated=truncated,
            tls_valid=tls_valid, redirects=redirects)
