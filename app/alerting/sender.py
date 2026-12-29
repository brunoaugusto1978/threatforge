"""One signed HTTPS POST to a destination chosen by a customer.

The destination is untrusted input, so this module resolves the host once,
checks every address, connects to the address it checked, always validates the
certificate, never follows a redirect and discards the response body.

Internal destinations (a SIEM on the company network) are refused unless the
*operator* lists their networks in ``THREATFORGE_WEBHOOK_ALLOWED_NETWORKS``.
Tenant administrators cannot change that list.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from app.phishing.safe_fetch import _HOST_RE, is_public_ip

TIMEOUT = 10.0
MAX_URL = 2048
PUBLIC_PORTS = (443, 8443)
RETRY_STATUS = frozenset({408, 425, 429})
WEBHOOK_NETWORKS, WEBHOOK_CA = "THREATFORGE_WEBHOOK_ALLOWED_NETWORKS", "THREATFORGE_WEBHOOK_CA_FILE"


class SendError(Exception):
    """Stable code without URL or secret. ``permanent`` means do not retry."""

    def __init__(self, code: str, *, permanent: bool = False) -> None:
        self.code = code
        self.permanent = permanent
        super().__init__(code)


@dataclass(frozen=True)
class Destination:
    scheme: str
    host: str
    port: int
    path: str
    ip: str = ""

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == (443 if self.scheme == "https" else 80) else f"{host}:{self.port}"


def allowed_networks(env: str = WEBHOOK_NETWORKS) -> list:
    networks = []
    for item in os.getenv(env, "").split(","):
        if item.strip():
            try:
                networks.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                raise SendError("allowed_networks_invalid") from None
    return networks


def _is_internal_allowed(value: str, networks) -> bool:
    ip = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Loopback and link-local reach this host and cloud metadata: never allowed.
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return any(ip.version == net.version and ip in net for net in networks)


def parse(url: str) -> Destination:
    raw = str(url or "").strip()
    if not raw or len(raw) > MAX_URL or re.search(r"[\x00-\x20\x7f\\]", raw):
        raise SendError("invalid_url", permanent=True)
    try:
        parts = urlsplit(raw)
        port, host = parts.port, (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        raise SendError("invalid_url", permanent=True) from None
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise SendError("scheme_not_allowed", permanent=True)
    if parts.username is not None or parts.password is not None:
        raise SendError("credentials_in_url", permanent=True)
    if parts.fragment:
        raise SendError("invalid_url", permanent=True)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host if host.isascii() else host.encode("idna").decode("ascii")
        except UnicodeError:
            raise SendError("invalid_url", permanent=True) from None
        if not _HOST_RE.match(host):
            raise SendError("invalid_url", permanent=True) from None
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    if parts.query:
        path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
    return Destination(scheme, host, port or (443 if scheme == "https" else 80), path)


def resolve(url: str, resolver=None, networks_env: str = WEBHOOK_NETWORKS) -> Destination:
    """Parse, resolve and authorize a destination."""
    dest = parse(url)
    try:
        infos = (resolver or socket.getaddrinfo)(dest.host, dest.port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise SendError("dns_failure") from None
    ips = list(dict.fromkeys(info[4][0] for info in infos))
    if not ips:
        raise SendError("dns_failure")
    if all(is_public_ip(ip) for ip in ips):
        if dest.scheme != "https":
            raise SendError("https_required", permanent=True)
        if dest.port not in PUBLIC_PORTS:
            raise SendError("port_not_allowed", permanent=True)
    else:
        networks = allowed_networks(networks_env)
        if not all(_is_internal_allowed(ip, networks) for ip in ips):
            raise SendError("address_not_allowed", permanent=True)
    ip = next((ip for ip in ips if ":" not in ip), ips[0])
    return Destination(dest.scheme, dest.host, dest.port, dest.path, ip)


def encode(event: dict) -> bytes:
    return json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(secret: str, timestamp: int, delivery_id: str, body: bytes) -> str:
    message = f"{timestamp}.{delivery_id}.".encode() + body
    return "v1=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _tls_context(ca_env: str = WEBHOOK_CA) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    extra = os.getenv(ca_env, "").strip()
    if extra:
        try:
            context.load_verify_locations(cafile=extra)
        except (OSError, ssl.SSLError):
            raise SendError("ca_file_invalid") from None
    return context


def _connect(dest: Destination, timeout: float, ca_env: str = WEBHOOK_CA):
    try:
        sock = socket.create_connection((dest.ip, dest.port), timeout=timeout)
    except TimeoutError:
        raise SendError("timeout") from None
    except OSError:
        raise SendError("connection_failed") from None
    if dest.scheme != "https":
        return sock
    try:
        return _tls_context(ca_env).wrap_socket(sock, server_hostname=dest.host)
    except SendError:
        sock.close()
        raise
    except ssl.SSLCertVerificationError:
        sock.close()
        raise SendError("certificate_invalid") from None
    except TimeoutError:
        sock.close()
        raise SendError("timeout") from None
    except (OSError, ValueError):
        sock.close()
        raise SendError("tls_failure") from None


def exchange(dest: Destination, method: str, headers: dict, body: bytes | None, *, timeout: float,
             max_answer: int = 0, connector=None, ca_env: str = WEBHOOK_CA) -> tuple[int, bytes]:
    """One request to an already authorized destination, bounded in time and size."""
    deadline = time.monotonic() + timeout
    if connector is None:
        sock = _connect(dest, timeout, ca_env)
    else:
        sock = connector(dest, timeout)
    expired = threading.Event()

    def abort():
        # Bounds servers that answer one byte at a time.
        expired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    watchdog = threading.Timer(max(0.05, deadline - time.monotonic()), abort)
    watchdog.daemon = True
    watchdog.start()
    conn = http.client.HTTPConnection(dest.host, dest.port)
    conn.sock = sock
    answer = b""
    try:
        conn.request(method, dest.path, body=body, headers={"Host": dest.netloc, "Connection": "close", **headers})
        response = conn.getresponse()
        if max_answer:
            answer = response.read(max_answer + 1)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        late = expired.is_set() or isinstance(exc, TimeoutError)
        raise SendError("timeout" if late else "invalid_response") from None
    finally:
        watchdog.cancel()
        conn.close()
        sock.close()
    if expired.is_set():
        raise SendError("timeout")
    if len(answer) > max_answer:
        raise SendError("answer_too_large")
    return response.status, answer


def send(url: str, secret: str, event: dict, *, delivery_id: str, timeout: float = TIMEOUT,
         resolver=None, connector=None, now: float | None = None) -> int:
    """Deliver one event. Returns the 2xx status or raises :class:`SendError`."""
    dest = resolve(url, resolver)
    body = encode(event)
    timestamp = int(time.time() if now is None else now)
    status, _ = exchange(dest, "POST", {
        "Content-Type": "application/json", "User-Agent": "ThreatForge-Webhook/1",
        "X-ThreatForge-Event": str(event.get("type", "")),
        "X-ThreatForge-Delivery": delivery_id,
        "X-ThreatForge-Timestamp": str(timestamp),
        "X-ThreatForge-Signature": sign(secret, timestamp, delivery_id, body),
    }, body, timeout=timeout, connector=connector)  # the answer body is never read
    if 200 <= status < 300:
        return status
    if 300 <= status < 400:
        raise SendError("redirect_refused", permanent=True)
    raise SendError(f"http_{status}", permanent=400 <= status < 500 and status not in RETRY_STATUS)
