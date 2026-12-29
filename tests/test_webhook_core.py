"""Vault sealing, webhook signature and destination policy, without the web app."""
from __future__ import annotations

import hashlib
import hmac
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.alerting import sender

EVENT = {"id": "evt_1", "type": "webhook.test", "data": {"text": "ação"}}


def _dns(*ips):
    return lambda host, port, type=0: [(2, 1, 6, "", (ip, port)) for ip in ips]


@pytest.fixture()
def server():
    """A real HTTP server on loopback; ``send`` is pointed at it by the connector."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        status, headers_out, hang = 200, {}, None

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, dict(self.headers), body))
            if Handler.hang:
                Handler.hang.wait(5)
            self.send_response(Handler.status)
            for key, value in Handler.headers_out.items():
                self.send_header(key, value)
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def dial(*_args):
        sock = socket.socket()  # not create_connection: some tests replace name resolution
        sock.connect(httpd.server_address)
        return sock

    Handler.dial = staticmethod(dial)

    def post(url="https://hooks.example/in?k=1", **kw):
        return sender.send(url, "s3cret", EVENT, delivery_id="evt_1", resolver=_dns("93.184.215.14"),
                           connector=dial, **kw)

    yield post, seen, Handler
    if Handler.hang:
        Handler.hang.set()
    httpd.shutdown()
    httpd.server_close()


def test_signature_can_be_verified_by_the_receiver(server):
    post, seen, _ = server
    assert post() == 200
    path, headers, body = seen[0]
    assert path == "/in?k=1" and headers["Host"] == "hooks.example"
    assert json.loads(body) == EVENT
    message = f"{headers['X-ThreatForge-Timestamp']}.{headers['X-ThreatForge-Delivery']}.".encode() + body
    assert headers["X-ThreatForge-Signature"] == "v1=" + hmac.new(b"s3cret", message, hashlib.sha256).hexdigest()


@pytest.mark.parametrize("status,code,permanent", [
    (302, "redirect_refused", True), (404, "http_404", True), (410, "http_410", True),
    (429, "http_429", False), (408, "http_408", False), (500, "http_500", False)])
def test_response_policy(server, status, code, permanent):
    post, seen, handler = server
    handler.status, handler.headers_out = status, {"Location": "http://169.254.169.254/"}
    with pytest.raises(sender.SendError) as err:
        post()
    assert (err.value.code, err.value.permanent) == (code, permanent)
    assert len(seen) == 1  # redirects are never followed


def test_slow_server_is_cut(server):
    post, _, handler = server
    handler.hang = threading.Event()
    with pytest.raises(sender.SendError) as err:
        post(timeout=0.5)
    assert err.value.code == "timeout" and not err.value.permanent


@pytest.mark.parametrize("url,ips,code", [
    ("http://hooks.example/", ["93.184.215.14"], "https_required"),
    ("https://hooks.example:22/", ["93.184.215.14"], "port_not_allowed"),
    ("https://hooks.example/", ["10.0.0.5"], "address_not_allowed"),
    ("https://hooks.example/", ["93.184.215.14", "127.0.0.1"], "address_not_allowed"),
    ("https://hooks.example/", ["169.254.169.254"], "address_not_allowed"),
    ("https://hooks.example/", ["::ffff:10.0.0.5"], "address_not_allowed"),
    ("https://user:pw@hooks.example/", ["93.184.215.14"], "credentials_in_url"),
    ("ftp://hooks.example/", ["93.184.215.14"], "scheme_not_allowed"),
    ("https://hooks.example/\r\nX: 1", ["93.184.215.14"], "invalid_url"),
    ("https://hooks.example/a b", ["93.184.215.14"], "invalid_url")])
def test_destination_policy(monkeypatch, url, ips, code):
    monkeypatch.delenv("THREATFORGE_WEBHOOK_ALLOWED_NETWORKS", raising=False)
    with pytest.raises(sender.SendError) as err:
        sender.resolve(url, _dns(*ips))
    assert err.value.code == code and err.value.permanent


def test_operator_can_allow_an_internal_network_but_never_loopback(monkeypatch):
    monkeypatch.setenv("THREATFORGE_WEBHOOK_ALLOWED_NETWORKS", "10.20.0.0/16, 127.0.0.0/8, 169.254.0.0/16")
    dest = sender.resolve("http://siem.corp.example:8088/x", _dns("10.20.1.9"))
    assert (dest.ip, dest.port, dest.netloc) == ("10.20.1.9", 8088, "siem.corp.example:8088")
    for ip in ("10.21.0.1", "127.0.0.1", "169.254.169.254"):
        with pytest.raises(sender.SendError):
            sender.resolve("https://siem.corp.example/", _dns(ip))


def test_untrusted_certificate_is_refused(tmp_path):
    import datetime
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "hooks.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("hooks.example")]), False)
            .sign(key, hashes.SHA256()))
    pem = tmp_path / "s.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    listener = socket.create_server(("127.0.0.1", 0))

    def accept():
        for _ in range(3):
            conn, _addr = listener.accept()
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    data = b""
                    while b"evt_1" not in data.partition(b"\r\n\r\n")[2]:
                        data += tls.recv(4096)
                    tls.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=accept, daemon=True).start()

    def connector(dest, timeout):
        port = listener.getsockname()[1]
        return sender._connect(sender.Destination("https", dest.host, port, dest.path, "127.0.0.1"), timeout)

    def post(host):
        return sender.send(f"https://{host}/", "s", EVENT, delivery_id="evt_1",
                           resolver=_dns("93.184.215.14"), connector=connector)

    with pytest.raises(sender.SendError) as err:
        post("hooks.example")
    assert err.value.code == "certificate_invalid"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("THREATFORGE_WEBHOOK_CA_FILE", str(pem))
        with pytest.raises(sender.SendError) as err:  # trusted CA, wrong name
            post("other.example")
        assert err.value.code == "certificate_invalid"
        assert post("hooks.example") == 204
    listener.close()


def test_portuguese_notice_translates_every_reason():
    """Reads the reasons from the analyzer so a new one cannot be forgotten."""
    from app.phishing import analyzer, takedown

    words = " ".join(f"banco aurora palavra{i} conta{i}" for i in range(60))
    top = f"""<html><head><title>Banco Aurora</title></head><body><p>{words}</p>{"<div><p>x</p></div>" * 40}
    <img src="https://bancoaurora.example/l.png"><script>fetch("https://api.telegram.org/bot1/x")</script>
    <form action="https://c.example/p">"""
    fields = ('<input name="cpf">', '<input type="password" name="senha">', '<input name="cartao_numero">',
              '<input name="otp" autocomplete="one-time-code">')
    brand = analyzer.BrandProfile("Banco Aurora", ["bancoaurora.example"], [])
    same = analyzer.extract(top, "https://bancoaurora.example/")
    reasons = []
    for url, html in (("https://bancoaur0ra.example/", top + fields[0]), ("https://93.184.215.14/", top + fields[1]),
                      ("https://x.example/", top + fields[2]),
                      ("https://x.example/", top.replace("<title>Banco Aurora</title>", "") + fields[3])):
        got = analyzer.analyze(html, url, brand, reference=same, favicon="a", reference_favicon="a",
                               tls_valid=False)
        reasons += [f["reason"] for f in got["factors"]]
    names = {takedown.reason_text(r, "pt") for r in reasons}
    assert not names & set(reasons), names & set(reasons)
    assert {takedown.reason_text(r, "en") for r in reasons} == set(reasons)
    assert len(takedown._PT_REASONS) == len({p.pattern for p, _ in takedown._PT_REASONS if any(
        p.fullmatch(r) for r in reasons)}), "a translation is not covered"


# ---------- integrations transport ----------
def test_integration_client_reads_json_and_refuses_the_rest(server, monkeypatch):
    from app.integrations import transport
    sender = transport.sender  # other tests reload app.*: patch the copy that transport uses
    _, seen, handler = server
    monkeypatch.setattr(sender.socket, "getaddrinfo", _dns("93.184.215.14"))
    monkeypatch.setattr(sender, "_connect", handler.dial)
    http = transport.client("https://misp.example/base", timeout=2)
    assert http("POST", "/x", {"Authorization": "k"}, {"a": 1}) == (200, None)
    path, headers, body = seen[-1]
    assert (path, headers["Authorization"], json.loads(body)) == ("/base/x", "k", {"a": 1})
    handler.status, handler.headers_out = 302, {"Location": "https://elsewhere.example/"}
    with pytest.raises(sender.SendError, match="redirect_refused"):
        http("POST", "/x", {"Authorization": "k"}, {})


def test_integration_address_policy(monkeypatch):
    from app.integrations import transport
    sender = transport.sender  # other tests reload app.*: patch the copy that transport uses
    monkeypatch.setattr(sender.socket, "getaddrinfo", _dns("10.0.0.9"))
    # The webhook permission does not open the integrations, whose answers are read.
    monkeypatch.setenv("THREATFORGE_WEBHOOK_ALLOWED_NETWORKS", "10.0.0.0/8")
    monkeypatch.delenv("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", raising=False)
    with pytest.raises(sender.SendError, match="address_not_allowed"):
        transport.check("https://misp.corp.example/")
    monkeypatch.setenv("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", "10.0.0.0/8")
    assert transport.check("https://MISP.corp.example:9443/misp/") == "https://misp.corp.example:9443/misp"
    for url, code in (("http://misp.corp.example/", "https_required"), ("https://misp.corp.example/?a=1", "invalid_url")):
        with pytest.raises(sender.SendError, match=code):
            transport.check(url)


def test_answer_size_is_bounded(server):
    _, _, handler = server
    dest = sender.Destination("https", "misp.example", 443, "/", "93.184.215.14")

    def call(limit):
        return sender.exchange(dest, "POST", {}, b"{}", timeout=2, max_answer=limit,
                               connector=handler.dial)

    original = handler.end_headers
    handler.end_headers = lambda self: (original(self), self.wfile.write(b"x" * 100))[0]
    try:
        assert call(100) == (200, b"x" * 100)
        with pytest.raises(sender.SendError, match="answer_too_large"):
            call(99)
    finally:
        handler.end_headers = original
