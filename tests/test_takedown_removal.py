"""Evidence of a removal and abuse contacts, without network or database."""
from __future__ import annotations

import contextlib
import json

import pytest

from app.brand import discovery
from app.phishing import rdap, removal, safe_fetch, takedown

URL = "https://evil.example/login?x=1"
IANA_DNS = {"services": [[["example", "test"], ["http://plain.example/", "https://registry.example/v1/"]]]}
IANA_IP = {"services": [[["198.51.100.0/24"], ["https://rir.example/"]]]}
MAIL = {"entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "Abuse@reg.example"]]]}]}


@pytest.fixture()
def web(monkeypatch):
    pages: dict = {rdap.IANA.format("dns"): IANA_DNS, rdap.IANA.format("ipv4"): IANA_IP}
    asked: list = []

    def fetch(url, **kw):
        asked.append(url)
        page = pages.get(url, 404)
        if page is None:
            raise safe_fetch.FetchError("timeout")
        status, body = (page, b"") if isinstance(page, int) else (200, json.dumps(page).encode())
        return safe_fetch.FetchResult(url, url, "h", "1.1.1.1", status, {}, body)
    monkeypatch.setattr(safe_fetch, "fetch", fetch)
    monkeypatch.setattr(rdap, "_lists", {})
    return pages, asked


def test_the_responsible_registry_is_asked(web):
    pages, asked = web
    pages["https://registry.example/v1/domain/evil.example"] = {"status": ["active"]}
    assert rdap.domain("login.evil.example") == {"status": ["active"]}
    assert asked == [rdap.IANA.format("dns"), "https://registry.example/v1/domain/evil.example"]
    pages["https://rir.example/ip/198.51.100.7"] = MAIL
    assert rdap.network("198.51.100.7") == MAIL
    assert rdap.domain("gone.example") is None


def test_shared_redirector_is_only_the_fallback(web):
    pages, asked = web
    pages[rdap.IANA.format("dns")] = None
    pages["https://rdap.org/domain/evil.example"] = MAIL
    assert takedown.abuse_emails(rdap.domain("evil.example")) == ["abuse@reg.example"]
    pages["https://rdap.org/ip/203.0.113.1"] = None  # not in the IANA list, and it does not answer
    with pytest.raises(rdap.NoAnswer):
        rdap.network("203.0.113.1")


def test_the_registrar_record_is_followed(web):
    pages, _ = web
    pages["https://registrar.example/domain/evil.example"] = MAIL
    link = {"rel": "related", "type": "application/rdap+json", "href": "https://registrar.example/domain/evil.example"}
    assert rdap.registrar({"links": [{"rel": "self", "href": "https://x.example"}, link]}) == MAIL
    assert rdap.registrar({}) is None
    assert rdap.registrar({"links": [{**link, "href": "http://registrar.example/"}]}) is None


@pytest.fixture()
def world(monkeypatch):
    """What the registry, public DNS and the probes answer."""
    state = {"status": ["active"], "dns": discovery.LIVE, "probes": None}

    def domain(host):
        if state["status"] is None:
            raise rdap.NoAnswer
        return {"status": state["status"]}

    def resolve(host, http):
        if state["dns"] is None:
            raise discovery.SourceError("no_valid_answer")
        return state["dns"], []

    def probes(url, token, http):
        if isinstance(state["probes"], str):
            raise discovery.SourceError(state["probes"])
        return state["probes"]
    monkeypatch.setattr(rdap, "domain", domain)
    monkeypatch.setattr(discovery, "resolve_public", resolve)
    monkeypatch.setattr(discovery, "client", lambda: contextlib.nullcontext(None))
    monkeypatch.setattr(removal, "probes", probes)
    monkeypatch.delenv("THREATFORGE_GLOBALPING_TOKEN", raising=False)
    return state


def _confirm(local_dns_failed=False):
    out = removal.confirm(URL, "evil.example", local_dns_failed=local_dns_failed)
    return out["confirmed_by"], out["elsewhere"], out["not_checked"]


@pytest.mark.parametrize("status,held", [
    (["client hold"], True), (["clientHold"], True), (["Server Hold", "active"], True), (["pending delete"], True),
    (["client transfer prohibited"], False), (["active"], False), ([], False)])
def test_registry_hold(world, status, held):
    world["status"] = status
    assert _confirm()[0] == (["registry"] if held else [])


def test_public_dns(world):
    for state in (discovery.ABSENT, discovery.REGISTERED):
        world["dns"] = state
        assert _confirm(True) == (["dns"], [], [])
    world["dns"] = discovery.LIVE
    assert _confirm() == ([], [], [])          # a 404 here proves nothing about the name
    assert _confirm(True) == ([], ["dns"], [])  # only our own resolver failed


def test_silence_is_not_evidence(world):
    world["status"] = world["dns"] = None
    assert _confirm(True) == ([], [], ["registry", "dns"])


def test_probes_are_optional_and_need_two_countries(world, monkeypatch):
    world["probes"] = {"offline": ["BR", "US"], "online": [], "unknown": []}
    assert _confirm() == ([], [], [])
    monkeypatch.setenv("THREATFORGE_GLOBALPING_TOKEN", "t")
    assert _confirm() == (["probes"], [], [])
    world["probes"] = {"offline": ["BR"], "online": [], "unknown": ["US", "DE"]}
    assert _confirm() == ([], [], [])
    world["probes"] = {"offline": ["BR", "DE"], "online": ["US"], "unknown": []}
    assert _confirm() == ([], ["US"], [])
    world["probes"] = "refused_address"
    assert _confirm() == ([], [], ["probes (refused_address)"])


class Answer:
    def __init__(self, status, body=None):
        self.status_code, self.body = status, body

    def json(self):
        return self.body


class Globalping:
    def __init__(self, first, *results):
        self.first, self.results, self.sent = first, list(results), []

    def post(self, url, **kw):
        self.sent.append((url, kw))
        return self.first

    def get(self, url, **kw):
        return self.results.pop(0)


def _row(country, **result):
    return {"probe": {"country": country}, "result": result}


def test_probe_answers():
    http = Globalping(Answer(202, {"id": "m1"}), Answer(200, {"status": "in-progress"}), Answer(200, {
        "status": "finished", "results": [
            _row("BR", status="finished", statusCode=404), _row("US", status="finished", statusCode=302),
            _row("DE", status="failed", failureSource="target", rawOutput="ENOTFOUND evil.example"),
            _row("JP", status="failed", failureSource="resolver", rawOutput="ENOTFOUND evil.example"),
            _row("FR", status="failed", failureSource="target", rawOutput="Request timeout"),
            _row("GB", status="finished", statusCode=403)]}))
    assert removal.probes(URL, "tok", http, sleep=lambda s: None) == {
        "offline": ["BR", "DE"], "online": ["US"], "unknown": ["JP", "FR", "GB"]}
    url, sent = http.sent[0]
    assert sent["headers"] == {"Authorization": "Bearer tok"} and sent["json"]["target"] == "evil.example"
    assert sent["json"]["measurementOptions"] == {
        "protocol": "HTTPS", "port": 443, "request": {"method": "GET", "path": "/login", "query": "x=1"}}


@pytest.mark.parametrize("answer,code", [
    (Answer(400), "refused_address"), (Answer(422), "refused_address"), (Answer(401), "token_refused"),
    (Answer(429), "limit_reached"), (Answer(503), "no_valid_answer"), (Answer(202, []), "no_valid_answer")])
def test_probe_failures(answer, code):
    with pytest.raises(discovery.SourceError) as err:
        removal.probes(URL, "tok", Globalping(answer), sleep=lambda s: None)
    assert err.value.code == code
