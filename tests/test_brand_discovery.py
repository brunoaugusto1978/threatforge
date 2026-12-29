"""Name generation, public sources and scoring, with a scripted network (no database)."""
from __future__ import annotations

import socket

import pytest

from app.brand import discovery as d
from app.brand import typosquat
from app.brand.scoring import score_finding


class Http:
    """Answers by URL and record type; an exception or a missing entry is a failure."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def get(self, url, params=None, timeout=None):
        key = (params or {}).get("type") or {d.CRTSH_URL: "ct", d.RDAP_SERVICES_URL: "iana"}.get(url, "rdap")
        self.calls.append((key, url, params))
        status, body = self.answers.get(key, (502, None))

        class Answer:
            status_code = status

            @staticmethod
            def json():
                if isinstance(body, Exception):
                    raise body
                return body
        return Answer


def dns(*live, registered=(), broken=()):
    def lookup(name):
        if name in broken:
            raise d.SourceError("dns_unavailable")
        if name in live or name == "example.com":
            return d.LIVE, ["192.0.2.1"]
        return (d.REGISTERED, []) if name in registered else (d.ABSENT, [])
    return lookup


def find(lookup, http=None, own=("aurora.com.br",), known=(), **kw):
    return d.discover(list(own), set(own), set(known), http or Http({"ct": (200, [])}), lookup=lookup, **kw)


def test_the_brand_name_under_other_endings_and_every_variation_are_generated():
    names = typosquat.generate("aurora.com.br")
    assert {"aurora.com", "aurora.online"} <= set(names) and not {"aurora.com.br"} & set(names)
    for name in ("aur0ra.com.br", "secure-aurora.com", "aurora-boleto.com.br", "aurorapix.com", "auroraa.com"):
        assert name in names, name
    assert len(names) == len(set(names)) <= 2000
    short = {n.split(".")[0] for n in typosquat.generate("cbgsecurity.com.br", 600)}
    assert short == {n.split(".")[0] for n in typosquat.generate("cbgsecurity.com.br")}
    assert typosquat.brand_label("www.aurora.com.br") == "aurora"


def test_only_existing_names_are_found_and_own_subdomains_are_not():
    ct = [{"name_value": "*.aurora-ofertas.net\nshop.aurora.com.br\nmail@aurora.com", "not_before": "2026-12-01T00:00:00"},
          {"name_value": "www.aurora-ofertas.net", "not_before": "2026-11-01T00:00:00"}]
    out = find(dns("aurora.com", "aurora-ofertas.net", "shop.aurora.com.br", registered=["aur0ra.com"]),
               Http({"ct": (200, ct)}))
    assert set(out["hosts"]) == {"aurora.com", "aurora-ofertas.net", "aur0ra.com"}
    assert out["hosts"]["aurora-ofertas.net"]["source"] == "ct_log"
    assert out["hosts"]["aurora-ofertas.net"]["cert_since"] == "2026-11-01T00:00:00"  # a renewal is not news
    assert out["hosts"]["aur0ra.com"]["state"] == d.REGISTERED
    assert out["certificates"] == "ok" and out["checked"] > 1000


def test_a_known_name_that_disappeared_is_reported_as_absent():
    out = find(dns("aurora.com"), known=["old-aurora.example"])
    assert out["hosts"]["old-aurora.example"]["state"] == d.ABSENT


@pytest.mark.parametrize("answer", [(502, None), (429, None), (200, ValueError("html")), (200, {"error": "x"})])
def test_certificate_search_failure_does_not_stop_the_dns_scan(answer):
    out = find(dns("aurora.com"), Http({"ct": answer}))
    assert out["certificates"] == "no_valid_answer" and set(out["hosts"]) == {"aurora.com"}


def test_dns_that_cannot_be_trusted_stops_the_scan():
    with pytest.raises(d.SourceError) as offline:
        find(lambda name: (d.ABSENT, []))
    assert offline.value.code == "dns_unavailable"
    with pytest.raises(d.SourceError) as liar:
        find(lambda name: (d.LIVE, ["198.51.100.1"]))
    assert liar.value.code == "dns_rewrites_answers"
    names = typosquat.generate("aurora.com.br")
    with pytest.raises(d.SourceError):
        find(dns(broken=names[:len(names) // 5]))
    out = find(dns("aurora.net", broken=["aurora.com"]), known=["aurora.com"])
    assert set(out["hosts"]) == {"aurora.net"} and out["dns_errors"] == 1  # unknown is not the same as offline


def test_an_ending_that_answers_for_any_name_is_ignored():
    real = dns("aurora.com")
    out = find(lambda name: (d.LIVE, ["198.51.100.9"]) if name.endswith(".site") else real(name))
    assert out["ignored_endings"] == ["site"] and set(out["hosts"]) == {"aurora.com"}


def test_several_official_domains_are_all_covered():
    out = find(dns("aur0ra.com", "bol3to.com"), own=("aurora.com.br", "boleto.com.br", "aurora.com"))
    assert set(out["hosts"]) == {"aur0ra.com", "bol3to.com"}


def test_a_time_limit_leaves_the_least_likely_names_and_says_how_many(monkeypatch):
    clock = iter(range(10_000))
    monkeypatch.setattr(d.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(d, "WORKERS", 1)
    out = find(dns("known.example", "aurora.com"), known=["known.example"], seconds=100)
    assert 90 < out["checked"] < 110 and out["not_checked"] > 1000
    assert set(out["hosts"]) == {"known.example", "aurora.com"}


def test_public_dns_answers_and_the_local_resolver_is_the_reserve(monkeypatch):
    def ask(a, aaaa=(200, {"Status": 0})):
        return d.resolve_public("aur0ra.com", Http({"A": a, "AAAA": aaaa}))
    alias = [{"type": 5, "data": "x.example."}]
    assert ask((200, {"Status": 0, "Answer": [*alias, {"type": 1, "data": "192.0.2.7"}]})) == (d.LIVE, ["192.0.2.7"])
    assert ask((200, {"Status": 0}), (200, {"Status": 0, "Answer": [{"type": 28, "data": "2001:db8::1"}]}))[0] == d.LIVE
    assert ask((200, {"Status": 0})) == (d.REGISTERED, [])
    assert ask((200, {"Status": 3})) == (d.ABSENT, [])
    assert ask((200, {"Status": 3, "Answer": alias})) == (d.REGISTERED, [])
    for broken in ((200, {"Status": 2}), (429, None), (200, ValueError("html"))):
        with pytest.raises(d.SourceError):
            ask(broken)
    assert d.pick_lookup(Http({})) is d.resolve
    assert d.pick_lookup(Http({"A": (200, {"Status": 0, "Answer": [{"type": 1, "data": "192.0.2.7"}]})})) is not d.resolve


def test_resolver_codes(monkeypatch):
    def fail(code):
        def getaddrinfo(name, port):
            assert name.endswith(".")
            raise socket.gaierror(code, "x")
        monkeypatch.setattr(d.socket, "getaddrinfo", getaddrinfo)
        return d.resolve("aurora.com")
    assert fail(socket.EAI_NONAME) == (d.ABSENT, [])
    assert fail(socket.EAI_NODATA) == (d.REGISTERED, [])
    with pytest.raises(d.SourceError):
        fail(socket.EAI_AGAIN)


IANA = (200, {"services": [[["br"], ["https://rdap.registry.example/"]], [["com"], ["http://plain.example/"]]]})


@pytest.fixture(autouse=True)
def _no_cached_registries(monkeypatch):
    monkeypatch.setattr(d, "_registries", {"at": None, "urls": {}})


def test_the_registry_of_the_ending_is_asked_and_the_list_is_read_once():
    http = Http({"iana": IANA, "rdap": (200, {"events": [{"eventAction": "registration", "eventDate": "2024-08-09T12:15:05Z"}]})})
    assert d.registered_at("a.aurora.com.br", http) == d.registered_at("aurora.com.br", http) == "2024-08-09T12:15:05Z"
    assert [c[1] for c in http.calls] == [d.RDAP_SERVICES_URL] + ["https://rdap.registry.example/domain/aurora.com.br"] * 2
    assert d.registered_at("aurora.com", http) is None and d.registered_at("aurora.co", http) is None  # no https service
    assert d.registered_at("aurora.com.br", Http({"rdap": (404, None)})) is None
    with pytest.raises(d.SourceError):
        d.registered_at("aurora.com.br", Http({"rdap": (429, None)}))


def test_inspection_uses_real_answers_and_admits_failures(monkeypatch):
    monkeypatch.setattr(d, "RDAP_PAUSE", 0)
    good = Http({"iana": IANA, "NS": (200, {"Status": 0, "Answer": [{"type": 2, "data": "NS1.Sedo.com."}]}),
                 "MX": (200, {"Status": 0, "Answer": [{"type": 5, "data": "x.example."}, {"type": 15, "data": "0 ."}]}),
                 "rdap": (200, {"events": [{"eventAction": "registration", "eventDate": "2024-08-09T12:15:05Z"}]})})
    facts = d.inspect("login.aurora.adv.br", d.LIVE, good, deep=True, urlhaus=lambda name: True)
    assert facts == {"unverified": [], "nameservers": ["ns1.sedo.com"], "parked": True, "mx": False,
                     "registered_at": "2024-08-09T12:15:05Z", "urlhaus_listed": True}
    assert good.calls[3][1].endswith("/aurora.adv.br")
    bad = d.inspect("aur0ra.com.br", d.LIVE, Http({}), deep=True, urlhaus=None)
    assert bad == {"unverified": ["nameservers", "mx", "registered_at"]}
    real_mx = Http({"MX": (200, {"Status": 0, "Answer": [{"type": 15, "data": "10 mail.example."}]})})
    assert d.accepts_mail("aur0ra.com", real_mx) is True


def test_registrar_default_nameservers_are_not_parking():
    assert d.is_parked(["dns1.registrar-servers.com"]) is False
    assert d.is_parked(["ns1.jordan.com"]) is False
    assert d.is_parked(["ns1.dan.com"]) is True and d.is_parked(["ns2.sedoparking.com"]) is True


def test_lure_terms_do_not_come_from_the_ending_or_the_brand():
    def lure(name, label):
        return [f for f in score_finding(name, 50, {}, label)[2] if f["name"] == "lure_term"]
    assert not lure("aur0ra.com.br", "aurora") and not lure("appmax.net", "appmax") and not lure("abreu.com", "x")
    assert lure("aurora-br.com", "aurora") and lure("aurorapix.com", "aurora") and lure("loginaurora.com", "aurora")
