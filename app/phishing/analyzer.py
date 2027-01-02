"""Explainable, content-based phishing analysis of an already fetched page.

A domain-name check misses pages hosted on neutral or compromised domains. This
module inspects what the page *does* (asks for secrets) and *who it imitates*
(the brand's name, official assets, text and layout). Every point has a reason.

It reads static HTML only. A page built entirely by JavaScript yields
``inconclusive`` rather than a falsely reassuring low score.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from app.brand.similarity import ratio

MAX_ITEMS = 3000
MAX_TEXT = 200_000
_SKIP_TEXT = {"script", "style", "noscript", "template"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
         "source", "track", "wbr"}

_FIELD_RULES = (
    ("card", 25, re.compile(
        r"cc-?(number|num|csc|exp)|card.?(number|num|no\b)|num(ero)?.{0,6}cart|cartao|"
        r"\bcvv|\bcvc|cod(igo)?.{0,4}seguranca|validade")),
    ("password", 20, re.compile(r"password|passwd|\bpwd\b|senha|\bpin\b")),
    ("otp", 10, re.compile(r"one-time-code|\botp\b|\btoken\b|codigo.{0,10}(sms|verifica)|\b2fa\b")),
    ("national_id", 10, re.compile(r"\bcpf\b|\bcnpj\b|\bssn\b")),
)
_FIELD_LABEL = {"card": "payment card data", "password": "a password",
                "otp": "a one-time code", "national_id": "a national ID (CPF/CNPJ)"}
_TELEGRAM_EXFIL = re.compile(r"api\.telegram\.org/bot", re.I)


def fold(value) -> str:
    text = unicodedata.normalize("NFKD", str(value or ""))
    text = "".join(c for c in text if not unicodedata.combining(c)).casefold()
    return re.sub(r"\s+", " ", text).strip()


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def under(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains if d)


@dataclass
class Page:
    title: str = ""
    lang: str = ""
    text: str = ""
    fields: set = field(default_factory=set)
    actions: list = field(default_factory=list)
    links: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    icon: str = ""
    scripts: int = 0
    telegram_exfil: bool = False


class _Extractor(HTMLParser):
    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self.base = base
        self._based = False
        self._skip: list[str] = []
        self._in_title = False
        self._chunks: list[str] = []
        self._size = 0

    def _url(self, value) -> str:
        try:
            return urljoin(self.base, str(value or "").strip())[:2048]
        except ValueError:
            return ""

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        p = self.page
        if len(p.tags) < MAX_ITEMS:
            p.tags.append(tag)
        if tag in _SKIP_TEXT:
            self._skip.append(tag)
        if tag == "title":
            self._in_title = True
        elif tag == "html":
            p.lang = a.get("lang", "")[:20]
        elif tag == "base" and a.get("href") and not self._based:
            self._based = True  # only the first one counts, as in a browser
            self.base = self._url(a["href"]) or self.base
        elif tag == "form" and len(p.actions) < 100:
            p.actions.append(self._url(a.get("action", "")) or self.base)
        elif tag in ("input", "select", "textarea"):
            kind = a.get("type", "").lower()
            if kind in ("hidden", "submit", "button", "checkbox", "radio", "search"):
                return
            if kind == "password":
                p.fields.add("password")
            hint = fold(" ".join(a.get(k, "") for k in
                                 ("name", "id", "autocomplete", "placeholder", "aria-label")))
            hint = hint.replace("_", " ")
            for name, _pts, rule in _FIELD_RULES:
                if rule.search(hint):
                    p.fields.add(name)
        elif tag == "a" and a.get("href") and len(p.links) < MAX_ITEMS:
            p.links.append(self._url(a["href"]))
        elif tag == "link":
            if "icon" in a.get("rel", "").lower() and not p.icon:
                p.icon = self._url(a.get("href", ""))
            elif a.get("href") and len(p.resources) < MAX_ITEMS:
                p.resources.append(self._url(a["href"]))
        if tag == "script":
            p.scripts += 1
        if tag in ("img", "script", "iframe", "source") and a.get("src") and len(p.resources) < MAX_ITEMS:
            p.resources.append(self._url(a["src"]))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if self._skip and self._skip[-1] == tag:
            self._skip.pop()

    def handle_data(self, data):
        if self._in_title:
            self.page.title = (self.page.title + data)[:300]
        elif self._skip:
            if self._skip[-1] == "script" and _TELEGRAM_EXFIL.search(data):
                self.page.telegram_exfil = True
        elif self._size < MAX_TEXT:
            self._chunks.append(data)
            self._size += len(data)

    def result(self) -> Page:
        self.page.text = re.sub(r"\s+", " ", " ".join(self._chunks)).strip()[:MAX_TEXT]
        self.page.title = re.sub(r"\s+", " ", self.page.title).strip()
        return self.page


def decode_body(body: bytes, content_type: str = "") -> str:
    match = re.search(r"charset=[\"']?([\w-]+)", content_type or "", re.I) or re.search(
        r"<meta[^>]{0,200}charset=[\"']?([\w-]+)", body[:4096].decode("latin-1"), re.I)
    for name in ([match.group(1)] if match else []) + ["utf-8"]:
        try:
            return body.decode(name)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("latin-1")


def extract(html: str, base_url: str) -> Page:
    parser = _Extractor(base_url)
    parser.feed(html)
    parser.close()
    return parser.result()


def _shingles(text: str, size: int = 4) -> set:
    words = re.findall(r"\w+", fold(text))[:20_000]
    return {tuple(words[i:i + size]) for i in range(len(words) - size + 1)}


def text_similarity(a: str, b: str) -> float:
    """Containment: how much of the smaller page appears in the other."""
    x, y = _shingles(a), _shingles(b)
    small = min(len(x), len(y))
    return len(x & y) / small if small >= 8 else 0.0


def structure_similarity(a: list, b: list) -> float:
    if min(len(a), len(b)) < 30:
        return 0.0
    x = Counter(zip(a, a[1:], a[2:], a[3:]))
    y = Counter(zip(b, b[1:], b[2:], b[3:]))
    union = sum((x | y).values())
    return sum((x & y).values()) / union if union else 0.0


@dataclass
class BrandProfile:
    name: str
    official_domains: list
    terms: list = field(default_factory=list)


def _brand_terms(brand: BrandProfile) -> list[str]:
    labels = [d.split(".")[0] for d in brand.official_domains]
    terms = [fold(t) for t in [brand.name, *brand.terms, *labels]]
    return [t for t in dict.fromkeys(terms) if len(t) >= 4]


def _mentions(text: str, terms) -> list[str]:
    return [t for t in terms if re.search(rf"(?<!\w){re.escape(t)}(?!\w)", text)]


@dataclass
class Factor:
    name: str
    points: int
    reason: str
    source: str


def icon_hash(body: bytes | None) -> str:
    return hashlib.sha256(body).hexdigest() if body else ""


def analyze(html: str, final_url: str, brand: BrandProfile, *, http_status: int = 200,
            reference: Page | None = None, favicon: str = "", reference_favicon: str = "",
            tls_valid: bool | None = None) -> dict:
    """Score one page against one brand. Verdicts: official, unavailable,
    phishing_likely, suspicious, inconclusive, low."""
    host = host_of(final_url)
    page = extract(html, final_url)
    needs_render = page.scripts > 0 and len(page.text) < 200 and not page.fields
    facts = {
        "title": page.title, "lang": page.lang, "fields": sorted(page.fields),
        "form_hosts": sorted({h for h in map(host_of, page.actions) if h})[:20],
        "tag_count": len(page.tags), "text_length": len(page.text),
        "needs_render": needs_render, "text_similarity": 0.0, "structure_similarity": 0.0,
        "favicon_match": False, "official_resources": 0, "telegram_exfil": page.telegram_exfil,
    }

    def result(verdict, score, factors):
        return {"verdict": verdict, "score": score,
                "factors": [asdict(f) for f in factors], "facts": facts}

    if under(host, brand.official_domains):
        return result("official", 0, [])
    if http_status >= 400:
        return result("unavailable", 0, [])

    who: list[Factor] = []      # who the page imitates
    what: list[Factor] = []     # what the page tries to capture
    extra: list[Factor] = []
    terms = _brand_terms(brand)

    in_title = _mentions(fold(page.title), terms)
    in_text = _mentions(fold(page.text), terms)
    if in_title:
        who.append(Factor("brand_in_title", 15, f"Page title uses the brand: {', '.join(in_title[:3])}.", "HTML"))
    elif in_text:
        who.append(Factor("brand_in_text", 10, f"Page text uses the brand: {', '.join(in_text[:3])}.", "HTML"))

    official = [r for r in page.resources if under(host_of(r), brand.official_domains)]
    facts["official_resources"] = len(official)
    if official:
        who.append(Factor("official_assets", 15,
                          f"Loads {len(official)} asset(s) directly from the brand's official domain.", "HTML"))
    if favicon and favicon == reference_favicon:
        facts["favicon_match"] = True
        who.append(Factor("favicon_match", 25, "Site icon is byte-identical to the official one.", "Favicon"))
    if reference is not None:
        ts = facts["text_similarity"] = round(text_similarity(page.text, reference.text), 3)
        ss = facts["structure_similarity"] = round(structure_similarity(page.tags, reference.tags), 3)
        if ts >= 0.3:
            who.append(Factor("text_copy", 30 if ts >= 0.6 else 15,
                              f"{ts:.0%} of the comparable text matches the official page.", "Comparison"))
        if ss >= 0.7:
            who.append(Factor("layout_copy", 20, f"{ss:.0%} of the page structure matches the official page.",
                              "Comparison"))

    left = 45
    for name, points, _rule in _FIELD_RULES:
        if name in page.fields and left > 0:
            points = min(points, left)
            left -= points
            what.append(Factor(f"asks_{name}", points, f"The page asks for {_FIELD_LABEL[name]}.", "Form"))
    if page.fields:
        foreign = [h for h in facts["form_hosts"] if h != host and not under(h, brand.official_domains)]
        if foreign:
            extra.append(Factor("external_form", 10, f"Form data is sent to another host: {foreign[0]}.", "Form"))
    if page.telegram_exfil:
        what.append(Factor("telegram_exfil", 25, "Page code sends data to the Telegram Bot API.", "Script"))

    try:
        ipaddress.ip_address(host)
        extra.append(Factor("ip_host", 10, "The page is served from a bare IP address.", "URL"))
    except ValueError:
        closest = max((ratio(host, d) for d in brand.official_domains), default=0.0)
        if closest >= 0.7:
            extra.append(Factor("lookalike_domain", 10,
                                f"Host name is {closest:.0%} similar to an official domain.", "URL"))
    if tls_valid is False:
        extra.append(Factor("invalid_tls", 5, "The TLS certificate is not valid for this host.", "TLS"))

    factors = who + what + extra
    score = min(100, sum(f.points for f in factors))
    # Phishing needs both halves: imitation AND an attempt to capture data.
    if who and what and score >= 60:
        verdict = "phishing_likely"
    elif (who or what) and score >= 35:
        verdict = "suspicious"
    elif needs_render:
        verdict = "inconclusive"
    else:
        verdict = "low"
    return result(verdict, score, factors)
