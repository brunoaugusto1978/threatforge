"""Takedown rules: abuse contacts, notice text and status lifecycle (pure logic)."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone

STATUSES = ("draft", "notified", "removed", "reappeared", "closed", "cancelled")
TERMINAL = {"closed", "cancelled"}
MONITOR_DAYS = 15
MIN_OFFLINE_GAP = timedelta(minutes=30)
_TRANSITIONS = {
    "draft": {"notified", "cancelled"},
    "notified": {"notified", "removed", "closed", "cancelled"},
    "removed": {"reappeared", "closed"},
    "reappeared": {"notified", "removed", "closed", "cancelled"},
}
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_GONE = {"dns_failure", "connection_failed"}


def can_transition(current: str, new: str) -> bool:
    return new in _TRANSITIONS.get(current, set())


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# ---------- abuse contacts (RDAP) ----------
def rdap_urls(host: str, ip: str) -> list[tuple[str, str]]:
    """(kind, url) lookups. Domain candidates go from the full host up to two labels."""
    out: list[tuple[str, str]] = []
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        for i in range(max(0, len(labels) - 4), max(1, len(labels) - 1)):
            out.append(("registrar", "https://rdap.org/domain/" + ".".join(labels[i:])))
    if ip:
        out.append(("hosting", f"https://rdap.org/ip/{ip}"))
    return out


def abuse_emails(document) -> list[str]:
    """Emails of entities whose RDAP role is ``abuse``, at any nesting level."""
    found: list[str] = []

    def walk(node, depth):
        if depth > 6 or not isinstance(node, dict):
            return
        for entity in (node.get("entities") or [])[:50]:
            if not isinstance(entity, dict):
                continue
            if "abuse" in (entity.get("roles") or []):
                card = entity.get("vcardArray")
                rows = card[1] if isinstance(card, list) and len(card) > 1 else []
                for row in rows if isinstance(rows, list) else []:
                    if isinstance(row, list) and len(row) >= 4 and row[0] == "email":
                        mail = str(row[3]).strip().lower()
                        if _EMAIL.match(mail) and mail not in found:
                            found.append(mail)
            walk(entity, depth + 1)

    walk(document, 0)
    return found[:5]


# ---------- notice ----------
def defang(url: str) -> str:
    scheme, sep, rest = str(url).partition("://")
    host, slash, path = rest.partition("/")
    return f"{scheme.replace('http', 'hxxp', 1)}{sep}{host.replace('.', '[.]')}{slash}{path}"


_TEXT = {
    "pt": {
        "subject": "Denúncia de phishing contra {brand}: {host}",
        "intro": "Identificamos uma página que aparenta imitar {brand} e solicitamos a análise e a remoção do conteúdo.",
        "url": "URL (neutralizada)", "ip": "Endereço IP", "seen": "Observada em (UTC)",
        "hash": "SHA-256 do HTML", "official": "Domínios oficiais", "why": "Evidências observadas",
        "ask": "Pedimos a suspensão do conteúdo, a preservação dos registros e a confirmação das medidas adotadas.",
        "sign": "[Nome, cargo e contato do responsável]",
    },
    "en": {
        "subject": "Phishing report targeting {brand}: {host}",
        "intro": "We identified a page that appears to impersonate {brand} and request its review and removal.",
        "url": "URL (defanged)", "ip": "IP address", "seen": "Observed at (UTC)",
        "hash": "HTML SHA-256", "official": "Official domains", "why": "Observed evidence",
        "ask": "Please suspend the content, preserve the related logs and confirm the action taken.",
        "sign": "[Name, role and contact of the person responsible]",
    },
}


_ANY = r"(.+)"
_PT_REASONS = [(re.compile(pattern), text) for pattern, text in (
    (rf"Page title uses the brand: {_ANY}\.", "O título da página usa a marca: {0}."),
    (rf"Page text uses the brand: {_ANY}\.", "O texto da página usa a marca: {0}."),
    (r"Loads (\d+) asset\(s\) directly from the brand's official domain\.",
     "Carrega {0} recurso(s) diretamente do domínio oficial da marca."),
    (r"Site icon is byte-identical to the official one\.", "O ícone do site é idêntico, byte a byte, ao oficial."),
    (r"(\d+%) of the comparable text matches the official page\.",
     "{0} do texto comparável coincide com a página oficial."),
    (r"(\d+%) of the page structure matches the official page\.",
     "{0} da estrutura da página coincide com a página oficial."),
    (r"The page asks for payment card data\.", "A página pede dados de cartão de pagamento."),
    (r"The page asks for a password\.", "A página pede uma senha."),
    (r"The page asks for a one-time code\.", "A página pede um código de uso único."),
    (r"The page asks for a national ID \(CPF/CNPJ\)\.", "A página pede um documento (CPF/CNPJ)."),
    (rf"Form data is sent to another host: {_ANY}\.", "Os dados do formulário são enviados para outro host: {0}."),
    (r"Page code sends data to the Telegram Bot API\.", "O código da página envia dados para a API de bots do Telegram."),
    (r"The page is served from a bare IP address\.", "A página é servida diretamente de um endereço IP."),
    (r"Host name is (\d+%) similar to an official domain\.", "O nome do host é {0} semelhante a um domínio oficial."),
    (r"The TLS certificate is not valid for this host\.", "O certificado TLS não é válido para este host."),
)]


def reason_text(reason: str, language: str) -> str:
    """Factor reasons are stored in English; notices may be in Portuguese."""
    if language == "pt":
        for pattern, text in _PT_REASONS:
            match = pattern.fullmatch(reason)
            if match:
                return text.format(*match.groups())
    return reason


def build_notice(*, brand: str, official_domains, url: str, host: str, ip: str,
                 observed_at: datetime, content_sha256: str, factors, language: str = "en") -> tuple[str, str]:
    t = _TEXT.get(language, _TEXT["en"])
    clean = re.sub(r"[\r\n]+", " ", str(brand))
    lines = [t["intro"].format(brand=clean), "",
             f"{t['url']}: {defang(url)}", f"{t['ip']}: {ip or '-'}",
             f"{t['seen']}: {as_utc(observed_at):%Y-%m-%d %H:%M:%S}",
             f"{t['hash']}: {content_sha256 or '-'}",
             f"{t['official']}: {', '.join(official_domains)}", "", f"{t['why']}:"]
    lines += [f"- {reason_text(f['reason'], language)}" for f in (factors or [])[:12]]
    lines += ["", t["ask"], "", t["sign"]]
    return t["subject"].format(brand=clean, host=host)[:250], "\n".join(lines)


# ---------- re-check ----------
def classify_check(*, error_code: str = "", http_status: int = 0, verdict: str = "",
                   same_content: bool = False) -> str:
    """online | offline | changed | inconclusive.

    Blocks, timeouts and server errors are NOT treated as removal: kits often
    cloak themselves from scanners, and a false "removed" would end the follow-up.
    """
    if error_code:
        return "offline" if error_code in _GONE else "inconclusive"
    if http_status in (404, 410):
        return "offline"
    if http_status >= 400 or http_status == 0:
        return "inconclusive"
    if same_content or verdict in ("phishing_likely", "suspicious"):
        return "online"
    return "changed" if verdict == "low" else "inconclusive"


def apply_check(*, status: str, outcome: str, offline_since, monitor_until,
                now: datetime) -> dict:
    """State after one check. Removal needs offline results 30+ minutes apart."""
    now, since, until = as_utc(now), as_utc(offline_since), as_utc(monitor_until)
    new = status
    if outcome == "offline":
        since = since or now
    elif outcome in ("online", "changed"):
        since = None
    if status in ("notified", "reappeared"):
        if outcome == "offline" and now - since >= MIN_OFFLINE_GAP:
            new, until = "removed", now + timedelta(days=MONITOR_DAYS)
    elif status == "removed":
        if outcome == "online":
            new, until = "reappeared", None
        elif outcome == "offline" and until is not None and now >= until:
            new = "closed"
    return {"status": new, "offline_since": since, "monitor_until": until,
            "changed": new != status}
