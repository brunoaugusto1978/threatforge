"""Similar domain generator (typosquatting), initially focused on the Brazilian scenario.

Generates permutations of a legitimate domain to detect brand abuse:
replacement of visually similar characters, omission/duplication,
adjacent keys (QWERTY), hyphen/lure term insertion and TLD changes —
incluindo TLDs muito usados em golpes contra empresas brasileiras.
"""
from __future__ import annotations

import re

from app.brand.public_suffix import public_suffix

# TLDs commonly used in brand phishing plus cheap generic TLDs
TLDS = [
    "com", "com.br", "net", "net.br", "org", "app", "online", "site",
    "shop", "store", "info", "xyz", "top", "live", "vip", "digital",
    "com.co", "br.com", "sbs", "icu", "cfd",
]

# endings tried for every variation, most likely first
VARIATION_TLDS = ("com", "com.br", "net", "online", "site", "app", "shop", "store", "org")

# termos-isca comuns em golpes BR (banco, prêmio, support, etc.)
LURES = [
    "secure", "support", "service", "acesso", "login", "customer",
    "promocao", "premio", "sorteio", "app", "central", "oficial",
    "br", "online", "account", "cadastro", "verificar", "pagamento",
    "2via", "boleto", "pix", "ajuda", "suporte", "cliente", "conta",
    "seguro", "fatura", "atendimento",
]

# common homoglyph/visual substitutions
HOMOGLYPHS = {
    "o": ["0"], "0": ["o"], "i": ["1", "l"], "l": ["1", "i"],
    "e": ["3"], "a": ["4", "@"], "s": ["5", "$"], "b": ["8"],
    "g": ["9"], "t": ["7"], "rn": ["m"], "m": ["rn"], "cl": ["d"],
    "vv": ["w"], "w": ["vv"],
}

QWERTY = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
    "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awdx",
    "d": "sefc", "f": "drgv", "g": "fthb", "h": "gyjn", "j": "hukm",
    "k": "jil", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}


def split_domain(domain: str) -> tuple[str, str]:
    """Name and ending: ``shop.brand.com.br`` -> (``shop.brand``, ``com.br``)."""
    domain = domain.lower().strip()
    suffix = public_suffix(domain)
    if domain == suffix:  # the owner of an ending, or a name without one
        label, _, rest = domain.partition(".")
        return label, rest or "com"
    return domain[: -len(suffix) - 1], suffix


def _valid_label(label: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]", label))


def _char_swaps(label: str) -> set[str]:
    out: set[str] = set()
    # homóglifos (inclui sequências como 'rn'->'m')
    for src, repls in HOMOGLYPHS.items():
        idx = label.find(src)
        while idx != -1:
            for r in repls:
                out.add(label[:idx] + r + label[idx + len(src):])
            idx = label.find(src, idx + 1)
    # adjacent keys (typing typo)
    for i, ch in enumerate(label):
        for adj in QWERTY.get(ch, ""):
            out.add(label[:i] + adj + label[i + 1:])
    # omissão de um caractere
    for i in range(len(label)):
        out.add(label[:i] + label[i + 1:])
    # duplication
    for i in range(len(label)):
        out.add(label[:i] + label[i] + label[i:])
    # adjacent character transposition
    for i in range(len(label) - 1):
        out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])
    return out


def brand_label(domain: str) -> str:
    """Name that identifies the brand: ``www.brand.com.br`` -> ``brand``."""
    return split_domain(domain)[0].rsplit(".", 1)[-1]


def generate(domain: str, max_results: int = 2000) -> list[str]:
    """Candidate domains, excluding the original. The most likely ones come first,
    so a smaller ``max_results`` drops unusual endings and never a variation."""
    label, tld = brand_label(domain), split_domain(domain)[1]
    if not _valid_label(label):
        return []

    labels: set[str] = _char_swaps(label)
    for lure in LURES:
        labels.update((label + lure, lure + label, f"{label}-{lure}", f"{lure}-{label}"))
    names = sorted(name for name in labels if _valid_label(name) and name != label)

    # the brand name itself under every ending, then each variation, ending by ending
    out = dict.fromkeys(f"{label}.{ending}" for ending in TLDS)
    for ending in dict.fromkeys((tld, *VARIATION_TLDS)):
        out.update(dict.fromkeys(f"{name}.{ending}" for name in names))
    out.pop(f"{label}.{tld}", None)
    return list(out)[:max_results]
