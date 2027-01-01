"""Which part of a host name was registered: ``shop.brand.com.br`` -> ``brand.com.br``.

Uses an unmodified copy of the Public Suffix List (https://publicsuffix.org, MPL 2.0), in
``public_suffix_list.dat``. It also knows the services where each customer has a name of its own
(``brand.vercel.app``). No network access.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_LIST = Path(__file__).with_name("public_suffix_list.dat")


@lru_cache(maxsize=1)
def _rules() -> frozenset[str]:
    rules = set()
    for line in _LIST.read_text(encoding="utf-8").splitlines():
        rule = line.split(maxsplit=1)[0] if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        mark = next((m for m in ("!", "*.") if rule.startswith(m)), "")
        name = rule[len(mark):]
        rules.add(mark + (name if name.isascii() else name.encode("idna").decode("ascii")))
    return frozenset(rules)


def public_suffix(host: str) -> str:
    """The ending under which anybody can register a name. Unknown endings have one label."""
    labels, rules = host.split("."), _rules()
    for start in range(len(labels)):  # the longest rule wins
        name = ".".join(labels[start:])
        parent = ".".join(labels[start + 1:])
        if "!" + name in rules:
            return parent
        if name in rules or (parent and "*." + parent in rules):
            return name
    return labels[-1]


def registered_domain(host: str) -> str:
    """The registered domain of a host. A public suffix itself is returned as it came."""
    suffix = public_suffix(host)
    if host == suffix:
        return host
    return f"{host[: -len(suffix) - 1].rsplit('.', 1)[-1]}.{suffix}"
