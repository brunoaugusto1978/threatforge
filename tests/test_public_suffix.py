"""Registered domain of a host, with the cases published by publicsuffix.org."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.brand.public_suffix import public_suffix, registered_domain
from app.brand.typosquat import brand_label, generate, split_domain


def _ascii(name: str) -> str:
    return name.lower().encode("idna").decode("ascii")


def test_published_cases():
    text = Path(__file__).with_name("public_suffix_cases.txt").read_text(encoding="utf-8")
    cases = re.findall(r"^checkPublicSuffix\('([^'.][^']*)', (?:'([^']+)'|null)\);", text, re.M)
    assert len(cases) > 60
    for host, expected in cases:
        host = _ascii(host)
        # Without a registered domain, the host is the ending itself.
        assert registered_domain(host) == (_ascii(expected) if expected else host), host
        assert expected or public_suffix(host) == host


@pytest.mark.parametrize("host, label, ending", [
    ("loja.empresa.com", "empresa", "com"), ("loja.empresa.com.br", "empresa", "com.br"),
    ("loja.empresa.com.mx", "empresa", "com.mx"), ("loja.empresa.gov.br", "empresa", "gov.br"),
    ("empresa.sp.gov.br", "empresa", "sp.gov.br"), ("empresa.br.com", "empresa", "br.com"),
    ("empresa.vercel.app", "empresa", "vercel.app"), ("empresa.example", "empresa", "example"),
])
def test_the_search_of_a_subdomain_uses_the_name_of_the_brand(host, label, ending):
    assert brand_label(host) == label and split_domain(host)[1] == ending
    names = generate(host)
    assert f"{label}.{ending}" not in names and f"{label}-pix.com" in names
