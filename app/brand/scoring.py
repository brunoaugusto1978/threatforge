"""Explainable scoring for brand findings.

Principle: separate EXISTENCE (similar domain exists/resolves) from THREAT
ATIVA (capaz de phishing ou já malicioso). Similaridade e "resolve" sozinhos
são contexto fraco — geram no máximo "low". Para "suspicious"/"malicious" é
preciso ao menos um sinal forte: MX, URLhaus, registro recente ou cert novo.

This reduces false positives from parked/for-sale domains, which are
resale speculation, not an attack.
"""
import re
from dataclasses import asdict, dataclass

from app.brand.typosquat import LURES, split_domain

VERDICTS = [(70, "malicious"), (45, "suspicious"), (15, "low")]

# sinais que, sozinhos, NÃO bastam para passar de "low"
RISK_SIGNALS = {"mx_record", "urlhaus", "very_new_domain", "new_domain", "fresh_cert"}


@dataclass
class Factor:
    name: str
    points: int
    reason: str
    source: str


def _lure(domain: str, label: str) -> str | None:
    """Lure term added to the brand name. The ending and the name itself do not count,
    and a short term counts only as a separate word (``br`` is not in ``abreu``)."""
    name = split_domain(domain)[0]
    words = re.split(r"[^a-z0-9]+", name.replace(label, "-") if label else name)
    return next((l for l in LURES if l in words or (len(l) > 3 and any(l in w for w in words))), None)


def score_finding(
    domain: str,
    similarity: int,
    evidence: dict,
    brand_label: str = "",
) -> tuple[int, str, list[dict]]:
    """evidence pode conter: resolves(bool), mx(bool), age_days(int|None),
    cert_age_days(int|None), urlhaus_listed(bool), parked(bool),
    nameservers(list)."""
    factors: list[Factor] = []
    strong = set()

    # 1. Similaridade — contexto, pesos baixos
    if similarity >= 90:
        factors.append(Factor("high_similarity", 20,
            f"Domain {similarity}% similar to the monitored brand.", "ThreatForge"))
    elif similarity >= 75:
        factors.append(Factor("similarity", 10,
            f"Domain {similarity}% similar to the monitored brand.", "ThreatForge"))
    elif similarity >= 60:
        factors.append(Factor("similarity", 5,
            f"Domain {similarity}% similar to the brand.", "ThreatForge"))

    # 2. Termo-isca
    lure_hit = _lure(domain, brand_label)
    if lure_hit:
        factors.append(Factor("lure_term", 8,
            f"Contains a term common in scams: '{lure_hit}'.", "ThreatForge"))

    # 3. Existência ativa — fraco
    if evidence.get("resolves"):
        factors.append(Factor("resolves", 6,
            "Domain resolves to an IP address (infrastructure exists).", "DNS"))

    # 4. SINAL FORTE: MX (capaz de phishing por e-mail)
    if evidence.get("mx"):
        factors.append(Factor("mx_record", 22,
            "Has an MX record, so it can receive e-mail (phishing).", "DNS"))
        strong.add("mx_record")

    # 5. STRONG SIGNAL: domain age (RDAP)
    age = evidence.get("age_days")
    if age is not None:
        if age <= 7:
            factors.append(Factor("very_new_domain", 25,
                f"Registered only {age} day(s) ago, typical of an active campaign.", "RDAP"))
            strong.add("very_new_domain")
        elif age <= 30:
            factors.append(Factor("new_domain", 15,
                f"Registered {age} days ago.", "RDAP"))
            strong.add("new_domain")
        elif age <= 90:
            factors.append(Factor("recent_domain", 6,
                f"Registered {age} days ago.", "RDAP"))

    # 6. SINAL FORTE: certificado recente (CT)
    cert_age = evidence.get("cert_age_days")
    if cert_age is not None and cert_age <= 7:
        factors.append(Factor("fresh_cert", 12,
            f"First valid TLS certificate issued {cert_age} day(s) ago (CT logs).", "crt.sh"))
        strong.add("fresh_cert")

    # 7. SINAL FORTE: já malicioso no URLhaus
    if evidence.get("urlhaus_listed"):
        factors.append(Factor("urlhaus", 45,
            "Domain is already listed in URLhaus as malware/phishing.", "abuse.ch URLhaus"))
        strong.add("urlhaus")

    # 8. What the page shows. A harmless page does not lower the risk: the abuse can
    # be at another address of the site, or hidden from automatic visits.
    page = (evidence.get("page") or {}).get("verdict") if evidence.get("resolves") else None
    if page == "phishing_likely":
        factors.append(Factor("phishing_page", 60,
            "The page imitates the brand and tries to capture data.", "Page analysis"))
        strong.add("phishing_page")
    elif page == "suspicious":
        factors.append(Factor("suspicious_page", 15,
            "The page has signs of imitating the brand or capturing data.", "Page analysis"))
        strong.add("suspicious_page")
    elif page == "official":
        factors.append(Factor("official_page", 0, "The address leads to an official site.", "Page analysis"))

    score = min(100, max(0, sum(f.points for f in factors)))

    # --- Redutores de falso positivo ---
    parked = bool(evidence.get("parked"))
    if parked:
        factors.append(Factor("parked", 0,
            "Parked/for-sale domain (parking nameserver). Likely "
            "resale speculation, not active attack.", "DNS/NS"))

    if page == "phishing_likely":
        score = max(score, VERDICTS[0][0])
    verdict = "info"
    for threshold, name in VERDICTS:
        if score >= threshold:
            verdict = name
            break

    # Sem nenhum sinal FORTE de ameaça, rebaixa para no máximo "low":
    # similarity + DNS resolution + lure term are not enough for "suspicious".
    if verdict in ("suspicious", "malicious") and not strong:
        verdict = "low"

    # Parked/for-sale domain never exceeds "low" if there is no
    # strong signal of active malicious use (MX, URLhaus or a phishing page).
    if parked and not ({"mx_record", "urlhaus", "phishing_page"} & strong):
        if verdict in ("suspicious", "malicious"):
            verdict = "low"

    return score, verdict, [asdict(f) for f in factors]
