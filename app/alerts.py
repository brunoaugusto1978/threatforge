"""Despacho de alertas nos principais canais: Telegram, webhook e e-mail SMTP.

Each channel is independent and best-effort: one channel failure does not block the
other channels nor the scan. Only configured channels (via env) are triggered.
These channels belong to the server, so in SaaS mode they send nothing: each customer
receives its alerts through its own webhooks (``queue_*_event``).
"""
from __future__ import annotations

import logging
import smtplib
from html import escape
from email.message import EmailMessage

import httpx

from app import config, mailer
from app.alerting import service as webhooks
from app.models import Brand, BrandFinding, CredentialIdentity, MonitoredAsset, utcnow

logger = logging.getLogger(__name__)

_VERDICT_RANK = {"info": 0, "low": 1, "suspicious": 2, "malicious": 3}
_VERDICT_EMOJI = {"malicious": "🔴", "suspicious": "🟠", "low": "🟡", "info": "⚪"}


def should_alert(verdict: str) -> bool:
    threshold = _VERDICT_RANK.get(config.ALERT_MIN_VERDICT, 2)
    return _VERDICT_RANK.get(verdict, 0) >= threshold


def _defang(domain: str) -> str:
    return domain.replace(".", "[.]")


REASONS = {"new": "New look-alike domain", "escalated": "The risk of a known domain increased",
           "returned": "A domain that was offline is back"}


PAGE = {"phishing_likely": "Page: phishing likely", "suspicious": "Page: suspicious",
        "inconclusive": "Page: could not be judged, it depends on scripts", "low": "Page: low risk at the home page",
        "official": "Page: leads to an official site", "unavailable": "Page: did not answer",
        "not_opened": "Page: not opened, the address is not allowed"}


def verdict_rank(verdict: str | None) -> int:
    return _VERDICT_RANK.get(verdict or "", 0)


def _summary(brand: Brand, f: BrandFinding) -> dict:
    ev = f.evidence or {}
    return {
        "brand": brand.name,
        "domain": _defang(f.domain),
        "verdict": f.verdict,
        "score": f.score,
        "similarity": f.similarity,
        "source": f.source,
        "resolves": ev.get("resolves"),
        "age_days": ev.get("age_days"),
        "urlhaus_listed": ev.get("urlhaus_listed"),
        "page_verdict": (ev.get("page") or {}).get("verdict"),
        "analysis_id": (ev.get("page") or {}).get("analysis_id"),
        "finding_id": f.id,
    }


def _telegram(text: str) -> None:
    if config.SAAS_MODE or not (config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID):
        return
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        httpx.post(
            url,
            json={
                "chat_id": config.TELEGRAM_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=15.0,
        ).raise_for_status()
    except Exception as exc:
        logger.warning("Alerta Telegram falhou: %s", type(exc).__name__)


def _webhook(payload: dict) -> None:
    if config.SAAS_MODE or not config.ALERT_WEBHOOK_URL:
        return
    try:
        httpx.post(config.ALERT_WEBHOOK_URL, json=payload, timeout=15.0).raise_for_status()
    except Exception as exc:
        logger.warning("Alerta webhook falhou: %s", type(exc).__name__)


def _email(subject: str, body: str) -> None:
    if config.SAAS_MODE or not (config.SMTP_HOST and config.SMTP_FROM and config.SMTP_TO):
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config.SMTP_FROM
    msg["To"] = ", ".join(config.SMTP_TO)
    msg.set_content(body)
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=20.0) as server:
            if config.SMTP_STARTTLS:
                server.starttls(context=mailer.tls_context())
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(msg)
    except Exception as exc:
        logger.warning("Alerta e-mail falhou: %s", type(exc).__name__)


def send_finding_alert(brand: Brand, f: BrandFinding, reason: str = "new") -> dict:
    """Sends a finding alert to all configured channels."""
    s = {**_summary(brand, f), "reason": reason}
    why, page = REASONS[reason], PAGE.get(s["page_verdict"], "Page: not opened")
    emoji = _VERDICT_EMOJI.get(f.verdict, "⚪")
    top = sorted(f.score_factors or [], key=lambda x: -x["points"])[:4]
    reasons = "; ".join(x["reason"] for x in top)

    text = (
        f"{emoji} <b>ThreatForge — Brand abuse</b>\n"
        f"{why}\n"
        f"Brand: <b>{escape(brand.name)}</b>\n"
        f"Domain: <code>{escape(_defang(f.domain))}</code>\n"
        f"Verdict: <b>{f.verdict.upper()}</b> (score {f.score}/100, "
        f"{f.similarity}% similar)\n"
        f"{page}\n"
        f"Reasons: {escape(reasons) or 'n/a'}"
    )
    subject = f"[ThreatForge] {f.verdict.upper()} — brand abuse {brand.name}: {_defang(f.domain)}"
    body = (
        f"Possible brand abuse involving {brand.name}. {why}.\n\n"
        f"Domain: {_defang(f.domain)}\n"
        f"Verdict: {f.verdict} | Score: {f.score}/100 | Similarity: {f.similarity}%\n"
        f"{page}\n"
        f"Source: {f.source}\n\n"
        f"Factors:\n" + "\n".join(f"- {x['reason']} ({x['source']})" for x in (f.score_factors or []))
        + f"\n\nFinding ID: {f.id}. Review it in the dashboard/API before taking any takedown action."
    )

    _telegram(text)
    _webhook({"type": "brand_abuse", **s, "factors": f.score_factors})
    _email(subject, body)
    return s


def queue_finding_event(db, brand: Brand, f: BrandFinding, *, reason: str = "new", resend: bool = False) -> int:
    """Queue the signed webhooks of this tenant. The caller commits."""
    first = reason == "new" and not resend
    return webhooks.emit(
        db, tenant_id=f.tenant_id, event_type="brand_abuse.detected",
        key=str(f.id) if first else f"{f.id}:{utcnow().isoformat()}",
        data={**_summary(brand, f), "domain": f.domain, "reason": reason, "factors": f.score_factors or []})


def queue_subdomain_event(db, brand: Brand, kind: str, data: dict, now) -> int:
    """``subdomain.abandoned`` or ``subdomain.discovered``. The caller commits."""
    return webhooks.emit(db, tenant_id=brand.tenant_id, event_type=kind,
                         key=f"{brand.id}:{data.get('host') or data.get('domain')}:{now.isoformat()}",
                         data={"brand": brand.name, **data})


def send_subdomain_alert(brand: Brand, kind: str, data: dict) -> None:
    """The channels of the server, best-effort."""
    if kind == "subdomain.abandoned":
        title = "Abandoned subdomain"
        text = (f"{_defang(data['host'])} points to {_defang(data['points_to'])}, which does not exist. Remove the DNS "
                "record if it is no longer used: somebody else may be able to take that address.")
    else:
        title = "New subdomain"
        more = data["count"] - len(data["hosts"][:10])
        text = ", ".join(_defang(h) for h in data["hosts"][:10]) + (f" and {more} more" if more else "")
    _telegram(f"<b>ThreatForge — {title}</b>\nBrand: <b>{escape(brand.name)}</b>\n{escape(text)}")
    _webhook({"type": kind, "brand": brand.name, **data})
    _email(f"[ThreatForge] {title}: {brand.name}", f"Brand: {brand.name}\n\n{text}")


def queue_vip_event(db, asset: MonitoredAsset, identity: CredentialIdentity, *, resend: bool = False) -> int:
    """Same content as the VIP alert: never a password. The caller commits."""
    suffix = utcnow().isoformat() if resend else identity.leak_count
    return webhooks.emit(
        db, tenant_id=asset.tenant_id, event_type="credential.vip_exposed", key=f"{identity.id}:{suffix}",
        data={"vip": asset.label, "criticality": asset.criticality, "email": identity.email,
              "domain": identity.domain, "leak_count": identity.leak_count,
              "sources": list(identity.sources or []), "stealer_families": list(identity.stealer_families or []),
              "max_risk": identity.max_risk, "asset_id": asset.id})


def alert_reason(f: BrandFinding, *, previous_verdict: str | None, back_online: bool) -> str | None:
    """Why this finding deserves an alert now, or None. The same fact alerts once."""
    if not should_alert(f.verdict) or f.status in ("false_positive", "takedown_requested"):
        return None  # a takedown has its own follow-up
    if not f.alerted:
        return "new"
    alerted_as = ((f.evidence or {}).get("watch") or {}).get("alerted_verdict") or previous_verdict
    if verdict_rank(f.verdict) > verdict_rank(alerted_as):
        return "escalated"
    return "returned" if back_online else None


def mark_alerted(f: BrandFinding) -> None:
    evidence = dict(f.evidence or {})
    evidence["watch"] = {**(evidence.get("watch") or {}), "alerted_verdict": f.verdict}
    f.evidence, f.alerted = evidence, True


def send_vip_credential_alert(asset: MonitoredAsset, identity: CredentialIdentity) -> dict:
    """Alerta prioritário: uma identidade VIP monitorada apareceu em leak de credencial.

    Best-effort nos canais configurados. NUNCA inclui senha/plaintext — só o e-mail
    do VIP (destino é o canal da própria org), contagem de leaks, fontes e risco.
    """
    s = {
        "type": "vip_credential_leak",
        "vip": asset.label,
        "criticality": asset.criticality,
        "email": identity.email,
        "domain": identity.domain,
        "leak_count": identity.leak_count,
        "sources": list(identity.sources or []),
        "stealer_families": list(identity.stealer_families or []),
        "max_risk": identity.max_risk,
        "identity_hash": identity.identity_hash,
        "asset_id": asset.id,
    }
    text = (
        "🔴 <b>ThreatForge — VIP credential leak</b>\n"
        f"VIP: <b>{escape(asset.label)}</b> ({asset.criticality})\n"
        f"E-mail: <code>{escape(identity.email)}</code>\n"
        f"Leaks: <b>{identity.leak_count}</b> · risco {identity.max_risk}/100\n"
        f"Fontes: {escape(', '.join(s['sources'])) or 'n/d'}"
    )
    subject = f"[ThreatForge] VIP credential leak — {asset.label} ({identity.email})"
    body = (
        "A monitored VIP identity appeared in a credential leak.\n\n"
        f"VIP: {asset.label} ({asset.criticality})\n"
        f"E-mail: {identity.email}\n"
        f"Leaks: {identity.leak_count} | Max risk: {identity.max_risk}/100\n"
        f"Sources: {', '.join(s['sources'])}\n"
        f"Stealer families: {', '.join(s['stealer_families'])}\n\n"
        "No password is included by design. Review it in the dashboard/API."
    )
    _telegram(text)
    _webhook(s)
    _email(subject, body)
    return s
