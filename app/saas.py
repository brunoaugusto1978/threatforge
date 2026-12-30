"""Rules of an installation that serves several customers over the internet.

``THREATFORGE_SAAS_MODE=true`` turns them on, with an Enterprise license. It is off by default and an
installation that belongs to one company does not need it. With it:

- the database itself separates the customers (:mod:`app.tenant_guard`);
- a customer cannot point to a secret of the server, only type its own;
- the alert channels of the server (``SMTP_TO``, Telegram, ``ALERT_WEBHOOK_URL``)
  receive nothing, because they would mix the alerts of all customers;
- the first operator comes from the environment, never from the public screen.

The application does not start while :func:`problems` finds something.
"""
from __future__ import annotations

import os

from app import config, license_limits, vault

_MIN_SECRET = 32
_NETWORKS = ("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", "THREATFORGE_WEBHOOK_ALLOWED_NETWORKS")


def problems() -> list[str]:
    """What is missing or unsafe. Never includes a value."""
    found = []
    if not license_limits.can_serve_several_organizations():
        found.append("it needs a ThreatForge Enterprise license")
    if not config.DATABASE_URL.startswith("postgresql"):
        found.append("DATABASE_URL must be PostgreSQL")
    if not config.COOKIE_SECURE:
        found.append("COOKIE_SECURE must be true")
    if not config.APP_BASE_URL.startswith("https://"):
        found.append("APP_BASE_URL must start with https://")
    jwt = os.environ.get("JWT_SECRET", "")
    if len(jwt) < _MIN_SECRET or jwt == config.API_KEY:
        found.append(f"JWT_SECRET must have at least {_MIN_SECRET} characters and differ from API_KEY")
    if config.API_KEY and len(config.API_KEY) < _MIN_SECRET:
        found.append(f"API_KEY must have at least {_MIN_SECRET} characters")
    if not config.REQUIRE_MFA:
        found.append("THREATFORGE_REQUIRE_MFA must not be false")
    if config.TRUSTED_PROXY_HOPS < 1:
        found.append("TRUSTED_PROXY_HOPS must be the number of proxies in front (1 or more)")
    if not (config.SMTP_HOST and config.SMTP_FROM):
        found.append("SMTP_HOST and SMTP_FROM must be set, for invitations and password recovery")
    if not vault.is_ready():
        found.append("THREATFORGE_VAULT_KEY_FILE must point to a valid key")
    # These open internal networks of the server to every customer at once.
    found += [f"{name} must be empty" for name in _NETWORKS if os.environ.get(name, "").strip()]
    return found


def check_at_startup() -> None:
    if not config.SAAS_MODE:
        return
    found = problems()
    if found:
        raise RuntimeError("THREATFORGE_SAAS_MODE is on, but: " + "; ".join(found))
