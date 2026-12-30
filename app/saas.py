"""One installation that serves several customers over the internet (``THREATFORGE_SAAS_MODE``).

The rules, and the separation of the customers inside the database, belong to ThreatForge
Enterprise. Community only loads them, and does not start without the package and its license.
"""
from __future__ import annotations

import os

from app import config, enterprise_adapter, license_limits, tenant_guard, vault

_NETWORKS = ("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", "THREATFORGE_WEBHOOK_ALLOWED_NETWORKS")
_ENTERPRISE = "THREATFORGE_SAAS_MODE needs ThreatForge Enterprise, installed and with a license"


def _package():
    """An expired license must not stop a service that is running."""
    return enterprise_adapter.load_saas() if license_limits.can_serve_several_organizations() else None


def problems() -> list[str]:
    """What is missing or unsafe. Never includes a value."""
    package = _package()
    if package is None:
        return [_ENTERPRISE]
    return package.problems({
        "postgresql": config.DATABASE_URL.startswith("postgresql"), "cookie_secure": config.COOKIE_SECURE,
        "base_url": config.APP_BASE_URL, "jwt_secret": os.environ.get("JWT_SECRET", ""), "api_key": config.API_KEY,
        "require_mfa": config.REQUIRE_MFA, "proxy_hops": config.TRUSTED_PROXY_HOPS,
        "mail": bool(config.SMTP_HOST and config.SMTP_FROM), "vault": vault.is_ready(),
        "open_networks": [name for name in _NETWORKS if os.environ.get(name, "").strip()]})


def check_at_startup() -> None:
    if config.SAAS_MODE:
        found = problems()
        if found:
            raise RuntimeError("The SaaS mode cannot start: " + "; ".join(found))


def separate_customers(engine=None) -> None:
    """The application passes ``engine`` and prepares the database. The workers only use it."""
    if not config.SAAS_MODE:
        return
    package = _package()
    if package is None:
        raise RuntimeError(_ENTERPRISE)
    tenant_guard.use(package.barrier(), engine)
