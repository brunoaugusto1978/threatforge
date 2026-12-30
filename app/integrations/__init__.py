"""Integration contract & registry (Community).

Community ships only **descriptors + public schemas + stubs**. The real
connectors (MISP/OpenCTI/...), API keys, scheduled sync, push/pull and the
required anti-SSRF validation live in ``threatforge-enterprise``, which calls
:func:`register_connector` to plug real implementations into this registry.

No outbound network calls, no SDKs (pymisp/pycti), and no secrets exist here —
keeping the open-source supply-chain/SSRF surface at zero.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.features import EnterpriseFeatureRequired, Feature
from app.integrations import schemas


@dataclass(frozen=True)
class IntegrationDescriptor:
    name: str
    title: str
    feature: Feature
    capabilities: tuple[str, ...]
    config_schema: type
    premium: bool = True
    description: str = ""
    planned: bool = False  # announced, but no connector exists yet


class Connector(Protocol):
    """Implemented in threatforge-enterprise; never in Community.

    ``http(method, path, headers, body) -> (status, parsed JSON)`` is supplied by
    the host, already bound to the configured server (``app.integrations.transport``).
    Failures raise an exception with a stable ``code`` attribute.
    """

    def test(self, http, config: dict, secrets: dict) -> dict: ...

    def page(self, http, config: dict, secrets: dict, *, since: int, page: int) -> dict:
        """Import. With ``cursor_paging = True`` it also receives ``after``, the ``next`` of
        the previous page. ``gone`` lists references to withdraw now."""

    # ``seen(http, digests) -> {digest: count}`` instead of ``page``: see ``app.integrations.passwords``.
    # A connector that sends has ``push`` instead of ``page`` (see ``app.integrations.push``).
    # ``push`` may answer ``{"refused": [references], "created": bool}``: what the other side did
    # not keep, and that it had lost what was sent before. Optional: ``batch`` (size),
    # ``verdict_only`` (a new score alone is not sent) and ``finish(http, config, secrets)``.


REGISTRY: dict[str, IntegrationDescriptor] = {}
_IMPLS: dict[str, Connector] = {}


def register_descriptor(d: IntegrationDescriptor) -> None:
    REGISTRY[d.name] = d


def register_connector(name: str, impl: Connector) -> None:
    """Enterprise extension point: plug a real connector into the registry."""
    _IMPLS[name] = impl


def get_descriptor(name: str) -> IntegrationDescriptor | None:
    return REGISTRY.get(name)


def list_descriptors() -> list[IntegrationDescriptor]:
    return [REGISTRY[k] for k in sorted(REGISTRY)]


def has_connector(name: str) -> bool:
    return name in _IMPLS


def get_connector(name: str) -> Connector:
    """Return the real connector or raise the gate if none is registered.

    In Community no connector is ever registered, so this always raises the
    Enterprise gate (the API layer blocks earlier with 402 anyway).
    """
    impl = _IMPLS.get(name)
    if impl is None:
        d = REGISTRY.get(name)
        raise EnterpriseFeatureRequired(d.feature if d else name)
    return impl


# --- Built-in descriptors (Community: stubs only) ---
register_descriptor(IntegrationDescriptor(
    name="misp", title="MISP", feature=Feature.INTEGRATION_MISP,
    capabilities=("import_iocs", "scheduled_sync"),
    config_schema=schemas.MispConfig,
    description="Import published detection indicators from a MISP server. Read-only."))

register_descriptor(IntegrationDescriptor(
    name="misp_push", title="MISP delivery", feature=Feature.INTEGRATION_MISP,
    capabilities=("push_misp", "scheduled_sync"),
    config_schema=schemas.MispPushConfig,
    description="Send your suspicious and malicious indicators to one event of a MISP server. "
                "Uses its own key, with write permission."))

register_descriptor(IntegrationDescriptor(
    name="opencti", title="OpenCTI", feature=Feature.INTEGRATION_OPENCTI,
    capabilities=("import_iocs", "scheduled_sync"),
    config_schema=schemas.OpenctiConfig,
    description="Import indicators from an OpenCTI platform. Read-only."))

register_descriptor(IntegrationDescriptor(
    name="generic", title="Generic / Webhook", feature=Feature.INTEGRATION_GENERIC,
    capabilities=("push_stix", "push_taxii", "push_csv", "scheduled_sync"),
    config_schema=schemas.GenericConfig,
    description="Send indicators to an address of your choice, as STIX 2.1, TAXII 2.1 or CSV."))

register_descriptor(IntegrationDescriptor(
    name="pwned", title="Breach check (Pwned Passwords)", feature=Feature.FEEDS_ENRICHMENT,
    capabilities=("password_check",),
    config_schema=schemas.PwnedConfig,
    description="Shows which imported passwords already circulate in public breaches. "
                "Only the first 5 characters of a hash are sent."))
