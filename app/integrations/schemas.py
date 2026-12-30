"""Public configuration schemas for premium integrations (Community).

These are *display/contract* schemas — used by the UI to render the connection
form and by docs/interop. They intentionally contain **no secret fields**
(auth keys/tokens). Credentials and their encrypted storage live only in the
``threatforge-enterprise`` package, which extends these with secret fields.

The public secret *names* each connector expects are declared alongside as
:data:`SECRETS_SPEC` — the UI reads this to render the secret inputs and the
router uses it to enforce required-secret validation without ever persisting
the values (Community strips them; see ``app.routers.integrations_routes``).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field


class MispConfig(BaseModel):
    base_url: str = Field(..., max_length=2048, description="Address of the MISP server, e.g. https://misp.example.org")
    tags: list[str] = Field(default_factory=list, max_length=20,
                            description="Import only attributes with one of these MISP tags. Empty imports all.")
    sync_interval_minutes: int = Field(60, ge=15, le=10080, description="Minutes between synchronizations (15 to 10080)")


class MispPushConfig(BaseModel):
    base_url: str = Field(..., max_length=2048, description="Address of the MISP server, e.g. https://misp.example.org")
    minimum_verdict: Literal["suspicious", "malicious"] = Field(
        "suspicious", description="Send indicators with at least this verdict.")
    publish: bool = Field(False, description="Keep the event published in MISP. MISP removes the published mark at every change. "
                          "Off: a person publishes it when they decide. The event is visible only to your organization until someone changes its distribution.")
    sync_interval_minutes: int = Field(60, ge=15, le=10080, description="Minutes between deliveries (15 to 10080)")


class OpenctiConfig(BaseModel):
    base_url: str = Field(..., max_length=2048, description="Address of the OpenCTI server, e.g. https://opencti.example.org")
    min_score: int = Field(0, ge=0, le=100, description="Import only indicators with at least this score (0 to 100)")
    only_detection: bool = Field(False, description="Import only indicators marked for detection. OpenCTI does not mark them by default.")
    sync_interval_minutes: int = Field(60, ge=15, le=10080, description="Minutes between synchronizations (15 to 10080)")


class GenericConfig(BaseModel):
    endpoint_url: str = Field(..., max_length=2048, description="HTTPS address that receives the indicators")
    format: Literal["stix2", "taxii2", "csv"] = Field(
        "stix2", description="stix2: STIX 2.1 bundle. taxii2: TAXII 2.1 collection, address ending in /objects/. csv: one line per indicator.")
    minimum_verdict: Literal["any", "suspicious", "malicious"] = Field(
        "suspicious", description="Send indicators with at least this verdict. Indicators imported from another platform have no verdict until they are enriched.")
    sync_interval_minutes: int = Field(60, ge=15, le=10080, description="Minutes between deliveries (15 to 10080)")


class PwnedConfig(BaseModel):
    # Fixed: the check is turned on or off, there is nothing to type.
    base_url: Literal["https://api.pwnedpasswords.com"] = "https://api.pwnedpasswords.com"


def address_field(name: str) -> str:
    """The config field with the address of the other side."""
    return "endpoint_url" if name == "generic" else "base_url"


@dataclass(frozen=True)
class SecretSpec:
    """Public *names* of the secret fields a connector expects.

    Community never stores secret values — the router strips them before
    persistence — but it does need to know *which* secret names each connector
    expects so the UI can render inputs and so ``/connections`` can reject
    payloads that are missing a required secret (:class:`SecretSpec.required`).

    ``optional`` names are accepted if provided but never treated as required
    by :func:`app.routers.integrations_routes.is_ready`.
    """
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def all_names(self) -> tuple[str, ...]:
        return self.required + self.optional


# Per-connector secret contract. The values here are *field names* — never
# secret values. Community strips whatever the caller sends under these keys
# and only records ``{"present": true, "masked": "***"}`` per name.
SECRETS_SPEC: dict[str, SecretSpec] = {
    "misp": SecretSpec(required=("api_key",)),
    "misp_push": SecretSpec(required=("api_key",)),
    "opencti": SecretSpec(required=("api_token",)),
    "generic": SecretSpec(optional=("token", "secret")),
}


def secrets_spec_for(name: str) -> SecretSpec:
    """Return the :class:`SecretSpec` for ``name`` or an empty one if unknown."""
    return SECRETS_SPEC.get(name, SecretSpec())
