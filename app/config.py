"""Central configuration. Everything comes from environment variables — nothing hardcoded."""
import json
import os

from dotenv import load_dotenv

load_dotenv()

API_KEY: str = os.environ.get("API_KEY", "")
DATABASE_URL: str = os.environ.get("DATABASE_URL", "sqlite:///./threatforge.db")

# Single source of truth for the app/service version (FastAPI docs, /health, etc).
# Keep this in sync with the release tag; do not hardcode the version elsewhere.
APP_VERSION: str = "0.22.1"

# One installation for several customers over the internet. See app/saas.py.
SAAS_MODE: bool = os.environ.get("THREATFORGE_SAAS_MODE", "false").strip().lower() == "true"
# Everyone who signs in with a password must also use an authenticator app.
REQUIRE_MFA: bool = (os.environ.get("THREATFORGE_REQUIRE_MFA", "").strip().lower() or str(SAAS_MODE).lower()) == "true"
# download the public list of domain endings once a week; nothing is sent
PUBLIC_SUFFIX_UPDATES: bool = os.environ.get("THREATFORGE_PUBLIC_SUFFIX_UPDATES", "true").strip().lower() != "false"

# --- Auth / sessão ---
# Segredo para assinar JWT. Se vazio, cai no API_KEY (defina um próprio em prod).
JWT_SECRET: str = os.environ.get("JWT_SECRET", "") or os.environ.get("API_KEY", "")
JWT_TTL_SECONDS: int = int(os.environ.get("JWT_TTL_SECONDS", "28800") or "28800")  # 8h
# Cookie Secure (HTTPS). Default false para rodar em http://localhost no MVP.
COOKIE_SECURE: bool = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
COOKIE_NAME: str = "tf_session"
# Reverse proxies in front of the app that append to X-Forwarded-For. With 0 the
# header is ignored, because any client can forge it.
TRUSTED_PROXY_HOPS: int = max(0, int(os.environ.get("TRUSTED_PROXY_HOPS", "0") or "0"))
# Initial admin (created on startup if there are no users)
BOOTSTRAP_ADMIN_EMAIL: str = os.environ.get("BOOTSTRAP_ADMIN_EMAIL", "")
BOOTSTRAP_ADMIN_PASSWORD: str = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", "")

# Initial platform operator (multi-tenant). If both are defined, it is created
# on startup when there are no users. Otherwise, the create-operator screen handles it.
BOOTSTRAP_OPERATOR_EMAIL: str = os.environ.get("BOOTSTRAP_OPERATOR_EMAIL", "")
BOOTSTRAP_OPERATOR_PASSWORD: str = os.environ.get("BOOTSTRAP_OPERATOR_PASSWORD", "")
# Header usado pelo operador para atuar dentro de um tenant específico
TENANT_HEADER: str = "X-Tenant-Id"

# URL base para montar links (convites). Dev: http://localhost:8000 ; prod: HTTPS.
APP_BASE_URL: str = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")
# Validade do convite (horas)
INVITE_TTL_HOURS: int = int(os.environ.get("INVITE_TTL_HOURS", "168") or "168")  # 7 dias
ABUSECH_API_KEY: str = os.environ.get("ABUSECH_API_KEY", "")
CORS_ORIGINS: list[str] = [
    o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()
]

HTTP_TIMEOUT = 30.0

KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
MITRE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"
EPSS_API = "https://api.first.org/data/v1/epss"

# --- Alertas ---
# Minimum verdict required to trigger an alert: suspicious or malicious
ALERT_MIN_VERDICT: str = os.environ.get("ALERT_MIN_VERDICT", "suspicious")

# Telegram
TELEGRAM_BOT_TOKEN: str = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID: str = os.environ.get("TELEGRAM_CHAT_ID", "")

# Free label recorded with every page collection, e.g. "Sao Paulo, corporate network".
# Pages can answer differently per network, so the evidence says where it was seen from.
COLLECTION_ORIGIN: str = os.environ.get("THREATFORGE_COLLECTION_ORIGIN", "").strip()[:80]

# Webhook genérico (Slack/Discord/Teams/SIEM) — recebe JSON via POST
ALERT_WEBHOOK_URL: str = os.environ.get("ALERT_WEBHOOK_URL", "")

# E-mail (SMTP)
SMTP_HOST: str = os.environ.get("SMTP_HOST", "")
SMTP_PORT: int = int(os.environ.get("SMTP_PORT", "587") or "587")
SMTP_USER: str = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD: str = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM: str = os.environ.get("SMTP_FROM", "")
SMTP_TO: list[str] = [
    e.strip() for e in os.environ.get("SMTP_TO", "").split(",") if e.strip()
]
SMTP_STARTTLS: bool = os.environ.get("SMTP_STARTTLS", "true").lower() == "true"
# Only for an internal server with its own certificate: anyone in the middle can read the password.
SMTP_TLS_VERIFY: bool = os.environ.get("SMTP_TLS_VERIFY", "true").strip().lower() != "false"


# --- Evidence attachments ---
EVIDENCE_STORAGE_BACKEND: str = os.environ.get("EVIDENCE_STORAGE_BACKEND", "local")  # local|none
EVIDENCE_STORAGE_DIR: str = os.environ.get("EVIDENCE_STORAGE_DIR", "/data/evidence")
EVIDENCE_MAX_BYTES: int = int(
    os.environ.get("EVIDENCE_MAX_BYTES", str(25 * 1024 * 1024)) or str(25 * 1024 * 1024))
EVIDENCE_ALLOWED_MIME: set[str] = {
    "image/png", "image/jpeg", "image/webp", "image/gif", "application/pdf",
    "text/plain", "text/csv", "application/json", "message/rfc822", "application/zip",
}
# Edição do produto: "community" (open source) ou "enterprise" (override externo).
# A geração real de PDF premium vive no pacote threatforge-enterprise.
EDITION: str = os.environ.get("THREATFORGE_EDITION", "community").strip().lower() or "community"

# --- Exposure Monitoring (Issue 2) ---
# Masking de PII por role: "off" (padrão, comportamento Community) | "by_role"
EXPOSURE_PII_MASKING: str = os.environ.get("EXPOSURE_PII_MASKING", "off").strip().lower() or "off"
# Limite e MIME do import de arquivo (intake autorizado)
EXPOSURE_IMPORT_MAX_BYTES: int = int(
    os.environ.get("EXPOSURE_IMPORT_MAX_BYTES", str(5 * 1024 * 1024)) or str(5 * 1024 * 1024))
EXPOSURE_IMPORT_ALLOWED_MIME: set[str] = {"text/plain", "text/csv", "application/json"}

# Risk Score — pesos (contribuição máxima de cada fator). Ajustáveis aqui ou via
# env RISK_WEIGHTS_JSON (JSON parcial que sobrescreve chaves). Soma dos máximos ~ 102.
RISK_WEIGHTS: dict = {
    "asset_criticality": 25,
    "exposure_type": 25,
    "admiralty": 18,
    "freshness": 12,
    "verification": 10,
    "sensitivity": 12,
}
_rw = os.environ.get("RISK_WEIGHTS_JSON")
if _rw:
    try:
        RISK_WEIGHTS = {**RISK_WEIGHTS, **json.loads(_rw)}
    except Exception:
        pass

# Contatos comerciais p/ o CTA de upgrade Enterprise (bloco "upgrade" no 402).
# Public contact only — no personal addresses/numbers.
THREATFORGE_ENTERPRISE_CONTACT_EMAIL: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_CONTACT_EMAIL", "commercial@cbgsecurity.com.br")
THREATFORGE_ENTERPRISE_CONTACT_URL: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_CONTACT_URL", "https://cbgsecurity.com.br")

# --- Enterprise license activation (consumed by the private threatforge-enterprise
# package; Community only records whether they are set, never their contents). ---
THREATFORGE_ENTERPRISE_LICENSE_FILE: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_LICENSE_FILE", "")
THREATFORGE_ENTERPRISE_PUBLIC_KEY_FILE: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_PUBLIC_KEY_FILE", "")
THREATFORGE_ENTERPRISE_LICENSE_KEY_ID: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_LICENSE_KEY_ID", "")
THREATFORGE_ENTERPRISE_INSTALLATION_ID: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_INSTALLATION_ID", "")

THREATFORGE_ENTERPRISE_CONTACT_MESSAGE: str = os.environ.get(
    "THREATFORGE_ENTERPRISE_CONTACT_MESSAGE",
    "Contact the ThreatForge Enterprise team to enable premium features.")

EVIDENCE_ORIGINS: set[str] = {
    "manual_upload", "authorized_export", "whatsapp_intake", "telegram_public", "email", "other",
}


