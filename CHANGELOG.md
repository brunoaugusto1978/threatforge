# Changelog

All notable changes to ThreatForge Community are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Historical entries group features by development milestone. ThreatForge
> remains a Community Preview until the stable 1.0 release.

## [Unreleased]

### Planned

- Automated dark/deep-web feeds.
- Breach enrichment by domain.
- Additional Enterprise operational and reporting capabilities tracked in
  [`ROADMAP.md`](ROADMAP.md).

## [0.22.1] — 2027-01-02 — Security Hardening

### Security

- ThreatForge does not start with the secrets of `.env.example` or with secrets shorter than 16
  characters. Who knew the example `API_KEY` could enter as the administrator.
- The creation of the first operator asks for a setup code that is only in the log of the server.
- Docker Compose opens port 8000 only to the same computer. `THREATFORGE_BIND` changes it. With
  the Podman file, the database also answers only to the same computer.
- Signing out also ends copies of the session.
- Read-only support operators cannot invite, and support cannot invite administrators. An old
  invitation cannot take an account of a platform operator or of another organization.
- An imported JSON file can only refer to monitored assets of the same organization, and its records
  obey the same rules as typed ones.
- With `EXPOSURE_PII_MASKING=by_role`, leaked personal data is also hidden in the titles of findings,
  in cases, exports and the dashboard, and the search of cases does not reveal it. In the timeline and
  the correlation, e-mails are hidden. Docker Compose now passes this variable to the application.
- The certificate of the mail server is verified. `SMTP_TLS_VERIFY=false` restores the old behavior.
- Requests that are too large are refused before they are read, and a hostile page cannot keep the
  phishing analysis busy.

### Added

- `scripts/init-env.sh` creates `.env` with random secrets.
- The automated tests install ThreatForge with Docker Compose and look for dependencies with known
  vulnerabilities.

### Fixed

- `/docs` and `/redoc` were removed: the security policy of the pages never let them open.
  `/openapi.json` stays.
- An invalid character in `X-API-Key` and a negative `limit` answered with an internal error.

## [0.22.0] — 2027-01-01 — Customer Data

### Added

- With Enterprise, export of everything that belongs to one customer, and deletion with a waiting
  time in which it can be canceled. Migration `20270104_01_deletion`.

### Changed

- With Docker Compose, the `webhook-worker` also uses the evidence volume, to delete the files of a
  customer that left.

## [0.21.0] — 2027-01-01 — Domains and Subdomains

### Added

- The domains of a customer are registered together with it, and appear in the list of tenants and
  in **Organization** ([`docs/DOMAINS.md`](docs/DOMAINS.md)).
- With Enterprise, a monthly billing report of each customer. Migration `20270102_01_contract`.
- The monitoring follows the real subdomains of each brand and alerts when a new one appears or one
  is abandoned ([`docs/BRAND_MONITORING.md`](docs/BRAND_MONITORING.md)).
- The list of domain endings is updated once a week, without a new version. Migration
  `20270103_01_suffix`.

### Changed

- The name of a brand is found correctly when only a subdomain with a less common ending is
  registered: `shop.brand.com.mx` searched for `shop`, and now searches for `brand`.
- In SaaS mode, a customer no longer sees the license of the installation.
- The guide of the SaaS mode moved to the Enterprise package.

## [0.20.0] — 2026-12-30 — Account Security

### Added

- Two-factor sign-in with an authenticator app and recovery codes, optional or mandatory
  (`THREATFORGE_REQUIRE_MFA`), and password recovery by e-mail
  ([`docs/ACCOUNT_SECURITY.md`](docs/ACCOUNT_SECURITY.md)). Migration `20270101_01_account`.
- Alerts by e-mail for the team of an organization, with Enterprise
  ([`docs/EMAIL_ALERTS.md`](docs/EMAIL_ALERTS.md)).

### Changed

- **Community serves one organization**, with any number of users. Registering a second one, or
  turning on the SaaS mode, needs an Enterprise license. An installation that already has
  several keeps them.
- The limit of sign-in attempts is kept in the database: it survives a restart and holds with
  several servers.
- SaaS mode also requires the two-factor sign-in, a mail server and `TRUSTED_PROXY_HOPS`.
- **The SaaS mode is now part of the Enterprise package**, including the separation of the
  customers inside the database. Community alone does not start with it.
- In SaaS mode, the background workers also reach one customer at a time.

### Fixed

- The invitation e-mail said "as administrator" for every role.
- With Docker Compose, `APP_BASE_URL` and `INVITE_TTL_HOURS` from `.env` did not reach the
  application: the links of invitations always pointed to `http://localhost:8000`, and the SaaS
  mode did not start.

### Security

- A support operator could send an invitation to an account that already existed, use the link
  and choose its password: the administrator of an assigned customer, or a platform operator,
  who lost that role. An invitation no longer opens these accounts.

## [0.19.0] — 2026-12-30 — SaaS Foundation

### Added

- `THREATFORGE_SAAS_MODE`, off by default, for one installation that serves several customers
  over the internet ([`docs/SAAS.md`](docs/SAAS.md)). The application does not start with an
  unsafe configuration.
- In this mode, PostgreSQL also separates the customers (row-level security): a request only
  reaches the rows of its customer, even if a query forgets the filter.
- The Telegram bot token can be typed in the screen. It is stored encrypted and bound to the
  customer.

### Security

- An administrator of a customer could connect Telegram with the name of a secret of the
  server and use the bot of another customer. This is refused when the server has more than
  one customer and always in SaaS mode.
- In SaaS mode, the alert channels of the server send nothing, because they would mix the
  alerts of all customers.
- A suspended customer kept access through its users and API keys, and its Telegram
  collection continued. Both now stop.

### Fixed

- A password change is recorded in the audit of the customer.

### Changed

- Enterprise 0.18 rejects this version: upgrade both packages together.

## [0.18.0] — 2026-12-30 — Delivery to MISP

### Added

- MISP delivery (Enterprise, `integration.misp`): sends suspicious and malicious indicators
  to one event of a MISP server, with its own write key. Off until an administrator
  configures it ([`docs/MISP_DELIVERY.md`](docs/MISP_DELIVERY.md)).

### Changed

- The import from MISP skips what ThreatForge itself sent there.
- Enterprise 0.17 rejects this version: upgrade both packages together.

## [0.17.1] — 2026-12-30 — Complete Import Undo

### Fixed

- Undoing an import left the person in Credentials, with the leaks, passwords, sources and
  risk of the removed findings. They are now counted again from the findings that remain,
  and a person without any finding is removed. The next undo in a tenant also removes those
  left by earlier versions.

### Changed

- Findings opened from collected messages show the target, the assessment and the reasons
  instead of internal fields. Technical data stays available in a closed section.
- The answer of `DELETE /exposure/ingests/{id}` also has `identities_removed` and
  `identities_updated`.

## [0.17.0] — 2026-12-30 — Leaked Password Protection

### Security

- Passwords in imported JSON were stored in clear when they were inside nested fields or
  named `pass` or `senha`. They are removed on import and from existing records.
- Leaked passwords were stored as a plain SHA-256. They are now an HMAC with a key kept
  encrypted, and existing records are converted at the first start
  ([`docs/LEAKED_PASSWORDS.md`](docs/LEAKED_PASSWORDS.md)). Hashes that come with a leak
  are treated the same way. Migration `20261231_01_password`.

### Added

- Breach check of imported passwords with Pwned Passwords (Enterprise,
  `feeds.enrichment`). Off until an administrator turns it on.

### Changed

- `password_sha256` is now `password_ref` in the finding details.
- Imports of leaks are refused when the vault key that protects them is not available.

## [0.16.0] — 2026-12-30 — OpenCTI, STIX Delivery and Verified Takedown

### Added

- Import from OpenCTI with the Enterprise connector ([`docs/OPENCTI.md`](docs/OPENCTI.md)).
- Delivery of indicators in STIX 2.1, TAXII 2.1 or CSV with the Enterprise connector
  ([`docs/INDICATOR_DELIVERY.md`](docs/INDICATOR_DELIVERY.md)). Migration `20261230_01_outbound`.
- The running version at the bottom of every screen, and `GET /version`.
- A takedown check compares an offline page with the registry, public DNS and,
  optionally, other countries ([`docs/TAKEDOWN.md`](docs/TAKEDOWN.md)). The
  `takedown.status_changed` event has `confirmed_by`.
- **Look up again** for abuse contacts (`POST /phishing/takedowns/{id}/contacts`).

### Changed

- `generic` and `opencti` have new configuration fields. Connections saved in earlier
  versions never exchanged data and must be configured again.
- With a new address, stored optional secrets are deleted and not only the required
  ones asked for again.
- A page that is offline here and still answers elsewhere is no longer marked as removed.

### Fixed

- Abuse contacts are asked to the responsible registry. Before, a shared service that
  often fails was used, and its silence appeared as "no abuse address is published".

## [0.15.0] — 2026-12-29 — Phishing Check for Look-alike Domains

### Added

- Brand monitoring can open the page of domains with a risk signal and check for
  phishing before alerting. It is a choice per brand, off for existing monitors.
  Migration `20261229_04_monpages`.
- **Check page** in the brand findings (`POST /brands/findings/{id}/page`).
- `page_verdict` and `analysis_id` in the `brand_abuse.detected` event.

### Changed

- A phishing page makes the domain `malicious` and is kept in a new case. A
  harmless page does not lower the risk.
- Telegram and e-mail brand alerts are now entirely in English, tell the page
  conclusion and list the strongest reasons first.

### Fixed

- A page check, a takedown re-check and the surface discovery could read another
  server when a domain no longer existed and the network had a DNS search suffix.
- A new installation on PostgreSQL did not start since v0.11.0: five boolean
  columns had an invalid default. Existing installations were not affected.
- A new database is now marked with the current migration, so the next
  `alembic upgrade head` works. CI installs from scratch on PostgreSQL.

## [0.14.0] — 2026-12-29 — Continuous Brand Monitoring

### Added

- Scheduled brand monitoring with the Enterprise 0.14.0 planner: interval per
  brand, results and failures on the Brands screen, and a `brand-worker` service.
  Migration `20261229_03_brandmon`.
- Alerts when a known domain gets worse or returns after a day offline. The
  `brand_abuse.detected` event has a new `reason` field.
- State of each finding (online, parked, no address, offline).

### Changed

- Only names that exist become findings. Domains with no address are included,
  because they can still receive e-mail.
- Certificate age now uses the oldest certificate still valid, from one search per
  brand. A renewal is no longer a sign of a new site.
- A deep scan examines up to 40 names and reports how many are left.
- `POST /brands/{id}/scan` answers 503 when DNS cannot be trusted.

### Fixed

- The brand name under other endings (`brand.com` for `brand.com.br`) was never
  checked, and part of the variations was cut from the list.
- The registration date came from a shared redirector that often did not answer. Each
  registry is now asked directly, and a missing answer is asked again next time.
- With several official domains, only one, chosen at random, was scanned.
- Subdomains of official domains were reported as abuse.
- A quick scan erased the evidence of a deep scan and lowered the verdict.
- A null MX counted as able to receive e-mail. The default name servers of
  Namecheap and NameSilo counted as parked. `.br` counted as a scam term.
- The scan kept a database transaction open while it waited for the network.

## [0.13.0] — 2026-12-29 — MISP Import

### Added

- MISP import with the Enterprise 0.13.0 connector: connection test, scheduled
  and manual synchronization, progress and results on the Integrations screen,
  and an `integration-worker` service. The API key is kept in the encrypted vault.
- Origin of each indicator: event, organization, tags and threat level. It is
  evidence and does not change the verdict. Indicators that leave the source are
  marked, not deleted. Migration `20261229_02_intsync`.
- Search, origin filter and paging on the IOCs screen. IPv6 indicators.
- `DELETE /integrations/{name}/connections` removes a connection and its key.

### Changed

- OpenCTI and Generic are shown as planned. Their test and synchronization no
  longer answer `ready` and `queued`, because no data was exchanged.
- The Dashboard counts an integration as connected only after a successful
  synchronization.
- MISP options that had no effect were removed: `verify_tls` and `direction`.
  Certificates are always verified. Saved MISP connections need the key again.

### Fixed

- Times on the Phishing, Webhooks and Integrations screens now say UTC.

### Security

- Quotes are now escaped in values shown inside HTML attributes.

## [0.12.2] — 2026-12-29 — Signed Webhooks

### Added

- Signed webhooks per tenant (`/webhooks`, Integrations screen): four event
  types, HMAC-SHA256 signature, durable queue with retries, delivery history,
  test and manual resend. Delivered by the new `webhook-worker` service.
- Encrypted secret vault (AES-256-GCM) with the master key outside the database,
  binding to tenant and purpose, and key rotation. Migration `20261229_01_vault`.
- Destinations are resolved once and pinned, certificates are always verified,
  redirects are refused and private networks need operator approval.
- Page analyses and takedown checks record `THREATFORGE_COLLECTION_ORIGIN`;
  takedown checks also record redirects.

### Fixed

- Portuguese takedown notices listed the observed evidence in English.

## [0.12.1] — 2026-12-27 — License Enforcement

### Added

- Expiry warning for administrators, from 14 days before a license ends
  (`GET /license/notice`). `/license/status` now reports limits and usage.

### Fixed

- The Telegram collection worker checked the license only at startup and kept
  collecting after it expired. It now checks on every cycle and stops.
- The `max_users` and `max_tenants` limits of a license are now applied. New or
  reactivated users and tenants beyond the limit are refused with HTTP 402.
  Existing users keep their access. Community without a license has no limit.
- Accepting an invitation for an e-mail without an account failed with an
  internal error. The account is now created.
- One in 64 Telegram source verification codes could never be confirmed, because
  a code ending in `-` lost its last character.

## [0.12.0] — 2026-12-27 — Phishing Analysis and Takedown

### Added

- Content-based phishing analysis of a URL against a brand: requested data,
  brand use, official assets, icon, text and layout comparison. Every point has
  a reason; pages built only by JavaScript are reported as `inconclusive`.
- SSRF-resistant page retrieval with address pinning, per-hop checks and limits
  on redirects, size, decompression and total time.
- Optional case creation with the captured HTML kept as hashed evidence.
- Takedown workflow: published abuse contacts through RDAP, notice text in
  Portuguese and English, status history, manual re-check and 15-day monitoring
  after removal. ThreatForge does not send notices.
- `takedown.automation` feature gate and an optional follow-up worker for the
  Enterprise planner.
- Migration `20261227_01_phishing`. The CI now runs the full pytest suite.

### Fixed

- The browser now revalidates the interface files (`Cache-Control: no-cache`).
  After an upgrade it could keep the previous `app.js` with the new page, so new
  menu items opened the dashboard.
- The note for `inconclusive` pages no longer claims that a page with little
  text and a script is built entirely by JavaScript.

### Security

- Login verifies a password hash for unknown accounts too, closing a response
  time difference that revealed which e-mails exist.
- `X-Forwarded-For` is ignored unless `TRUSTED_PROXY_HOPS` is set, so clients
  can no longer forge the IP recorded in the audit trail.
- HTTP client request URLs are no longer logged; they could contain the Telegram
  bot token. Rotate the token if existing logs were shared.
- Values placed in Telegram HTML alerts are escaped.

### Upgrade notes

- **Enterprise:** install threatforge-enterprise 0.12.0 first. Version 0.11.0
  rejects this core version and disables every licensed feature.
- Behind a reverse proxy, set `TRUSTED_PROXY_HOPS` (usually `1`); otherwise the
  audit trail records the proxy address.
- Page analysis needs direct outbound HTTP/HTTPS; `HTTP_PROXY` is not used.

## [0.11.1] — 2026-08-03 — IOC Enrichment Verdict and Status Hotfix
### Fixed

- Distinguished unavailable or unconfigured intelligence sources from
  completed negative enrichment lookups.
- Prevented skipped, empty, malformed or unrecognized connector results from
  being classified as `no_known_threat`.
- Returned `unknown` when no recognized intelligence source proves that a
  lookup was executed.
- Preserved positive scoring behavior for CISA KEV, EPSS and URLhaus results.
- Normalized historical zero-score `no_known_threat` outcomes to `unknown`
  when no successful negative lookup is present.
- Added sanitized source-level warnings when enrichment is skipped.
- Translated public IOC enrichment and KEV/MITRE synchronization status
  messages to English.
- Added regression coverage for skipped sources, explicit negative results,
  positive scoring and historical verdict normalization.

### Compatibility

- No database migration is required.
- Existing v0.11.0 migrations, Telegram contracts and historical release
  documentation remain unchanged.
- The Enterprise overlay remains on the `0.11.x` release train and requires
  final compatibility acceptance against the release image before publication.

### Validation

- CI-equivalent application import validation.
- Community tenant-isolation selftest.
- Final container image and `/health` version validation.
- IOC enrichment regression validation in the controlled POC.

## [0.11.0] — 2026-07-22 — Telegram Intelligence and Intelligence Workspace

### Added

- Added the provider-neutral Intelligence Workspace with tenant-scoped
  operational overview, redacted event feed and event-detail views.
- Added licensed Telegram Intelligence connections, authorized sources,
  source verification and collection-health APIs.
- Added an isolated collection worker with a dedicated Compose profile,
  heartbeat healthcheck and bounded polling.
- Added Dashboard visibility for Telegram license availability, connection
  state, authorized-source count, collector health, event totals and recent
  activity.
- Added conversation-aware intelligence analysis and deterministic
  tenant-scoped correlation into exposure findings and investigation cases.
- Added case correlation metadata, linked-event counts and recent
  intelligence activity.
- Added Enterprise/core compatibility metadata and canonical license
  capability projections.
- Added Alembic migration head `20260718_01_tgcoll`.

### Security

- Telegram bot tokens remain outside the database; only validated opaque
  environment or file references are persisted.
- Raw provider payloads, actor identifiers, chat identifiers, fingerprints
  and secret references are not exposed through the Intelligence Workspace.
- Connections, sources, events, findings and cases remain tenant-scoped.
- Provider failures are reduced to an allowlisted diagnostic vocabulary.
- Inbound Telegram Intelligence remains separate from outbound Telegram
  finding notifications.
- The collection worker is opt-in and isolated in its own Compose profile.

### Validation

- Community application version reported `0.11.0`.
- Alembic current, head and database revision matched
  `20260718_01_tgcoll`.
- API, PostgreSQL and collector healthchecks passed.
- A controlled authorized-source event was collected, persisted, analyzed
  and reflected in the Intelligence Workspace and Dashboard.
- Connection health reported no ignored, rejected or credential-resolution
  errors during final runtime acceptance.
- Historical events, findings and investigation cases remained preserved.
- The optional Enterprise overlay reported compatible Community and
  Enterprise versions with Telegram collection and analysis enabled.

### Upgrade notes

- Back up PostgreSQL and evidence volumes before upgrading.
- Apply the Alembic migration before enabling the collection worker.
- Configure credentials only through supported opaque secret references.
- Start the collector through the `telegram-collector` Compose profile.
- Community installations without an active Enterprise package retain the
  visible catalog and license gates, while premium operations remain locked.

## [0.10.1] — Case Reviews Migration Hotfix

### Fixed

- Hardened the `20260711_01_case_reviews` Alembic migration for clean installs and existing POC databases where `case_reviews` may already exist before Alembic is stamped.
- Avoided duplicate index creation when equivalent model-created indexes already exist.
- Added focused migration tests for clean database creation and existing-table upgrade behavior.

## [0.10.0] — Operational Review Workflow

### Added
- Added append-only operational review history for investigation cases.
- Added `case_reviews` model and Alembic migration.
- Added `GET /cases/{case_id}/reviews` for viewer+ users.
- Added `POST /cases/{case_id}/reviews` for analyst+ users.
- Added audit event `case.review_added`.
- Added focused tests for RBAC, tenant isolation, review history and audit.

### Validation
- `python -m pytest -q` — 74 passed, 1 warning.
- `python -m app.selftest_isolation` — ALL TESTS PASSED.

## [0.9.5] — Security Hardening

### Security

- Hardened GitHub Actions workflow permissions by restricting the default `GITHUB_TOKEN` to read-only repository contents.
- Hardened tenant API key storage by replacing deterministic SHA-256 lookup with prefix-based verification against a slow hash.
- Hardened evidence storage path handling with strict storage key validation, positive tenant/case identifiers, `Path.resolve()` containment checks, and `pathlib`-based file operations.
- Resolved all open CodeQL alerts reported for workflow permissions, weak sensitive-data hashing, and evidence storage path handling.

### Operational notes

- Tenant API keys generated before this hardening must be regenerated.
- User/password login, UI workflows, cases, exposure monitoring, credentials, integrations, and dashboard usage are not affected.
- No database migration is required.

### Validation

- `python -m app.selftest_isolation` passed.
- `python -m pytest -q` passed: 71 tests.
- GitHub Actions CI passed on `main`.
- GitHub CodeQL passed on `main` with no open alerts.


## [0.9.4] — Operational Dashboard Overview

Replaces the old Dashboard, which only called `GET /stats` and rendered six
basic counters, with a real operational overview of CTI/DRP/Exposure
Monitoring state. Every number, distribution, list and status shown is
computed live from the tenant's own rows — nothing mocked, nothing sampled.

### Added
- **`GET /dashboard/overview`** (`app/routers/dashboard_routes.py`) — new
  tenant-scoped, viewer+ endpoint (same RBAC as `GET /stats`) that aggregates,
  in a single response:
  - **Summary counters** across IOCs (`Observable`), brands (`Brand`), brand
    findings (`BrandFinding`), investigation cases (`InvestigationCase`),
    exposure findings (`ExposureFinding`), monitored assets
    (`MonitoredAsset`), credential identities (`CredentialIdentity`) and
    integration connections (`IntegrationConnection`).
  - **Distributions** of cases by severity/status and exposure findings by
    severity/status, pre-seeded with every known bucket at `0` so the shape
    never changes between an empty and a populated tenant.
  - **Recent cases** and **recent exposure findings** (most recent first,
    configurable `recent_limit`, default 5, max 20).
  - **Top exposed assets** — monitored assets ranked by the number of linked
    exposure findings, then by highest risk score (`risk.band_of`), for a
    quick "what needs attention" view (`top_assets_limit`, default 5, max 20).
  - **Integrations status** — per catalog connector (`misp`/`opencti`/
    `generic`), whether the Enterprise feature is licensed and whether a
    connection has been saved for the tenant. Reduced to
    `{name, title, premium, license_enabled, connected, connection_enabled}`.
    The connection query is **column-scoped**
    (`select(IntegrationConnection.name, IntegrationConnection.enabled)`) —
    `config_json`/`secrets_metadata` are never fetched from the database into
    this request at all, not just excluded from the response.
  - **Recent imports** (`recent_ingests`, `summary.exposure_ingests_total`) —
    the most recent `ExposureIngestBatch` rows (source, parser, filename,
    record/created/deduped/error counts, status), giving the same import
    provenance visible under `GET /exposure/ingests` a place on the overview.
  - No new migration: every field is computed with `SELECT`/`COUNT`/
    `GROUP BY` over existing tables. No audit log entry is written (mirrors
    the read-only, frequently-polled `GET /stats`).
- **New Overview screen** (`app/static/app.js`, `app/static/index.html`) —
  `viewDashboard()` now renders summary cards, severity/status distribution
  bars, recent cases/findings tables, a top-exposed-assets table and an
  integrations status table, all built from `GET /dashboard/overview`.
  Clicking a case/finding/asset/integration row navigates to the relevant
  tab via the existing `data-action` click-delegation dispatcher — no inline
  `onclick=` handlers, consistent with the app's CSP (`script-src 'self'`).
  Minor CSS additions only (`.dashgrid`, `.distlist`/`.dist-row`/`.dist-bar`).

### Security
- **Top exposed assets never return `MonitoredAsset.value`** (which can hold
  PII such as an e-mail/identity) — only the operator-assigned `label`,
  `asset_type`, `criticality` and the aggregated finding count/risk.
- **Integration status never reads `config_json`/`secrets_metadata`** —
  column-scoped `SELECT` (name/enabled only) plus a reduced response shape,
  matching the "no secrets in the response" invariant already enforced by
  `app/routers/integrations_routes.py`.
- **`recent_exposure_findings[].title` masking.** Some ingestion paths in
  `app/exposure_ingest.py` (e.g. `parse_csv_generic`, `parse_combolist`,
  `parse_breach`, `parse_stealer_log` via `_rec_credential`) title a
  `credential_exposure`/`identity_exposure` finding `"Credential exposure
  <email>"` / `"Identity exposure <email>"`. The dashboard now runs every
  title through the same `app.exposure_ingest.mask_value` +
  `config.EXPOSURE_PII_MASKING` policy already used for the `detail` dict on
  `GET /exposure/findings`, so a non-admin caller under `by_role` masking
  never sees the raw e-mail on the overview screen either.
- Covered by `tests/test_dashboard_overview.py`: tenant isolation, viewer+
  RBAC (401 unauthenticated), real-data aggregation (including the empty-
  tenant "everything is really 0" case), ranking order of top exposed
  assets, real `recent_ingests` from an actual `POST /exposure/import`, the
  title-masking behavior for a viewer vs. an admin under `by_role` policy,
  and an explicit scan for `config_json`/`secrets_metadata`/`api_key`/
  `hashed_password`/`password_hash` anywhere in the response even after a
  licensed integration is configured with a real secret value.

## [0.9.3] — Real Integration Configuration UI

Small UX release on top of `0.9.2`. Focus: fix the misleading
"Integration configured" toast that fired after posting an empty body — the
UI now opens a real form driven by each connector's descriptor and the router
enforces the required-fields contract instead of accepting arbitrary payloads.

### Added
- **Integration configuration modal** in `app/static/app.js`. Clicking
  **Configure** on an unlocked Integrations card opens a modal built from the
  descriptor's `config_schema` (non-secret inputs) and `secrets_schema`
  (password-style inputs). Boolean/enum/integer/array types render as native
  form controls. Required fields marked with `*`. Save shows *Integration
  configuration saved*; missing required fields show *Configuration required:
  <fields>*. A **Test connection** button in the modal reports `ready` /
  `not_configured` without touching any external service. CSP-safe (no inline
  handlers): the click dispatcher already in the app.js drives every button.
- **`GET /integrations/{name}/connections`** — returns the tenant's stored row
  (masked; `null` if unsaved) so the modal can prefill non-secret fields on
  re-open. Viewer+ can read it; response never carries secret values.
- **`secrets_schema`** on `GET /integrations/{name}`: publishes
  `{ required, optional }` secret *names* per connector so the UI can render
  the credential section without ever inlining secret keys in the front-end.
- **`SecretSpec` / `SECRETS_SPEC`** in `app/integrations/schemas.py` —
  declares MISP's `api_key` (required), OpenCTI's `api_token` (required),
  Generic's optional `token`/`secret`. No value ever passes through this
  module; it's a name-only contract.
- **`ready` flag** on the connection response reflecting the new
  `_is_ready(row, descriptor, name)` predicate.

### Fixed
- **`POST /integrations/{name}/connections`** now enforces the descriptor's
  required config fields and required secret names. Missing keys yield **422**
  with `{ missing_fields, missing_config_fields, missing_required_secrets }`
  and audit `integration.config_rejected` — nothing is persisted, no
  `Integration configured` toast fires. The previous v0.9.2 behaviour of
  accepting `{}` and reporting success was misleading and is gone.
- **`/test`** and **`/sync`** now report `ready` / `queued` only when the
  stored row satisfies `_is_ready` (all required config + secret markers
  present). A row saved with just `base_url` for MISP correctly reports
  `not_configured` — before, any persisted row reported `ready`.
- **UI Save flow** no longer shows *Integration configured* when the operator
  submits an empty form. The button is disabled by the same required-fields
  check on the server; a client-side missing-fields toast shows exactly which
  fields to fill.
- **Merge-safe secret markers** on re-save: the router loads the existing
  row *before* running required-secret validation, so a re-save with a blank
  credential input is treated as satisfied by the ``present=True`` marker
  already on file. Editing non-secret fields keeps the *secret on file*
  marker and ``/test`` keeps reporting *Ready* instead of regressing to
  *not_configured*. First-configuration payloads without the required secret
  still 422 (there is no marker to inherit from).

### Security
- Secret values are never sent back to the client, never persisted in
  `config_json`, never landed in the audit trail, and — on save — the DOM
  inputs are wiped after the response is processed as defence in depth.
- `GET /integrations/{name}/connections` returns the same masked view as the
  POST response — viewer+ can see whether a secret is on file, never its
  value.
- Community without an Enterprise entitlement keeps returning **402** on all
  four endpoints (`POST /connections`, `GET /connections`, `POST /test`,
  `POST /sync`) with the existing upgrade block. A new
  `integration.read_denied` audit action covers the GET path.
- Locked *Configure (Enterprise)* cards short-circuit to the upgrade CTA
  without rendering the form, so unlicensed operators can't be tricked into
  typing a credential into a UI that would then 402.

### Tests
- `tests/test_integrations_config.py` reworked for the v0.9.3 contract:
  descriptor `secrets_schema` matrix (MISP/OpenCTI/Generic); 422 breakdowns
  for empty / missing-secret / missing-config payloads; `config_rejected`
  audit action; `GET /connections` before and after save; prefill without
  secret leakage; `ready` flag on the response; parametric secret masking
  (now uses `generic` so no unrelated required credential is needed); upsert
  preserves the *secret on file* marker across secret-less re-saves; unknown
  integration name still 404; viewer 403 on write, 200 (masked) on read; and
  tenant isolation for `POST`, `GET` and `POST /test`.

## [0.9.2] — Enterprise Integration Configuration

Small feature release on top of `0.9.1`. Focus: destravar the Integrations
screen when the Enterprise licence overlay unlocks `integration.misp`,
`integration.opencti` or `integration.generic`. No new Community-only capability
and no Enterprise/licensing contract change.

### Added
- **`integration_connections` table** (migration
  `20260706_01_integration_connections`) — one row per `(tenant_id, name)`
  storing `enabled`, `config_json` (non-secret configuration matching the
  descriptor's public schema) and `secrets_metadata` (masked presence hints).
  Community never persists real credentials; the encrypted secret vault stays
  in `threatforge-enterprise`.
- **`app.models.IntegrationConnection`** — SQLAlchemy model backing the new
  table, unique-constrained on `(tenant_id, name)` and indexed on both.

### Fixed
- **`POST /integrations/{name}/connections`**, **`.../test`**, **`.../sync`**
  no longer return **501 Not Implemented** when the Enterprise licence unlocks
  the descriptor's feature. The three endpoints now:
  - **`/connections`** — strip secret keys (`api_key`, `api_token`, `token`,
    `secret`, `password`, `client_secret`, `auth_key`, `private_key`), upsert
    the tenant's connection row and return it with `secrets_metadata`
    describing only *which* secrets were received (never the values). Audit
    `integration.config_saved`.
  - **`/test`** — return `{configured, status, message}` reflecting whether the
    tenant has a stored connection (`ready` vs `not_configured`); no external
    call is made. Audit `integration.test_requested`.
  - **`/sync`** — return `{accepted, status, message}` (`queued` vs
    `not_configured`); no external call is made. Audit
    `integration.sync_requested`.
- Community without an Enterprise entitlement keeps returning **402** with the
  existing upgrade block and keeps writing the `integration.*_denied` audit
  actions — the licence gate order was preserved so unlicensed hosts are
  unaffected by this release.

### Security
- Even under a valid Enterprise licence, Community never persists nor echoes
  secret fields in cleartext: the router strips them before hitting the
  database and before serialising the response, and the audit log records only
  the field *names* that were present, not their values.
- Tenant isolation: the connection row is looked up strictly by
  `(tenant_id, name)`. Tenant A cannot read, overwrite or test tenant B's
  connection.
- RBAC unchanged: viewer sees the catalogue only; configure/test/sync require
  admin effective role, which excludes `support_operator` and `support_viewer`
  (so tenant-support operators cannot manage connector credentials).

### Tests
- New `tests/test_integrations_config.py` covers the entire release contract:
  unlicensed 402 + `*_denied` audit; MISP / OpenCTI / Generic configuration
  upsert; empty-body minimal payload accepted; secret masking (parametric over
  every secret key, case-insensitive); `/test` and `/sync` transitions; audit
  actions on the licensed path; unknown integration `404`; viewer 403 even
  when licensed; and cross-tenant isolation for both `/connections` and
  `/test`.

## [0.9.1] — POC Hardening Release

Patch release on top of `0.9.0` consolidating fixes found during the CBG
Assessoria e Consultoria Community POC. No new premium features, no
Enterprise/licensing changes.

### Fixed
- **/health and FastAPI app version**: now sourced from `config.APP_VERSION`
  (`0.9.1`) instead of a hardcoded string that had drifted to `0.6.0` on
  `main` while the README still expected `0.6.9`.
- **README and `.env.example` — installation**: documented that
  `docker-compose.yml` overrides `DATABASE_URL` for the `api` service from
  `POSTGRES_PASSWORD` (so `POSTGRES_PASSWORD` is the single source of truth
  under Compose), and when/why `docker compose down -v` is required to reset
  a stale Postgres volume — with an explicit local-data-loss warning.
- **README — selftest example**: aligned with the real chain of scenarios
  currently emitted by `app/selftest_isolation.py`
  (`… + LICENSE: ALL TESTS PASSED ✅`).
- **Enrichment error UX** (`POST /observables/{id}/enrich`): external-source
  failures (e.g. URLhaus HTTP 403) no longer surface raw exception classes
  (`HTTPStatusError`) or return 502. The IOC is kept — never removed or
  corrupted — and, on a first enrichment attempt where every applicable
  source failed, its verdict is `unknown` (not a fabricated
  `no_known_threat`). Technical detail (source, HTTP status, exception type)
  is recorded via the audit trail; the UI receives a friendly,
  source-specific message via a new `enrichment_warnings` field.
- **Exposure Findings UI**: fixed `risk_breakdown` rendering as
  `[object Object]`. The generic detail renderer now skips `risk_breakdown`
  (already rendered by the dedicated Risk breakdown panel) and safely
  formats any other nested object, array, empty or null value.
- **Open investigation** (`POST /exposure/findings/{id}/case`): the new case
  now inherits `brand_id` when the finding's correlation graph resolves to
  exactly one brand (never guesses among multiple), assigns the
  authenticated user as `assignee_user_id` when the principal has one, and
  builds a description containing finding type, affected email/asset,
  source, risk score and ingest id (when available).
- **Exposure Dashboard — Top Exposed Assets**: also counts findings linked
  to a monitored asset through correlation (shared e-mail/domain), not just
  the direct `asset_id` FK — matching what the Correlate graph already
  shows for the same finding.

### Added
- `tests/test_observables_enrich.py` — pytest coverage for the URLhaus 403
  scenario (friendly message, IOC stays UNKNOWN, audit trail entry).
- `tests/test_exposure_open_case.py` — pytest coverage for the Open
  investigation `brand_id` inheritance when correlation is unique, and
  for the negative case with multiple candidate brands.
- `docs/RELEASE_NOTES_v0.9.1.md` — release notes with manual validation
  checklist covering the frontend-only fixes (risk_breakdown formatter,
  Top Exposed Assets) that have no automated coverage yet.

### Unchanged
- Historical `[0.7.0]` entry below (Investigation Cases, Evidence & Export
  milestone) is preserved as-is.
- Enterprise adapter, licensing, feature gates, PDF gate, integrations
  gates, STIX export — all untouched.

## [0.9.0] — Community Preview — 2026-07-04

First **public** Community release. Consolidates everything on `main` since the
multi-tenant baseline into a coherent, documented, publicly presentable project.

### Added
- **Attack Surface Discovery** — `surface_asset` model; passive discovery reusing
  the Brand scanner (crt.sh CT logs, DNS, RDAP, TLS); manual import; list/triage.
  Active scanning (ports/Shodan/Censys) is Enterprise-gated with a mandatory
  allowlist.
- **Surface → Exposure promote** — promote a `surface_asset` into an
  `infrastructure_exposure` finding, feeding Risk, Timeline and Correlation.
- **Credential Intelligence** — stealer-log/breach/combolist/paste parsers with
  stealer metadata (source kind, family, malware date, machine-id pseudonym,
  captured-type labels); `credential_identity` aggregation per email (leak count,
  sources, families, VIP link, max risk); password-reuse detection by
  `password_sha256`; VIP-hit alerts reusing Brand alerting; credential timeline
  source; Credential Intelligence UI (identities, dossier, reuse graph, timeline).
- **Credential Reports** — Markdown/JSON export of a credential dossier; premium
  PDF gated (HTTP 402). No plaintext ever leaves the system.
- **Licensing & commercial model** — relicensed Community to **AGPL-3.0-or-later**
  (full `LICENSE` in-repo), added `NOTICE`, `COMMERCIAL.md`,
  `docs/ENTERPRISE_INSTALL.md`, `docs/LICENSE_FAQ.md`; README dual-license section
  and Community × Enterprise feature matrix; `CONTRIBUTING` under AGPL + DCO/CLA.
- **Project governance & release materials** — `CHANGELOG.md`, `ROADMAP.md`,
  `GOVERNANCE.md`, GitHub issue/PR templates, `SECURITY.md` contact + 48h SLA,
  Contributor Covenant 2.1 Code of Conduct.

### Security
- Server-side redaction hardened across credential parsers: only `password_sha256`
  + partial mask + non-sensitive metadata are stored; cookies/tokens/session
  values are dropped, never persisted.
- Audit redaction extended for credential/cookie/session fields.

## [0.8.0] — Exposure, Risk, Timeline, Correlation & Gating

### Added
- **Feature gate** — single shared `app/features.py` (`Feature` enum,
  `ensure_enabled`/`is_enabled`), standardized **HTTP 402** upgrade response with
  configurable commercial-contact block.
- **Integrations catalog (gated)** — `app/integrations` registry + `/integrations`
  router; Community ships descriptors/stubs and the upgrade CTA; real MISP/OpenCTI
  connectors are Enterprise.
- **STIX 2.1 partial export** — local case export to STIX JSON.
- **Exposure Monitoring (DRP)** — `monitored_asset` + `exposure_finding` (one model
  for all exposure types); manual/authorized intake + file import; normalization,
  dedup, server-side redaction; ingestion provenance (`exposure_ingest_batch`) with
  import rollback; data classification + PII masking by role; Admiralty source
  reliability. Exposure UI (findings/assets/imports) with triage and open-case.
- **Timeline** — read-only aggregation via pluggable `TimelineSource` providers
  (Exposure/Cases/Audit); `GET /timeline?scope=tenant|case|finding`.
- **Risk score (explainable)** — transparent factors (asset criticality, exposure
  type, reliability, freshness, verification, sensitivity) with persisted
  breakdown; recompute on intake/import/triage.
- **Correlation engine** — logical graph linking findings, monitored assets,
  observables, brands and cases by shared identifiers; Correlate UI + radial graph
  view.
- **Exposure dashboard** — executive cards + risk-band chart + top exposed assets.

## [0.7.0] — Investigation Cases, Evidence & Export

### Added
- **Investigation cases** — model, schemas, RBAC, audit, state machine; a finding →
  case snapshot survives deletion of the source.
- **Evidence & notes** — file evidence upload/list/download with storage and
  provenance; analyst notes.
- **Case export** — free Markdown export; premium PDF export gated (HTTP 402).

## [0.6.0] — Multi-tenant Baseline

### Added
- Multi-tenant architecture with strong tenant isolation (`tenant_id` scoping;
  cross-tenant access returns 404).
- Platform operators (`platform_admin`, `support_operator`, `support_viewer`) with
  tenant-assignment-based support access and an effective-role model.
- Tenant-scoped API keys; invitation-based onboarding by email (hashed token,
  expiration, single use).
- Audit logs with user, operator, tenant, IP and user-agent context.
- Automated tenant-isolation selftest.

## [0.5.0] — Organization, Onboarding, Audit & Migrations

### Added
- Organization model, setup wizard (`/setup`) and org settings.
- Sector onboarding (Telecom catalog) with monitoring-seed generation and a
  scope taxonomy (global/sector/organization); Watchlist UI.
- Audit log (model, helper, wiring, endpoint) and Alembic versioned migrations.

## [0.4.0] — Authentication, RBAC & Web UI

### Added
- Password hashing (PBKDF2 → Argon2 with login-time rehash) and password policy;
  stdlib JWT sessions; password reset (self-service + admin) with session
  invalidation.
- `User` model and RBAC (`admin`/`analyst`/`viewer`) enforced across routes.
- Web UI: login, dashboard, IOCs, brands and user management.

## [0.3.0] — Brand Monitoring / DRP

### Added
- Brand model with typosquat generation and string-similarity matching.
- Passive scanner (DNS, crt.sh CT logs, RDAP).
- Alerting via Telegram, webhook and email.

## [0.2.0] — CTI Core

### Added
- IOC/observable intake (IP, domain, URL, hash, email, CVE) via API.
- Public connectors: CISA KEV, URLhaus/abuse.ch, MITRE ATT&CK, EPSS/FIRST.
- Explainable risk scoring (0–100) with transparent factors; Markdown reports.

## [0.1.0] — Project Bootstrap

### Added
- Initial FastAPI + SQLAlchemy project structure, configuration and Docker
  deployment scaffold.

[Unreleased]: https://cbgsecurity.com.br
