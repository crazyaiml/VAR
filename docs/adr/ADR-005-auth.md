# ADR-005: Authentication & Authorization

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR operates in an enterprise bank environment with strict identity and access control requirements. Two distinct auth problems:

1. **Human-to-VAR** — security engineers and team leads calling the Campaign Orchestrator API (approve gates, view campaigns, trigger ingestion)
2. **Service-to-service** — internal agents communicating via queue and REST

---

## Decision

### Human-to-VAR: OAuth 2.0 / OIDC via enterprise IdP

- The Campaign Orchestrator API requires a valid JWT Bearer token issued by the bank's IdP (Okta, Azure AD, or Ping Identity).
- VAR does **not** maintain its own user database. All identity comes from the enterprise IdP.
- Scopes used:
  - `var:read` — view campaigns, audit logs
  - `var:approve` — act on HIL gates (approve-scope, approve-plan, unblock)
  - `var:admin` — create/abandon campaigns, manage webhooks, trigger syncs
- RBAC roles map to IdP groups: `VAR_SECURITY`, `VAR_ENGINEER`, `VAR_ADMIN`.
- Approval actions record the actor's identity from the validated JWT — not from the request body.

### Service-to-service: mTLS + short-lived JWT

- All internal REST calls between services use mutual TLS (mTLS). Each service has a certificate issued by the bank's internal CA.
- Queue messages are signed with a service identity token (short-lived, 15-minute TTL, issued by an internal token service).
- No service has a long-lived static secret. Credentials rotate automatically.
- Services verify message signatures before processing. Unsigned or expired messages are rejected and dead-lettered.

### What VAR does NOT do

- VAR does not store user passwords.
- VAR does not issue API keys (use IdP service accounts for CI/CD integrations).
- VAR does not bypass IdP for any human-facing operation — even administrative actions require a valid IdP token.

---

## Audit identity requirements

Per compliance requirements:
- Every human action in the audit log records the **IdP subject claim** (not a self-reported email) so identity is non-repudiable.
- Service-initiated actions record the **service identity** from the mTLS certificate CN.
- Audit logs are forwarded to the bank's SIEM in real time.

---

## Consequences

- VAR's deployment requires integration with the bank's IdP. This is a setup step, not an optional feature.
- CI/CD pipelines use IdP service accounts (not human accounts) for `POST /api/v1/vulnerabilities/ingest`. These service accounts only hold `var:read` + the ability to submit ingestion jobs — they cannot approve gates.
- An IdP outage blocks human gate actions but does not block automated agent pipeline execution (agents use mTLS, not IdP tokens).
