# ADR-004: API Versioning Strategy

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR's Campaign Orchestrator API will be consumed by:
1. CI/CD pipelines (GitHub Actions, Jenkins, GitLab CI)
2. SIEM/scanner integrations (Snyk, SonarQube webhooks)
3. Internal dashboards and approval UIs
4. Human operators via CLI

These consumers have different update cadences. We need a versioning strategy that allows VAR to evolve without breaking integrations.

---

## Decision

**URL path versioning: `/api/v1/`**

- All REST endpoints are prefixed with the major version: `/api/v1/campaigns`, `/api/v1/vulnerabilities`, etc.
- A breaking change (removed field, changed field type, changed semantics) requires a new major version: `/api/v2/`.
- Additive changes (new optional fields, new endpoints) are non-breaking and do not require a version bump.
- Two major versions are supported simultaneously for a minimum 6-month deprecation window.
- `v1` will remain the only version until the first breaking change is needed.

**Internal agent APIs** (queue messages, internal REST between agents) use a separate versioning scheme embedded in the queue message schema: `{ "schema_version": "1.0", ... }`. Internal breaking changes require a migration period where both schema versions are accepted simultaneously.

---

## What counts as a breaking change

| Change | Breaking? |
|---|---|
| Removing a field from a response | Yes |
| Renaming a field | Yes |
| Changing a field type (string → int) | Yes |
| Changing semantics of an existing field | Yes |
| Adding a new required request field | Yes |
| Adding a new optional response field | No |
| Adding a new endpoint | No |
| Adding a new enum value to an existing field | Treat as breaking (consumers may not handle unknown values) |

---

## Deprecation Process

1. Announce deprecation in changelog and via `Deprecation` + `Sunset` HTTP headers on affected endpoints.
2. 6-month parallel support window.
3. Send notification to all registered webhook URLs before shutdown.
4. Remove deprecated version.

---

## Consequences

- SIEM/scanner integrations pointing at `/api/v1/vulnerabilities/ingest` will not break when we add optional fields to the response.
- CI/CD pipeline integrations must pin to `/api/v1/` — not to a specific endpoint URL that could change.
- Internal queue message schema changes follow the same additive-only / parallel-support pattern.
