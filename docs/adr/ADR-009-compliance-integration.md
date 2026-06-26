# ADR-009: Compliance Integration — JIRA + PDF/JSON Report + Syslog

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR needs to satisfy three compliance needs for an enterprise bank:
1. **Work tracking** — engineers need tickets to pick up and track remediation work
2. **Audit evidence** — auditors (SOX, PCI-DSS QSA) need proof of remediation with human sign-off, timestamps, and test evidence
3. **Real-time monitoring** — SOC/SecOps need live visibility into open vulnerabilities and SLA breaches

## Decision

### Phase 1 (in scope now)

**JIRA** — work tracking  
**PDF/JSON evidence package** — audit evidence  
**Syslog/CEF stream** — real-time SIEM integration

**ServiceNow Change Request** — deferred to Phase 2

---

## JIRA Integration

**When:** On `CAMPAIGN_CREATED` event, the Orchestrator creates a JIRA issue and stores the `issue_key` on the campaign record.

**Issue lifecycle:**

| Campaign state | JIRA action |
|---|---|
| `DISCOVERED` | Issue created, status: **Open** |
| `AWAITING_SCOPE` | Comment: blast radius summary, link to VAR approval UI |
| `AWAITING_PLAN` | Comment: remediation plan summary |
| `IN_PROGRESS` | Status transition: **In Progress** |
| `PR_OPEN` | Comment: PR links per repo |
| `RESOLVED` | Status transition: **Done**, evidence bundle URL attached |
| `ABANDONED` | Status transition: **Won't Fix**, risk acceptance reason recorded |
| `STALLED` | Comment: SLA breach alert, escalation chain status |
| `BLOCKED` | Comment: failure details, link to VAR dashboard for human action |

**Issue fields populated:**

```
Summary:     [VAR] CVE-2024-45678 — critical — com.bank/commons-security
Priority:    Critical / High / Medium / Low (mapped from CVSS tier)
Labels:      var-auto, cve-fix, security
Component:   Security
Description: CVE details, affected repos, CVSS score, fix type
Custom:      VAR Campaign ID, SLA Deadline, Blast Radius (N repos)
```

**JIRA project:** Configurable per deployment. Typically the bank's existing Security JIRA project. VAR does not create a new project.

**Auth:** JIRA API token stored in Vault, injected to the Notification Service at startup. Scoped to create/update issues in the configured project only.

---

## PDF / JSON Evidence Package

**When:** Generated automatically on `CAMPAIGN_RESOLVED`.  
**Also:** Available on demand via `GET /api/v1/campaigns/{id}/evidence-package`.

**Contents:**

```
evidence-package-{campaign_id}.pdf / .json
├── cover page
│   ├── CVE ID, severity, CVSS score
│   ├── Campaign ID and timeline (opened → resolved)
│   ├── Total repos patched
│   └── SLA compliance: met / breached (with timestamps)
│
├── human approvals (SOX evidence)
│   ├── Gate 1: who approved scope, when, what was excluded and why
│   ├── Gate 2: who approved the remediation plan, when
│   └── Gate 4: who merged each PR, when (pulled from Git webhook events)
│
├── per-repo remediation record
│   ├── repo name, layer, fix type
│   ├── branch and PR URL
│   ├── commit SHA and diff summary
│   ├── build result (pass/fail, duration)
│   ├── test result (pass count, fail count)
│   └── security scan result (scanner name, CVE not detected confirmation)
│
└── full audit event log (append-only, with actor and timestamp per event)
```

**Retention:** Evidence packages stored in S3 with 7-year retention (SOX requirement). Immutable once generated — a new package is generated if the campaign is later amended (rare).

---

## Syslog / CEF Stream

All campaign audit events are emitted in CEF (Common Event Format) to a configurable syslog endpoint (UDP/TCP/TLS). Banks route this to Splunk, QRadar, or Sentinel.

**Event format:**
```
CEF:0|VAR|VulnerabilityRemediation|1.0|{event_type}|{description}|{severity}|
  cs1={campaign_id} cs1Label=CampaignID
  cs2={cve_id}      cs2Label=CVEID
  cs3={actor}       cs3Label=Actor
  cn1={cvss}        cn1Label=CVSSScore
  rt={timestamp}
```

Key events emitted: `CAMPAIGN_CREATED`, `SCOPE_APPROVED`, `PLAN_APPROVED`, `PATCH_STARTED`, `VALIDATION_PASSED`, `PR_CREATED`, `PR_MERGED`, `CAMPAIGN_RESOLVED`, `SLA_BREACHED`, `CAMPAIGN_STALLED`, `CAMPAIGN_ABANDONED`.

---

## Phase 2 (deferred)

**ServiceNow Change Request integration** — for banks that mandate all code changes go through a ServiceNow change record before deployment. Implementation requires:
- Creating a Change Request on PLAN_APPROVED
- Attaching test evidence on VALIDATION_PASSED
- Auto-closing the CR on PR_MERGED

Added complexity: ServiceNow CAB (Change Advisory Board) workflows vary significantly between banks. Deferred until first bank customer with this requirement.
