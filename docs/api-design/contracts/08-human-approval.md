# Contract: Human Approval Layer

**Role:** Not a separate service — a cross-cutting concern implemented inside the Campaign Orchestrator. Defines how human gates are requested, delivered, responded to, and escalated. This document covers the notification dispatch model, approval request schema, and escalation rules.

---

## Approval Request Schema

Every HIL gate creates an `ApprovalRequest` record:

```typescript
interface ApprovalRequest {
  approval_id:    string;             // appr_uuid
  campaign_id:    string;
  gate:           "SCOPE" | "PLAN" | "UNBLOCK" | "MERGE";
  status:         "pending" | "approved" | "rejected" | "modified" | "escalated" | "expired";

  requested_at:   string;             // ISO-8601
  sla_deadline:   string;             // ISO-8601 — computed from SLA tier
  resolved_at:    string | null;
  actor:          string | null;      // email of human who acted

  payload:        object;             // gate-specific: BlastRadiusReport | RemediationPlan | FailureDetails
  decision:       object | null;      // human's response

  escalation_chain: EscalationStep[];
  notifications_sent: NotificationRecord[];
}

interface EscalationStep {
  level:       number;               // 1 = team lead, 2 = manager, 3 = CISO
  recipients:  string[];             // email addresses
  trigger_at:  string;               // ISO-8601 — when to escalate to this level
  notified_at: string | null;
}
```

---

## Gate Definitions

### Gate 1 — SCOPE (after blast radius analysis)

**Trigger:** Campaign transitions from ANALYZING → AWAITING_SCOPE.  
**Payload shown to human:** Full `BlastRadiusReport` — affected repos, estimated effort, risk flags, merge order.  
**Decisions allowed:**
- `approved` — proceed with all repos as listed
- `modified` — exclude specific repos (`excluded_repos: [...]`), proceed with rest
- `rejected` — do not proceed; campaign → ABANDONED with risk acceptance recorded

**Who gets notified:** Security team lead + team owners of affected repos.

---

### Gate 2 — PLAN (before any code is touched)

**Trigger:** Campaign transitions from PLANNING → AWAITING_PLAN.  
**Payload shown to human:** Full `RemediationPlan` — per-repo changes, diff previews, risk levels, confidence scores.  
**Decisions allowed:**
- `approved` — fix agents activated
- `rejected` — back to PLANNING (human adds notes on what to change)

**Who gets notified:** Engineering lead of each affected repo + security team lead.

---

### Gate 3 — UNBLOCK (on BLOCKED campaigns)

**Trigger:** Campaign transitions to BLOCKED (build fail, patch fail, scan still dirty).  
**Payload shown to human:** Failure details — which repo, which stage, error message, sandbox log link.  
**Decisions allowed:**
- `retry` — re-run the same plan on the same repo
- `replan` — go back to PLANNING
- `abandon` — risk acceptance

**Who gets notified:** Campaign owner + on-call security engineer.

---

### Gate 4 — MERGE (PR review — handled by SCM, not VAR)

Gate 4 is enforced by the SCM platform's branch protection rules, not by VAR directly. VAR monitors PR lifecycle via webhooks. VAR may enforce a minimum approval count via `required_approvals_count` in org config.

---

## Notification Dispatch

### Channels (configured per org)

```typescript
interface NotificationConfig {
  channels: {
    email:     { enabled: boolean; smtp_config: object };
    slack:     { enabled: boolean; webhook_url: string; channel: string };
    jira:      { enabled: boolean; project_key: string; issue_type: string };
    pagerduty: { enabled: boolean; service_key: string; only_for_tiers: string[] };
    msteams:   { enabled: boolean; webhook_url: string };
  };
  // Override: critical campaigns also page on-call
  page_oncall_for_tiers: ["critical"];
}
```

### Notification Payload

All notifications include:
- Campaign ID and CVE
- Gate name and what decision is needed
- Direct deep-link to approval UI: `https://var.bank.internal/campaigns/{id}/approve`
- SLA deadline (with time remaining)
- Summary of what's at stake (CVSS score, affected repos)

---

## Escalation Engine

The Orchestrator runs a background job every 5 minutes checking for SLA breaches:

```
for each ApprovalRequest where status = 'pending':
  for each EscalationStep where trigger_at <= now() and notified_at IS NULL:
    dispatch notification to step.recipients
    mark step.notified_at = now()
    if step.level >= 3:
      mark ApprovalRequest.status = 'escalated'
      transition campaign to STALLED
      flag in compliance dashboard
```

### Default Escalation Chain by SLA Tier

**Critical (CVSS ≥ 9.0)**
```
T+0h   → Team lead (email + Slack)
T+2h   → Reminder to team lead
T+4h   → Engineering Manager + Security Lead (email + Slack + PagerDuty)
T+6h   → CISO + VP Engineering (email + PagerDuty)
T+8h   → Compliance dashboard flag ("SLA breached — regulatory risk")
```

**High (CVSS 7.0–8.9)**
```
T+0h   → Team lead (email + Slack)
T+12h  → Engineering Manager
T+24h  → Security Lead (email + Slack)
T+48h  → Compliance dashboard flag
```

**Medium / Low**
```
T+0h   → Team lead (email)
T+48h  → Engineering Manager
T+7d   → Compliance dashboard flag
```

---

## REST Endpoints (on Campaign Orchestrator)

These are the gate action endpoints — already documented in `03-campaign-orchestrator.md`:

- `POST /api/v1/campaigns/{id}/approve-scope` — Gate 1
- `POST /api/v1/campaigns/{id}/approve-plan` — Gate 2
- `POST /api/v1/campaigns/{id}/unblock` — Gate 3

Additionally:

### `GET /api/v1/approvals/pending`

Returns all open approval requests for the authenticated user's teams.

**Query params:** `?gate=SCOPE&sla_tier=critical`

**Response `200`**
```json
{
  "items": [
    {
      "approval_id": "appr_uuid",
      "campaign_id": "camp_uuid",
      "cve_id": "CVE-2024-45678",
      "gate": "PLAN",
      "sla_tier": "critical",
      "sla_deadline": "ISO-8601",
      "time_remaining_hours": 3.5,
      "approval_url": "https://var.bank.internal/campaigns/camp_uuid/approve"
    }
  ]
}
```

### `GET /api/v1/approvals/{approval_id}`

Returns full approval request with payload and escalation state.

---

## Audit Requirements

Every approval action is written to the campaign audit log with:
- `actor` (authenticated user identity from IdP — not self-reported)
- `ts` (server-side timestamp — not client-provided)
- `decision` and `notes`
- `ip_address` and `user_agent` (for compliance forensics)

Approvals cannot be modified after they are recorded — a rejected plan that gets re-approved creates a new `ApprovalRequest`, not an update to the old one.
