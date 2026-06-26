# Contract: Campaign Orchestrator

**Role:** The only public-facing API in VAR. Owns the campaign state machine. Coordinates all agents by publishing jobs to the queue and reacting to their result events. The single source of truth for campaign state.

No other agent calls another agent directly — all coordination goes through the Orchestrator.

---

## REST API (Public-facing)

### Campaigns

#### `POST /api/v1/campaigns`

Manually create a campaign (alternative to auto-creation via Vuln Parser ingestion).

**Request**
```json
{
  "cve_id": "CVE-2024-45678",
  "vulnerable_package": {
    "ecosystem": "maven",
    "name": "com.bank/commons-security",
    "affected_versions": "< 1.5.0",
    "fixed_version": "1.5.0"
  },
  "priority_override": "critical | high | medium | low | null",
  "notes": "Manually created after Veracode alert"
}
```

**Response `201 Created`**
```json
{
  "campaign_id": "camp_uuid",
  "status": "DISCOVERED",
  "sla_tier": "critical",
  "sla_deadline": "2026-06-24T10:00:00Z",
  "created_at": "ISO-8601"
}
```

---

#### `GET /api/v1/campaigns`

**Query params:** `?status=in_progress&sla_tier=critical&page=1&limit=25`

**Response `200`**
```json
{
  "items": [ { "campaign_id": "...", "cve_id": "...", "status": "...", "sla_tier": "...", "sla_deadline": "...", "total_repos": 4, "merged_repos": 1 } ],
  "total": 42,
  "page": 1
}
```

---

#### `GET /api/v1/campaigns/{campaign_id}`

Full campaign detail.

**Response `200`**
```json
{
  "campaign_id": "camp_uuid",
  "cve_id": "CVE-2024-45678",
  "status": "IN_PROGRESS",
  "sla_tier": "critical",
  "sla_deadline": "2026-06-24T10:00:00Z",
  "current_layer": 1,
  "merge_order": [["bank-org/commons-security"], ["bank-org/payment-service"]],

  "blast_radius_report": { },
  "remediation_plan": { },

  "repo_patches": [
    {
      "repo_id": "bank-org/commons-security",
      "layer": 0,
      "status": "MERGED",
      "branch": "var/fix-camp_uuid",
      "pr_url": "https://github.com/.../pull/42",
      "pr_merged_at": "ISO-8601",
      "build_passed": true,
      "scan_clean": true,
      "assigned_reviewer": "alice@bank.com",
      "sla_deadline": "ISO-8601"
    }
  ],

  "pending_approval": {
    "gate": "SCOPE | PLAN | null",
    "approval_id": "appr_uuid | null",
    "requested_at": "ISO-8601 | null",
    "sla_deadline": "ISO-8601 | null"
  },

  "created_at": "ISO-8601",
  "updated_at": "ISO-8601"
}
```

---

### Human-in-the-Loop Gates

#### `POST /api/v1/campaigns/{campaign_id}/approve-scope`

Gate 1 — human approves or modifies the blast radius report.

**Request**
```json
{
  "decision": "approved | modified | rejected",
  "excluded_repos": ["bank-org/legacy-svc"],
  "reason": "legacy-svc is sunset in 30 days, risk accepted",
  "actor": "bob@bank.com"
}
```

**Response `200`** — returns updated campaign status.

---

#### `POST /api/v1/campaigns/{campaign_id}/approve-plan`

Gate 2 — human approves the remediation plan before any code is touched.

**Request**
```json
{
  "decision": "approved | rejected",
  "notes": "Approved — confirm dep bump only, no source changes",
  "actor": "bob@bank.com"
}
```

---

#### `POST /api/v1/campaigns/{campaign_id}/unblock`

Gate 3 — human resolves a BLOCKED campaign after a build/patch failure.

**Request**
```json
{
  "action": "retry | replan | abandon",
  "notes": "Replan — the suggested version bump breaks the API, need a different approach",
  "actor": "alice@bank.com"
}
```

---

#### `POST /api/v1/campaigns/{campaign_id}/abandon`

Human explicitly chooses not to fix. Records risk acceptance.

**Request**
```json
{
  "reason": "risk_accepted | fix_not_available | out_of_scope | duplicate",
  "notes": "Accepted by CISO — CVSS 3.2, no internet-facing path",
  "actor": "ciso@bank.com",
  "review_date": "2026-09-23"
}
```

---

### Audit

#### `GET /api/v1/campaigns/{campaign_id}/audit-log`

Returns the append-only audit trail for a campaign.

**Response `200`**
```json
{
  "campaign_id": "camp_uuid",
  "events": [
    { "ts": "ISO-8601", "event": "CAMPAIGN_CREATED",  "actor": "system", "data": { } },
    { "ts": "ISO-8601", "event": "SCOPE_APPROVED",    "actor": "bob@bank.com", "data": { "excluded_repos": [] } },
    { "ts": "ISO-8601", "event": "PLAN_APPROVED",     "actor": "bob@bank.com", "data": { } },
    { "ts": "ISO-8601", "event": "PATCH_STARTED",     "actor": "system", "data": { "repo": "bank-org/commons-security" } },
    { "ts": "ISO-8601", "event": "BUILD_PASSED",      "actor": "system", "data": { "repo": "...", "duration_s": 142 } },
    { "ts": "ISO-8601", "event": "PR_CREATED",        "actor": "system", "data": { "pr_url": "..." } },
    { "ts": "ISO-8601", "event": "PR_MERGED",         "actor": "alice@bank.com", "data": { "pr_url": "..." } }
  ]
}
```

**Audit log rules:**
- Events are **append-only** — never updated or deleted.
- Every state transition creates an audit event.
- Every human action (approve, reject, modify, abandon) creates an audit event with the actor's identity.
- Audit log is immutable after campaign reaches RESOLVED or ABANDONED.

---

### Webhooks (outbound notifications)

#### `POST /api/v1/webhooks`

Register an external endpoint to receive campaign events.

**Request**
```json
{
  "url": "https://your-system/var-events",
  "events": ["CAMPAIGN_CREATED", "SCOPE_APPROVAL_NEEDED", "PLAN_APPROVAL_NEEDED", "PR_CREATED", "CAMPAIGN_RESOLVED", "CAMPAIGN_STALLED"],
  "secret": "hmac-signing-secret"
}
```

Outbound webhook payload is signed with HMAC-SHA256. Receiver validates the `X-VAR-Signature` header.

---

## Queue Messages

### Published (jobs to agents)

```
Topic: var.dep_graph.jobs       Event: BLAST_RADIUS_REQUESTED
Topic: var.planner.jobs         Event: PLAN_REQUESTED
Topic: var.fix.jobs             Event: PATCH_REQUESTED
Topic: var.validator.jobs       Event: VALIDATION_REQUESTED
Topic: var.pr.jobs              Event: PR_REQUESTED
```

### Consumed (results from agents)

```
Topic: var.dep_graph.results    Events: BLAST_RADIUS_COMPLETED, BLAST_RADIUS_FAILED
Topic: var.planner.results      Events: PLAN_COMPLETED, PLAN_FAILED
Topic: var.fix.results          Events: PATCH_COMPLETED, PATCH_FAILED
Topic: var.validator.results    Events: VALIDATION_PASSED, VALIDATION_FAILED
Topic: var.pr.results           Events: PR_CREATED, PR_MERGED, PR_CLOSED
Topic: var.git.webhooks         Events: (raw GitHub/Bitbucket webhook events)
```

---

## State Machine Transitions (Orchestrator-side logic)

```
DISCOVERED      → ANALYZING         auto: on VULNS_INGESTED
ANALYZING       → AWAITING_SCOPE    auto: on BLAST_RADIUS_COMPLETED
ANALYZING       → BLOCKED           auto: on BLAST_RADIUS_FAILED
AWAITING_SCOPE  → PLANNING          human: approve-scope (approved | modified)
AWAITING_SCOPE  → ABANDONED         human: approve-scope (rejected)
AWAITING_SCOPE  → STALLED           auto: SLA breach timer fires
PLANNING        → AWAITING_PLAN     auto: on PLAN_COMPLETED
PLANNING        → BLOCKED           auto: on PLAN_FAILED
AWAITING_PLAN   → IN_PROGRESS       human: approve-plan (approved)
AWAITING_PLAN   → PLANNING          human: approve-plan (rejected → replan)
AWAITING_PLAN   → STALLED           auto: SLA breach timer fires
IN_PROGRESS     → VALIDATING        auto: on PATCH_COMPLETED (all repos in layer)
IN_PROGRESS     → BLOCKED           auto: on PATCH_FAILED (any repo in layer)
VALIDATING      → PR_OPEN           auto: on VALIDATION_PASSED (all repos in layer)
VALIDATING      → BLOCKED           auto: on VALIDATION_FAILED (any repo in layer)
PR_OPEN         → IN_PROGRESS       auto: on PR_MERGED + more layers remain
PR_OPEN         → RESOLVED          auto: on PR_MERGED + this was final layer
PR_OPEN         → BLOCKED           auto: on PR_CLOSED (rejected by reviewer)
PR_OPEN         → STALLED           auto: SLA breach timer fires
BLOCKED         → IN_PROGRESS       human: unblock (retry)
BLOCKED         → PLANNING          human: unblock (replan)
BLOCKED         → ABANDONED         human: unblock (abandon)
STALLED         → (prev state)      human: any gate action taken
```
