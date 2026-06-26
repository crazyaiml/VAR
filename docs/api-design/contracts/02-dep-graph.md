# Contract: Dependency Graph Agent

**Role:** Owns the organization-wide dependency graph. Answers blast radius queries: given a vulnerable package, which repos are affected, in what order must they be fixed, and which consumers will break.

This agent runs two modes:
- **Background crawler** — continuously keeps the graph warm (no API call needed)
- **On-demand query** — invoked by Orchestrator when a campaign needs blast radius analysis

---

## REST Endpoints (Internal)

### `POST /api/v1/graph/blast-radius` — *async*

Orchestrator calls this when a campaign enters ANALYZING state.

**Request**
```json
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "vulnerable_package": {
    "ecosystem": "maven",
    "name": "com.bank/commons-security",
    "affected_versions": "< 1.5.0",
    "fixed_version": "1.5.0",
    "fix_type": "dep_bump",
    "breaking_fix": false
  },
  "org_scope": "bank-org",
  "options": {
    "max_hop_distance": 5,
    "include_archived_repos": false,
    "include_dev_deps": false
  }
}
```

**Response `202 Accepted`**
```json
{ "job_id": "job_uuid", "estimated_seconds": 15 }
```

On completion, agent publishes to `var.dep_graph.results` (see Queue Messages below).

---

### `GET /api/v1/graph/jobs/{job_id}` — *status poll*

**Response `200`**
```json
{
  "job_id": "job_uuid",
  "status": "running | completed | failed",
  "started_at": "ISO-8601",
  "completed_at": "ISO-8601 | null",
  "result_ref": "brr_uuid | null"
}
```

---

### `GET /api/v1/graph/blast-radius/{brr_id}` — *fetch result*

Returns the full `BlastRadiusReport` once the job is complete.

**Response `200`** — see Output Contract in [Campaign State Machine design](../../design/campaign-state-machine.md)
```json
{
  "brr_id": "brr_uuid",
  "campaign_id": "camp_uuid",
  "cve_id": "CVE-2024-45678",
  "vulnerable_package": "com.bank/commons-security@<1.5.0",
  "fixed_version": "1.5.0",
  "fix_type": "dep_bump",
  "breaking_fix": false,
  "analysis_timestamp": "ISO-8601",

  "affected_repos": [
    {
      "repo_id": "bank-org/commons-security",
      "role": "source",
      "hop_distance": 0,
      "fix_action": "patch_code",
      "current_version": null,
      "target_version": "1.5.0",
      "consumer_status": "n/a",
      "blocked_by": [],
      "team_owner": "platform-security",
      "tier": "critical",
      "sla_hours": 8,
      "estimated_effort": "medium",
      "breaking_call_sites": []
    },
    {
      "repo_id": "bank-org/payment-service",
      "role": "consumer",
      "hop_distance": 1,
      "fix_action": "bump_dep",
      "current_version": "1.4.2",
      "target_version": "1.5.0",
      "consumer_status": "safe",
      "blocked_by": ["bank-org/commons-security"],
      "team_owner": "payments-team",
      "tier": "critical",
      "sla_hours": 24,
      "estimated_effort": "low",
      "breaking_call_sites": []
    }
  ],

  "merge_order": [
    ["bank-org/commons-security"],
    ["bank-org/payment-service", "bank-org/auth-service"],
    ["bank-org/mobile-bff"]
  ],

  "flags": {
    "has_cycles": false,
    "has_breaking_consumers": false,
    "has_major_bumps": false,
    "requires_human_approval": false,
    "total_affected_repos": 4,
    "estimated_total_effort": "medium"
  }
}
```

---

### `GET /api/v1/graph/repos/{org}/{repo}/dependencies`

Returns direct and transitive dependencies for a repo. Used by the Remediation Planner.

**Query params:** `?depth=direct|transitive&ecosystem=maven&include_dev=false`

**Response `200`**
```json
{
  "repo_id": "bank-org/payment-service",
  "ecosystem": "maven",
  "direct_deps": [
    { "name": "com.bank/commons-security", "version": "1.4.2", "is_internal": true }
  ],
  "transitive_deps": [ ],
  "last_crawled": "ISO-8601"
}
```

---

### `GET /api/v1/graph/packages/{ecosystem}/{name}/consumers`

Returns all repos that depend on a given package. Used for impact queries.

**Query params:** `?version=1.4.2&include_transitive=true`

---

### `POST /api/v1/graph/sync`

Triggers a full or partial re-crawl. Normally runs on schedule, but can be triggered manually after a repo adds a dependency.

**Request**
```json
{
  "scope": "full | repo",
  "repo_id": "bank-org/payment-service"
}
```

**Response `202 Accepted`** `{ "sync_job_id": "..." }`

---

## Queue Messages

### Consumed (from Orchestrator)
```
Topic: var.dep_graph.jobs
Event: BLAST_RADIUS_REQUESTED
{ "job_id": "...", "campaign_id": "...", "vulnerable_package": { ... } }
```

### Published (to Orchestrator)
```
Topic: var.dep_graph.results

Event: BLAST_RADIUS_COMPLETED
{ "job_id": "...", "campaign_id": "...", "brr_id": "...", "flags": { ... } }

Event: BLAST_RADIUS_FAILED
{ "job_id": "...", "campaign_id": "...", "error": { "code": "...", "message": "..." } }
```

---

## Graph Crawler — Internal Behaviour

The crawler runs on a schedule and is **not exposed externally**. Key behaviour:

| Trigger | Scope | Frequency |
|---|---|---|
| Scheduled | Full org | Daily at 02:00 UTC |
| Webhook: manifest file changed | Single repo | Within 5 min of push |
| `POST /sync` | Full or single repo | On demand |
| New repo detected in org | Single repo | Within 10 min |

**Manifest files parsed per repo:** `package.json`, `pom.xml`, `build.gradle`, `requirements.txt`, `go.mod`, `Cargo.toml`, `Gemfile`, `Dockerfile` (FROM chain), `*.tf` (module sources), `Chart.yaml` (Helm deps).

**Internal package detection:** any package whose name matches the org namespace pattern (configurable: e.g. `com.bank.*`, `@bank/*`, `github.com/bank-org/*`) is flagged as `is_internal: true` and gets a `PUBLISHES` edge to the repo that owns it.
