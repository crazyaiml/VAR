# Contract: Code Fix Agent

**Role:** Executes one repo-level patch job inside an isolated sandbox. Applies the changes specified in the RepoPlan (from Remediation Planner) — dep bumps, source patches, config changes. Produces a git branch with committed changes.

One agent instance per repo-patch job. Jobs for repos in the same campaign layer run in parallel.

---

## Queue Interface (Primary)

### Job Consumed
```
Topic: var.fix.jobs
Event: PATCH_REQUESTED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",

  "repo": {
    "id": "bank-org/payment-service",
    "scm": "github | bitbucket",
    "clone_url": "https://github.com/bank-org/payment-service.git",
    "default_branch": "main",
    "ecosystem": "maven"
  },

  "target_branch": "var/fix-camp_uuid",

  "repo_plan": { <RepoPlan from Remediation Planner> },

  "sandbox": {
    "type": "docker | firecracker",
    "image": "var-sandbox:maven-17",
    "network_policy": "registry_only",
    "timeout_seconds": 900
  },

  "correlation_id": "X-Request-ID"
}
```

### Results Published

```
Topic: var.fix.results

Event: PATCH_COMPLETED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",
  "repo_id": "bank-org/payment-service",
  "branch": "var/fix-camp_uuid",
  "commit_sha": "abc123def",
  "files_changed": ["pom.xml"],
  "patch_summary": "Bumped com.bank/commons-security from 1.4.2 to 1.5.0",
  "sandbox_log_url": "s3://var-logs/job_uuid/sandbox.log"
}

Event: PATCH_FAILED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",
  "repo_id": "bank-org/payment-service",
  "error": {
    "code": "CLONE_FAILED | APPLY_FAILED | COMMIT_FAILED | SANDBOX_TIMEOUT | POLICY_VIOLATION",
    "message": "...",
    "sandbox_log_url": "s3://var-logs/job_uuid/sandbox.log"
  }
}
```

---

## REST Endpoints (Internal)

### `GET /api/v1/patches/{job_id}`

Status and result of a specific patch job.

**Response `200`**
```json
{
  "job_id": "job_uuid",
  "status": "queued | running | completed | failed",
  "repo_id": "bank-org/payment-service",
  "started_at": "ISO-8601",
  "completed_at": "ISO-8601 | null",
  "result": { <PATCH_COMPLETED payload or null> }
}
```

### `GET /api/v1/patches/{job_id}/logs`

Streams the sandbox execution log (useful for debugging failed patches). Requires elevated permissions.

---

## Sandbox Execution Model

```
1. Spin up isolated container (Docker/Firecracker)
   - Network: egress only to internal artifact registry
   - No outbound internet
   - Ephemeral filesystem — destroyed after job

2. Clone repo (shallow, target branch only)
   git clone --depth 1 --branch {default_branch} {clone_url}

3. Create fix branch
   git checkout -b var/fix-{campaign_id}

4. Apply changes per repo_plan.changes:
   - type=dep_bump    → edit manifest file (pom.xml, package.json, etc.)
   - type=source_patch → apply generated patch via git apply or direct file edit
   - type=config       → edit config file

5. Verify changes compile (optional quick check before pushing)
   mvn compile -q  (or npm run build, go build, etc.)

6. Git commit
   git commit -m "var: fix CVE-2024-45678 in {repo_id}

   Campaign: {campaign_id}
   CVE: CVE-2024-45678
   Fix: Bumped com.bank/commons-security 1.4.2 → 1.5.0
   VAR-Auto-Generated: true"

7. Push branch to remote
   git push origin var/fix-{campaign_id}

8. Destroy sandbox
9. Publish PATCH_COMPLETED event
```

---

## Patch Application Rules

| Change type | Mechanism | Safety check |
|---|---|---|
| `dep_bump` | Parse + edit manifest (XML/JSON/TOML/etc), set exact version | Verify new version exists in registry before writing |
| `source_patch` | Apply unified diff via `git apply` | Dry-run first; reject if conflicts |
| `config` | Edit config file at specified path | Validate schema if schema available |
| `dockerfile` | Update FROM tag | Verify image digest exists in registry |
| `terraform` | Edit module version constraint | Validate with `terraform validate` |

---

## Policy Enforcement (Agent-side)

The agent performs a final policy check before committing, independent of the Planner:

1. **No-touch zones** — files matching `forbidden_file_patterns` in OrgPolicy must not appear in the diff. If they do, `PATCH_FAILED` with `POLICY_VIOLATION`.
2. **File count limit** — if `files_changed` exceeds `max_files_per_repo`, abort and `PATCH_FAILED`.
3. **Branch protection** — never push to `main`, `master`, `release/*`, `prod/*`. Hard-coded guard, not policy-configurable.
4. **Commit signing** — all commits are signed with the VAR service's GPG key so they can be distinguished from human commits.

---

## Idempotency

If a branch `var/fix-{campaign_id}` already exists on the remote:
- If the commit matches the expected change → treat as completed, publish `PATCH_COMPLETED`.
- If the commit does not match → fail with `APPLY_FAILED` and log the discrepancy (unexpected state).

This handles retries after agent crashes mid-job.
