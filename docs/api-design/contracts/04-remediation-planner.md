# Contract: Remediation Planner

**Role:** Given a BlastRadiusReport and org policy, produces a per-repo remediation plan: what exactly to change, why, what risk it carries, and what tests to run. Does NOT apply any changes — plan only.

This is the most LLM-intensive agent. Uses Claude (long context) to reason about fix strategies across the dependency tree.

---

## Queue Interface (Primary)

### Job Consumed
```
Topic: var.planner.jobs
Event: PLAN_REQUESTED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "blast_radius_report": { <BlastRadiusReport> },
  "org_policy": { <OrgPolicy> },
  "correlation_id": "X-Request-ID"
}
```

### Results Published

```
Topic: var.planner.results

Event: PLAN_COMPLETED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "plan_id": "plan_uuid"
}

Event: PLAN_FAILED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "error": {
    "code": "NO_SAFE_FIX_PATH | POLICY_VIOLATION | LLM_ERROR | TIMEOUT",
    "message": "...",
    "details": { }
  }
}
```

---

## REST Endpoints (Internal)

### `GET /api/v1/plans/{plan_id}`

Returns the full remediation plan. Called by the Orchestrator to present to humans at Gate 2.

**Response `200`**
```json
{
  "plan_id": "plan_uuid",
  "campaign_id": "camp_uuid",
  "status": "ready | approved | rejected",
  "created_at": "ISO-8601",

  "summary": {
    "total_repos": 4,
    "total_files_to_change": 7,
    "estimated_risk": "low | medium | high",
    "confidence": 0.92,
    "requires_major_bump": false,
    "requires_code_change": false,
    "notes": "Straightforward dep bump across 4 repos. No API changes needed."
  },

  "repo_plans": [
    {
      "repo_id": "bank-org/commons-security",
      "layer": 0,
      "fix_strategy": "patch_source",
      "rationale": "Root cause is in XmlParser.parse() — missing input sanitization. Patch applied inline.",
      "estimated_effort": "medium",
      "risk_level": "low",
      "confidence": 0.95,

      "changes": [
        {
          "type": "source_patch",
          "file": "src/main/java/com/bank/security/XmlParser.java",
          "description": "Add input length check and entity expansion limit before parse()",
          "diff_preview": "--- a/src/...\n+++ b/src/...\n...",
          "automated": true
        }
      ],

      "test_strategy": {
        "run_unit_tests": true,
        "run_integration_tests": true,
        "run_security_scan": true,
        "specific_test_targets": ["com.bank.security.XmlParserTest"],
        "expected_scan_result": "CVE-2024-45678 not detected"
      },

      "policy_checks": {
        "no_business_logic_change": true,
        "within_version_constraint": true,
        "passes_org_coding_standards": true,
        "flags": []
      }
    },
    {
      "repo_id": "bank-org/payment-service",
      "layer": 1,
      "fix_strategy": "bump_dep",
      "rationale": "Consumers only need to reference the patched version 1.5.0.",
      "estimated_effort": "low",
      "risk_level": "low",
      "confidence": 0.99,

      "changes": [
        {
          "type": "dep_bump",
          "file": "pom.xml",
          "from": "1.4.2",
          "to": "1.5.0",
          "automated": true
        }
      ],

      "test_strategy": {
        "run_unit_tests": true,
        "run_integration_tests": false,
        "run_security_scan": true,
        "specific_test_targets": [],
        "expected_scan_result": "CVE-2024-45678 not detected"
      },

      "policy_checks": {
        "no_business_logic_change": true,
        "within_version_constraint": true,
        "passes_org_coding_standards": true,
        "flags": []
      }
    }
  ]
}
```

---

## OrgPolicy Schema

Injected into every planning job. Configurable per-org, stored centrally.

```typescript
interface OrgPolicy {
  // What the planner is and isn't allowed to do
  allow_source_patches:        boolean;   // default: true
  allow_dep_bumps:             boolean;   // default: true
  allow_major_version_bumps:   boolean;   // default: false — requires human override
  allow_config_changes:        boolean;   // default: true
  allow_dockerfile_changes:    boolean;   // default: true
  allow_terraform_changes:     boolean;   // default: false — needs separate approval flow

  // Scope guards
  forbidden_file_patterns:     string[];  // ["**/business/**", "**/core/payments/**"]
  max_files_per_repo:          number;    // default: 20 — refuse if plan exceeds this
  max_repos_per_campaign:      number;    // default: 50

  // Code quality
  coding_standards_url:        string;    // pointer to org style guide
  required_test_coverage_delta: number;  // tests must not decrease coverage by more than N%

  // Confidence thresholds
  min_confidence_for_auto_proceed: number; // default: 0.85 — below this, flag for human review
}
```

---

## Planning Logic (LLM Prompting Strategy)

The Planner uses Claude with the following context per repo:

1. **System prompt:** org policy, coding standards summary, security context
2. **Vulnerability details:** CVE description, CVSS, affected code path
3. **Repo context:** relevant source files (identified by Dep Graph Agent), manifest files, test files
4. **Constraint:** `fix_type` from BlastRadiusReport (e.g. `dep_bump` — don't propose source patches if a version bump is sufficient)

Output is structured using tool use (JSON schema enforced). The plan is validated against OrgPolicy before being published.

**Fallback:** if LLM confidence < `min_confidence_for_auto_proceed`, plan is flagged with `requires_human_review: true` and included in the Gate 2 approval payload with a note.

**No-fix path:** if no safe fix exists (e.g. `fix_type = no_fix_available`), `PLAN_FAILED` is published with code `NO_SAFE_FIX_PATH` and the campaign moves to BLOCKED for human decision.
