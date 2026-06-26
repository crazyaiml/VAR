# Contract: Vulnerability Parser

**Role:** Ingestion boundary. Accepts raw scanner reports, normalizes them into VAR's common vulnerability schema, deduplicates, and triggers campaign creation via the Orchestrator.

---

## REST Endpoints

### `POST /api/v1/vulnerabilities/ingest`

Accepts a raw scanner report. Normalizes synchronously (fast), then enqueues campaign creation jobs asynchronously.

**Request**
```json
{
  "source": "snyk | sonarqube | trivy | github_advanced_security | veracode | checkmarx | semgrep",
  "raw_report": { },
  "repo_hint": "bank-org/payment-service",
  "submitted_by": "ci-pipeline@bank.com",
  "scan_timestamp": "2026-06-23T09:00:00Z"
}
```

> `raw_report` is source-specific. The parser maintains a per-source adapter that maps it to `NormalizedVuln[]`. See Normalization Schema below.
>
> `repo_hint` is optional — used when the scanner was run against a specific repo. Skips repo-discovery step in Dep Graph Agent.

**Response `202 Accepted`**
```json
{
  "ingestion_id": "ing_uuid",
  "source": "snyk",
  "total_findings": 14,
  "deduplicated": 11,
  "new": 8,
  "already_known": 3,
  "campaigns_created": ["camp_uuid_1", "camp_uuid_2"],
  "campaigns_updated": ["camp_uuid_3"]
}
```

> One campaign is created per unique (CVE, vulnerable-package) pair. Multiple findings for the same CVE are merged into one campaign.

**Error cases**
- `400 UNSUPPORTED_SOURCE` — source not in supported list
- `400 MALFORMED_REPORT` — cannot parse the raw report
- `422 NO_ACTIONABLE_FINDINGS` — report parsed but all findings are informational/low confidence

---

### `GET /api/v1/vulnerabilities/{cve_id}`

Returns the normalized vulnerability record for a known CVE.

**Response `200`**
```json
{
  "cve_id": "CVE-2024-45678",
  "cvss_v3": 9.1,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "severity": "critical",
  "description": "...",
  "affected_packages": [
    {
      "ecosystem": "maven",
      "package_name": "com.bank/commons-security",
      "affected_versions": "< 1.5.0",
      "fixed_version": "1.5.0",
      "fix_type": "dep_bump"
    }
  ],
  "sources": ["snyk", "github_advanced_security"],
  "first_seen": "2026-06-23T09:00:00Z",
  "campaign_id": "camp_uuid_1"
}
```

---

### `GET /api/v1/vulnerabilities`

List all known vulnerabilities. Supports filtering.

**Query params:** `?severity=critical&status=open&ecosystem=maven&page=1&limit=50`

---

## Normalization Schema

All source-specific formats are mapped to this:

```typescript
interface NormalizedVuln {
  cve_id:           string;           // CVE-YYYY-NNNNN, or VAR-{source}-{id} if no CVE
  cvss_v3:          number;
  severity:         "critical" | "high" | "medium" | "low" | "info";
  title:            string;
  description:      string;

  affected_package: {
    ecosystem:        "npm" | "maven" | "pip" | "go" | "cargo" | "gem" | "docker" | "terraform";
    name:             string;
    affected_versions: string;        // semver range
    fixed_version:    string | null;
    fix_type:         "dep_bump" | "code_patch" | "config" | "major_bump" | "no_fix_available";
    breaking_fix:     boolean;
  };

  affected_repo?:   string;           // populated if repo_hint provided or scanner embeds it
  source:           string;
  source_finding_id: string;          // native ID in the scanner (e.g. Snyk vuln ID)
  raw_evidence:     object;           // original finding, archived for audit
}
```

---

## Deduplication Rules

1. Same `cve_id` + same `affected_package.name` + same `affected_package.ecosystem` → same campaign.
2. Different sources reporting the same CVE are merged (sources array is extended).
3. A finding is "already known" if a campaign with status not in `[ABANDONED, RESOLVED]` exists for that CVE + package.
4. `fix_type` precedence: if sources disagree, use the most severe classification (`major_bump > code_patch > dep_bump`).

---

## Queue Messages Published

```
Topic: var.orchestrator.results
Event: VULNS_INGESTED
{
  "ingestion_id": "ing_uuid",
  "new_campaigns": ["camp_uuid_1"],
  "correlation_id": "X-Request-ID"
}
```
