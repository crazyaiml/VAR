# Contract: Build / Test / Security Validator

**Role:** Validates a patched repo branch by running the build, tests, and security re-scan inside a sandbox. Confirms the vulnerability is actually resolved and no regressions are introduced. Produces an evidence bundle attached to the campaign audit trail.

---

## Queue Interface (Primary)

### Job Consumed
```
Topic: var.validator.jobs
Event: VALIDATION_REQUESTED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",

  "repo": {
    "id": "bank-org/payment-service",
    "scm": "github",
    "clone_url": "...",
    "branch": "var/fix-camp_uuid",
    "commit_sha": "abc123def",
    "ecosystem": "maven"
  },

  "cve_id": "CVE-2024-45678",

  "test_strategy": { <from RepoPlan.test_strategy> },

  "sandbox": {
    "type": "docker",
    "image": "var-sandbox:maven-17",
    "network_policy": "full",
    "timeout_seconds": 1800
  },

  "correlation_id": "X-Request-ID"
}
```

### Results Published

```
Topic: var.validator.results

Event: VALIDATION_PASSED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",
  "repo_id": "bank-org/payment-service",
  "evidence_bundle_id": "evb_uuid",
  "summary": {
    "build_passed": true,
    "unit_tests_passed": true,
    "unit_tests_total": 142,
    "unit_tests_failed": 0,
    "integration_tests_passed": true,
    "security_scan_clean": true,
    "cve_resolved": true,
    "duration_seconds": 284
  }
}

Event: VALIDATION_FAILED
{
  "job_id": "job_uuid",
  "campaign_id": "camp_uuid",
  "repo_patch_id": "rp_uuid",
  "repo_id": "bank-org/payment-service",
  "failure_stage": "build | unit_tests | integration_tests | security_scan",
  "error": {
    "code": "BUILD_ERROR | TEST_FAILURE | CVE_STILL_DETECTED | REGRESSION_DETECTED | SANDBOX_TIMEOUT",
    "message": "...",
    "details": {
      "failed_tests": ["PaymentServiceTest#testProcessPayment"],
      "build_error_lines": ["[ERROR] ..."],
      "scan_findings": [ ]
    }
  },
  "evidence_bundle_id": "evb_uuid"
}
```

---

## REST Endpoints (Internal)

### `GET /api/v1/validations/{job_id}`

**Response `200`**
```json
{
  "job_id": "job_uuid",
  "status": "queued | running | passed | failed",
  "repo_id": "...",
  "started_at": "ISO-8601",
  "completed_at": "ISO-8601 | null",
  "result": { <VALIDATION_PASSED or VALIDATION_FAILED payload> }
}
```

### `GET /api/v1/validations/{job_id}/evidence`

Returns the full evidence bundle — build logs, test reports, scan output. Used for PR description and audit trail.

**Response `200`**
```json
{
  "evidence_bundle_id": "evb_uuid",
  "artifacts": [
    { "type": "build_log",      "url": "s3://var-evidence/evb_uuid/build.log" },
    { "type": "test_report",    "url": "s3://var-evidence/evb_uuid/surefire/", "format": "junit_xml" },
    { "type": "scan_report",    "url": "s3://var-evidence/evb_uuid/scan.json", "scanner": "trivy" },
    { "type": "scan_report",    "url": "s3://var-evidence/evb_uuid/snyk.json", "scanner": "snyk" }
  ],
  "retention_days": 365
}
```

---

## Validation Execution Sequence

```
1. Clone patched branch (full clone — tests need full history)
   git clone --branch var/fix-{campaign_id} {clone_url}
   git checkout {commit_sha}  # pin to exact commit, not branch tip

2. Build
   (detect ecosystem → run appropriate build command)
   maven:  mvn clean package -DskipTests -q
   npm:    npm ci && npm run build
   go:     go build ./...
   → FAIL → publish VALIDATION_FAILED(BUILD_ERROR)

3. Unit tests
   maven:  mvn test
   npm:    npm test
   go:     go test ./...
   → any failure → publish VALIDATION_FAILED(TEST_FAILURE)

4. Integration tests (if test_strategy.run_integration_tests = true)
   → spin up dependencies via docker-compose or testcontainers
   → run integration test suite
   → FAIL → publish VALIDATION_FAILED(TEST_FAILURE)

5. Security re-scan
   → run Trivy against the patched source + dependencies
   → run Snyk (if token available)
   → check: is CVE-{id} still present in output?
   → if YES → VALIDATION_FAILED(CVE_STILL_DETECTED)

6. Regression check
   → diff test counts vs. baseline (fetched from Orchestrator or last known good build)
   → if unit test count drops by > 5% → VALIDATION_FAILED(REGRESSION_DETECTED)

7. Bundle evidence artifacts → upload to S3
8. Publish VALIDATION_PASSED
9. Destroy sandbox
```

---

## Security Scan Configuration

The validator runs at minimum **two** scanners to avoid false negatives from a single tool:

| Scanner | What it checks | Required |
|---|---|---|
| Trivy | Dependencies + container layers | Yes (built-in) |
| Snyk | Dependencies + license compliance | If org has Snyk token |
| Semgrep (SAST) | Source code patterns | If org has Semgrep rules |
| OWASP Dependency-Check | CVE database cross-ref | Optional fallback |

**Scan result interpretation:** The CVE is considered resolved when **all** configured scanners report it as not present in the patched version. A single scanner still flagging it = `CVE_STILL_DETECTED`.

---

## Evidence Retention

Evidence bundles are stored in S3 with a minimum 365-day retention (configurable up to 7 years for PCI-DSS / SOX regulated environments). The bundle URL is embedded in:
1. The campaign audit log
2. The PR description (so reviewers see it)
3. The compliance export report
