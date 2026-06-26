# VAR API Design — Overview

**Status:** In Progress  
**Last updated:** 2026-06-23  
**Decision log:** see `../adr/`

---

## Communication Philosophy

VAR uses a **Hybrid Orchestrator + Queue** pattern:

- The **Campaign Orchestrator** is the single coordinator. Agents never talk directly to each other.
- **Job submission** flows through a message queue (Orchestrator → Agent). Agents subscribe to their own queue topic.
- **Job completion** flows back via queue events (Agent → Orchestrator). Orchestrator reacts and advances the campaign state machine.
- **Status queries and human-facing operations** use REST APIs on the Orchestrator (the only externally-exposed service).
- **Human gates** use webhook notifications out + REST approval endpoints in.

This means:
- No agent knows about any other agent. All coupling goes through the Orchestrator.
- Long-running operations (patch, build, scan) are non-blocking by default.
- A crashed agent doesn't block the orchestrator — the job stays in the queue until the agent recovers.

See [ADR-001](../adr/ADR-001-communication-pattern.md) for the decision rationale.

---

## Service Map

```
                        ┌─────────────────────────────────┐
External                │   Campaign Orchestrator (REST)   │  ← Only public-facing API
(SIEM, CI/CD, users)    │   POST /campaigns                │
                        │   GET  /campaigns/{id}           │
                        │   POST /campaigns/{id}/approve-* │
                        └────────────┬────────────────────┘
                                     │ publishes / subscribes
                              ┌──────▼──────┐
                              │  Job Queue   │  (Redis Streams or SQS)
                              └──────┬──────┘
                    ┌────────────────┼──────────────────────────┐
               ┌────▼────┐   ┌──────▼──────┐   ┌──────────────▼──┐
               │  Dep    │   │ Remediation │   │  Code Fix Agent  │
               │  Graph  │   │  Planner   │   │  (per-repo job)  │
               │  Agent  │   └─────────────┘   └─────────────────┘
               └─────────┘
                              ┌──────────────┐   ┌──────────────────┐
                              │ Build / Test │   │  Git / PR Svc    │
                              │  Executor   │   │                  │
                              └──────────────┘   └──────────────────┘
```

All agents expose a minimal internal REST API for health checks and job status queries.  
The Orchestrator is the only service the outside world talks to.

---

## Shared Conventions

### Request IDs
Every request carries an `X-Request-ID` header (UUID v4). Propagated to all downstream queue messages as `correlation_id`. All log lines include it.

### Job IDs
Long-running operations return `202 Accepted` with a `job_id`. The Orchestrator tracks job state in PostgreSQL. Agents complete jobs by publishing a result event to the queue — they do not call back to the Orchestrator directly.

### Versioning
All REST endpoints are prefixed `/api/v1/`. Breaking changes bump the major version. See [ADR-004](../adr/ADR-004-api-versioning.md).

### Error Format
```json
{
  "error": {
    "code": "PATCH_FAILED",
    "message": "Human-readable description",
    "details": { },
    "request_id": "uuid",
    "timestamp": "ISO-8601"
  }
}
```

### Auth
Internal service-to-service: mTLS + short-lived JWT issued by internal CA.  
External (human-facing Orchestrator API): OAuth 2.0 / OIDC via enterprise IdP (Okta, Azure AD).  
See [ADR-005](../adr/ADR-005-auth.md).

---

## Queue Topic Naming

```
var.{agent}.jobs          # Orchestrator → Agent (work to do)
var.{agent}.results       # Agent → Orchestrator (job complete / failed)
var.notifications         # Orchestrator → external systems (Slack, JIRA, PagerDuty)
var.git.webhooks          # Inbound from GitHub/Bitbucket (PR merged, PR closed)
```

---

## Agent Contracts Index

| Agent | Contract doc |
|---|---|
| Vulnerability Parser | [01-vuln-parser.md](contracts/01-vuln-parser.md) |
| Dependency Graph Agent | [02-dep-graph.md](contracts/02-dep-graph.md) |
| Campaign Orchestrator | [03-campaign-orchestrator.md](contracts/03-campaign-orchestrator.md) |
| Remediation Planner | [04-remediation-planner.md](contracts/04-remediation-planner.md) |
| Code Fix Agent | [05-code-fix-agent.md](contracts/05-code-fix-agent.md) |
| Build / Test Executor | [06-build-validator.md](contracts/06-build-validator.md) |
| Git / PR Service | [07-git-pr-service.md](contracts/07-git-pr-service.md) |
| Human Approval Layer | [08-human-approval.md](contracts/08-human-approval.md) |
