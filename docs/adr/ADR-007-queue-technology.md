# ADR-007: Queue Technology — Redis Streams

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR's agents communicate via a job queue (see ADR-001). We needed to choose the queue implementation for on-premises single-bank deployment.

**Options evaluated:** Redis Streams, AWS SQS FIFO, RabbitMQ.

## Decision

**Redis Streams.**

Reasons:
- VAR is a single-bank on-premises deployment — no dependency on AWS services is desirable
- Redis is already commonly deployed in enterprise banks (session cache, rate limiting) — low net-new infrastructure
- Redis Streams provides persistent, ordered, consumer-group semantics — sufficient for VAR's needs
- Built-in consumer groups allow multiple Orchestrator replicas to coordinate without duplicate processing
- At-least-once delivery with manual acknowledgment (`XACK`) — failed jobs stay in the stream until acknowledged
- Simple operational model: single Redis instance with AOF persistence for durability; Redis Sentinel or Cluster for HA

**Rejected alternatives:**
- SQS FIFO: requires AWS — not suitable for on-prem bank deployment
- RabbitMQ: more complex to operate (exchanges, bindings, plugins); overkill for VAR's topology which has fixed, well-known topics

---

## Topic Layout

```
var:dep_graph:jobs       # Orchestrator → Dep Graph Agent
var:dep_graph:results    # Dep Graph Agent → Orchestrator
var:planner:jobs         # Orchestrator → Remediation Planner
var:planner:results      # Remediation Planner → Orchestrator
var:fix:jobs             # Orchestrator → Code Fix Agent
var:fix:results          # Code Fix Agent → Orchestrator
var:validator:jobs       # Orchestrator → Build/Test Validator
var:validator:results    # Build/Test Validator → Orchestrator
var:pr:jobs              # Orchestrator → Git/PR Service
var:pr:results           # Git/PR Service → Orchestrator
var:notifications        # Orchestrator → external systems (Slack, JIRA, syslog)
var:git:webhooks         # Inbound from GitHub/Bitbucket (normalized by PR Service)
```

## Operational Requirements

- AOF persistence enabled (`appendfsync everysec`) — survives Redis restart without message loss
- Stream max length capped per topic (e.g. `MAXLEN ~ 10000`) to bound memory usage
- Dead letter pattern: messages that fail processing N times are moved to `var:{topic}:dlq` for manual inspection
- Consumer group name per agent: `cg-dep-graph`, `cg-planner`, `cg-fix`, etc.
- Pending entry timeout: if a consumer crashes mid-processing, the Orchestrator reclaims pending entries after 60 seconds via `XAUTOCLAIM`

---

## Consequences

- Redis is a required infrastructure dependency. Must be HA (Redis Sentinel minimum; Redis Cluster for large orgs).
- Message ordering within a stream is guaranteed. Cross-stream ordering (e.g. dep_graph results vs. planner jobs) is not guaranteed — the Orchestrator must not assume cross-stream ordering.
- Max message payload is bounded by Redis memory. Large payloads (e.g. full blast radius reports) are stored in PostgreSQL and referenced by ID in the queue message — not embedded directly.
