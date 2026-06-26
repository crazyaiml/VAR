# ADR-001: Agent Communication Pattern — Hybrid Orchestrator + Queue

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR has 7 internal agents that need to coordinate to complete a campaign. We needed to decide how they talk to each other.

**Three options considered:**

### Option A: Peer-to-peer REST (agents call each other directly)
Each agent knows about the agents downstream of it. Dep Graph Agent calls Planner; Planner calls Fix Agent, etc.

**Pros:** Simple to reason about locally. Easy to trace a single chain.  
**Cons:** Tight coupling — every agent must know the address of the next. Adding or replacing an agent requires updating all callers. A crashed agent breaks the chain. No natural place to enforce governance rules (they'd have to be replicated in every agent).

### Option B: Pure message queue (all async, no central coordinator)
All agents just subscribe to topics. No central orchestrator.

**Pros:** Maximum decoupling. Agents are fully independent.  
**Cons:** No single source of truth for campaign state. Debugging event flows is hard. Governance rules (HIL gates, SLA timers, policy enforcement) have no natural home — would need to be distributed across agents. State reconstruction from events is complex and error-prone.

### Option C: Orchestrator + queue hybrid (CHOSEN)
A single Campaign Orchestrator holds the campaign state machine and is the only coordinator. It dispatches jobs to agents via a queue and reacts to their completion events. Agents expose minimal REST APIs for health and status queries. The Orchestrator is the only service exposed externally.

**Pros:**
- Clear ownership: campaign state lives in one place
- Governance rules live in the Orchestrator — not replicated across agents
- Agents are independently deployable and replaceable without touching the Orchestrator's external API
- Queue provides natural backpressure and retry semantics for long-running jobs
- The Orchestrator's REST API is the only thing external systems integrate with

**Cons:**
- Orchestrator is a more complex service
- Orchestrator is a single point of failure (mitigated by active-passive HA deployment)

---

## Decision

**Option C: Hybrid Orchestrator + Queue.**

The Orchestrator holds all campaign state. Agents receive work from the queue and publish results back to the queue. The Orchestrator subscribes to result topics and advances the state machine. Direct agent-to-agent calls are prohibited.

---

## Consequences

- All inter-agent coupling flows through queue topic contracts — agents are otherwise fully isolated.
- Adding a new agent = define a new queue topic pair + register in the Orchestrator's state machine. No changes to existing agents.
- The Orchestrator must be HA-deployed (active-passive). Queue must be durable (Redis Streams with AOF, or SQS FIFO).
- Every queue message carries a `correlation_id` (= original `X-Request-ID`) for end-to-end tracing.
- Long-running operations (patch, build, scan) are non-blocking — the Orchestrator dispatches and moves on; it reacts on completion.
