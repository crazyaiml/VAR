# ADR-008: Tenancy Model — Single Bank Deployment

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR is deployed for a single enterprise bank. This is not a multi-tenant SaaS product.

## Decision

**Single-tenant deployment per bank.**

One VAR installation serves one bank org. All data (campaigns, audit logs, dependency graph, approval records) belongs to that bank. No data isolation between tenants is needed because there is only one tenant.

## Implications for Schema Design

- No `tenant_id` column on any table — simplifies all queries
- `org_scope` in the Dep Graph Agent is the bank's GitHub/Bitbucket org name (e.g. `bank-org`) — configured at deployment time via env var, not per-request
- OrgPolicy is a single global config record, not per-tenant

## Implications for Future Multi-tenancy

If VAR is ever productized as SaaS for multiple banks:
- Add `tenant_id` to all PostgreSQL tables (row-level security via PostgreSQL RLS)
- Separate Redis Stream namespaces per tenant (prefix: `{tenant_id}:var:...`)
- Separate Neo4j databases per tenant (Neo4j Enterprise supports multiple databases)
- OrgPolicy becomes per-tenant

This migration is non-trivial but well-understood. The single-tenant simplicity now does not block multi-tenancy later — it just requires a schema migration.
