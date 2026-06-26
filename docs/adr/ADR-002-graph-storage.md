# ADR-002: Dependency Graph Storage — Neo4j + PostgreSQL Mirror

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

The Dependency Graph Agent needs to store an org-wide dependency graph and answer queries like:
- "Which repos depend on package X at version Y?" (blast radius)
- "In what order must these repos be fixed?" (topological sort)
- "Does fixing package X break any consumers?" (API compatibility traversal)
- "Are there circular dependencies?" (cycle detection)

These are inherently graph queries. We needed to choose storage.

**Options considered:**

### Option A: Relational only (PostgreSQL)
Store dependencies as rows: `(dependent_repo, depends_on_package, version)`. Answer graph queries with recursive CTEs.

**Pros:** No additional infrastructure. Familiar to most engineers. Easy to join with campaign/audit tables.  
**Cons:** Recursive CTE performance degrades on deep transitive chains. Multi-hop traversals (3+ hops) are slow and complex to write. Cycle detection requires manual implementation.

### Option B: Graph DB only (Neo4j)
Store everything in Neo4j. Use Cypher for all queries including reporting.

**Pros:** Native graph traversal. Blast radius query is a single Cypher `MATCH` statement. Cycle detection built in. Sub-second even on large org graphs (1000s of repos).  
**Cons:** Neo4j is additional infrastructure. Reporting and joins with campaign tables are awkward. Team needs Cypher knowledge.

### Option C: Neo4j for graph + PostgreSQL mirror for relational (CHOSEN)
Neo4j owns the graph. A background sync job mirrors node/edge data to PostgreSQL tables for reporting and campaign joins. Campaign records in PostgreSQL reference node IDs that are consistent between both stores.

**Pros:** Best query performance for graph operations. Reporting and audit queries stay in PostgreSQL where they can join with campaigns, audit logs, etc. No single-store compromise.  
**Cons:** Two stores to operate. Sync job adds complexity. Potential for brief inconsistency between stores (acceptable — sync lag is seconds, not used for real-time decisions).

---

## Decision

**Option C: Neo4j + PostgreSQL mirror.**

Neo4j is the authoritative store for the dependency graph. PostgreSQL is authoritative for everything else (campaigns, audit logs, approval records). A sync job runs on write to keep PostgreSQL's `dep_graph_nodes` and `dep_graph_edges` tables up to date for reporting.

The Dep Graph Agent queries Neo4j for traversal. The Orchestrator queries PostgreSQL for everything campaign-related.

---

## Key Cypher Queries

**Blast radius (who depends on this package, transitively):**
```cypher
MATCH (v:Vuln {cve_id: $cve_id})<-[:AFFECTED_BY]-(p:Package)<-[:DEPENDS_ON*1..5]-(r:Repo)
WHERE r.archived = false
RETURN DISTINCT r.id, length(path) as hop_distance
ORDER BY hop_distance
```

**Topological sort subgraph:**
```cypher
MATCH path = (r1:Repo)-[:DEPENDS_ON*]->(r2:Repo)
WHERE r1.id IN $affected_repos AND r2.id IN $affected_repos
RETURN r1.id, r2.id
```

**Cycle detection:**
```cypher
MATCH (r:Repo)-[:DEPENDS_ON*]->(r)
RETURN r.id
```

---

## Consequences

- Neo4j community edition is sufficient for single-org deployments up to ~5,000 repos. Neo4j Enterprise needed for larger orgs or multi-tenant deployments.
- The sync job must run within seconds of a graph write so that blast radius reports are always fresh.
- All graph node IDs are stable strings (`bank-org/repo-name`, `npm:package@version`) — never numeric auto-increment — so they're consistent across both stores without a translation layer.
