# ADR-003: Sandbox Isolation for Code Fix and Validation Agents

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

The Code Fix Agent clones repos and modifies code. The Build/Test Validator runs builds and tests. Both need isolation:
1. **Security** — agents should not be able to access production systems, exfiltrate secrets, or affect other jobs
2. **Reproducibility** — builds must be deterministic; environment must not bleed between jobs
3. **Blast radius containment** — a misbehaving LLM-generated patch should not escape the sandbox

**Options considered:**

### Option A: Shared VM per agent type
All patch jobs run on a shared VM. Jobs are isolated by OS-level user separation.

**Pros:** Low overhead. Simple to operate.  
**Cons:** A compromised job can affect other jobs on the same VM. Secrets in env vars are visible to other processes. Cannot enforce per-job network policy. Not acceptable for bank security standards.

### Option B: Docker containers (one per job)
Each patch/validation job gets a fresh Docker container. Destroyed after completion.

**Pros:** Strong process isolation. Per-job network policy via Docker network rules. Fast startup (~2s). Well-understood by ops teams. Easy to run on Kubernetes.  
**Cons:** Docker-in-Docker is complex if agents need to build container images. Shared kernel = still some attack surface (container escapes, though rare).

### Option C: Firecracker microVMs (one per job)
Each job runs in a Firecracker MicroVM — hardware-level isolation, separate kernel, <125ms startup.

**Pros:** Near-VM-level isolation with near-container startup time. No shared kernel. Strongest security boundary available without full VMs.  
**Cons:** More complex to operate. Requires EC2 bare-metal or dedicated hosts (can't nest in standard VMs). Overkill for most patch jobs.

### Option D: Hybrid — Docker for most jobs, Firecracker for high-risk (CHOSEN)
Docker containers for standard `dep_bump` and `config` patches (low risk, no arbitrary code execution). Firecracker for `source_patch` jobs where the LLM writes arbitrary code (higher risk surface).

---

## Decision

**Option D: Docker-first with Firecracker escalation for source patches.**

| Fix type | Sandbox | Rationale |
|---|---|---|
| `dep_bump` | Docker | Only edits manifest files — no code execution risk |
| `config` | Docker | Only edits config files |
| `source_patch` | Firecracker | LLM writes arbitrary code — stronger isolation required |
| `dockerfile` | Firecracker | Builds container images — potential privilege escalation |
| Validation (builds+tests) | Docker | Tests run in isolated container; no reason for Firecracker overhead |

---

## Network Policy per Sandbox

All sandboxes have **egress-only** network access to a whitelist:
- Internal artifact registry (Nexus/Artifactory)
- Internal git server (GitHub Enterprise / Bitbucket Data Center)
- Internal package mirrors (npm registry proxy, PyPI proxy, Maven proxy)

**No direct internet access.** All package installs go through internal proxies. This:
1. Prevents exfiltration of cloned code
2. Prevents supply chain attacks via compromised public packages
3. Makes builds reproducible (no dependency on external availability)

---

## Secrets Handling

- Repository clone credentials are **injected at job start via a secrets sidecar** (Vault agent), not baked into the container image.
- Credentials are single-use tokens scoped to the specific repo and branch, expiring after the job completes.
- The sandbox has no access to production database credentials, API keys, or other secrets.
- LLM API key (Claude) is held only by the Orchestrator and Planner — not accessible inside the patch/validation sandbox.

---

## Consequences

- Job runner infrastructure must support Firecracker (bare-metal EC2 or dedicated hosts) for `source_patch` jobs.
- Docker is sufficient for Kubernetes-based deployments for most job types.
- Job images are pre-built and maintained as a set of `var-sandbox:{ecosystem}-{version}` images (e.g. `var-sandbox:maven-17`, `var-sandbox:node-20`). These images are rebuilt weekly and scanned before use.
- Sandbox destruction is mandatory after every job — success or failure. No persistent state between jobs.
