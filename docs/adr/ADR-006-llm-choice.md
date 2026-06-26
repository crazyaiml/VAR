# ADR-006: LLM Choice for Agent Reasoning

**Status:** Accepted  
**Date:** 2026-06-23  
**Deciders:** Architecture session (Bhanu)

---

## Context

VAR uses LLMs in two agents:
1. **Remediation Planner** — needs deep reasoning: understand CVE root cause, read source files, plan multi-file changes, assess risk. Long context (large repos). Structured JSON output via tool use.
2. **Code Fix Agent** — needs code generation: write diffs, apply patches, understand multi-language codebases. Must follow org coding standards.

We needed to decide which models to use and how to call them.

---

## Decision

**Primary: Claude (Anthropic)**

| Agent | Model | Rationale |
|---|---|---|
| Remediation Planner | `claude-opus-4-8` | Deepest reasoning, 200K context window covers large repos, best at structured output via tool use |
| Code Fix Agent (source patch) | `claude-sonnet-4-6` | Excellent code generation, faster and cheaper than Opus for targeted file edits |
| Code Fix Agent (dep bump / config) | `claude-haiku-4-5-20251001` | Deterministic manifest edits — no deep reasoning needed, fast, cheap |
| Vulnerability Parser (normalization) | `claude-haiku-4-5-20251001` | Structured extraction from JSON/XML scanner output — fast, cheap |

**Why Anthropic/Claude:**
- Tool use (structured JSON output) is essential for the Planner. Claude's tool use is reliable and schema-enforced.
- 200K context window handles large codebases without chunking.
- Enterprise data privacy: Anthropic's enterprise API does not train on customer data.
- Claude's strong code understanding across 40+ languages matches our multi-ecosystem requirement.

**Self-hosted / on-prem option:**  
For banks with strict data residency requirements (no data leaving the private cloud), VAR supports a configurable `LLM_PROVIDER` that can point to a self-hosted model (e.g., a fine-tuned Llama 3 or Mistral deployment via vLLM). The Planner and Fix Agent call an OpenAI-compatible API — swapping providers requires only config changes, not code changes.

---

## Prompt Engineering Decisions

### Planner prompting
- System prompt includes: org policy, coding standards summary, CVE details
- User message includes: blast radius report + relevant source files (repo context injected via tool calls)
- Output enforced via tool use schema — the model cannot produce free-form text as the plan
- Temperature: 0.1 (deterministic, reproducible plans)
- If model confidence (self-reported in output) < threshold → flag plan for human review

### Fix Agent prompting
- System prompt includes: the specific file to edit + the exact change required (from plan)
- Output: unified diff format — parsed and applied via `git apply`
- Temperature: 0 (pure determinism for code edits)
- If `git apply` fails (conflict) → PATCH_FAILED, not LLM retry

### No agentic loops in prod
The LLM is called **once per planning decision** (not in a retry loop). If the output is invalid or confidence is low, the system escalates to a human rather than retrying with the same or modified prompt. This avoids runaway LLM costs and unpredictable behavior in a security-critical context.

---

## Cost Controls

- All LLM calls are logged with token counts and cost estimates.
- Per-campaign LLM spend is tracked and alerted if it exceeds a configurable threshold (default: $10/campaign).
- Haiku is used aggressively for all tasks that don't require reasoning (parsing, dep bumps, config edits).
- Long-context calls (Opus with full repo) use prompt caching where source files haven't changed.

---

## Consequences

- VAR has a hard dependency on the Anthropic API (or a compatible self-hosted LLM) for Planner and Fix Agent.
- An LLM outage causes Planner jobs to fail → campaigns block at PLANNING → escalate to humans (who can do the planning manually and apply fixes outside VAR if needed).
- The `LLM_PROVIDER` abstraction must be implemented from the start to avoid lock-in for data-residency-sensitive banks.
