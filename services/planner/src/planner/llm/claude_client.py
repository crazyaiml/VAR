"""
Claude API client for the Remediation Planner.
Uses tool use to enforce structured plan output.
Supports both Anthropic cloud and OpenAI-compatible self-hosted endpoints.
"""
import logging
from typing import Any

import anthropic

from var_core.config import settings
from planner.llm.prompts import SUBMIT_REPO_PLAN_TOOL, SYSTEM_PROMPT, REPO_CONTEXT_TEMPLATE

logger = logging.getLogger(__name__)

# Model per task complexity (ADR-006)
PLANNER_MODEL = "claude-opus-4-8"
SOURCE_PATCH_MODEL = "claude-sonnet-4-6"
DEP_BUMP_MODEL = "claude-haiku-4-5-20251001"

# Token budget guardrail
MAX_PLAN_TOKENS = 4096


def _pick_model(fix_strategy: str) -> str:
    if fix_strategy in ("patch_source", "bump_dep+patch_source"):
        return SOURCE_PATCH_MODEL
    return DEP_BUMP_MODEL


class ClaudeClient:
    def __init__(self) -> None:
        if settings.llm_provider == "anthropic":
            self._client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)
        else:
            # OpenAI-compatible self-hosted (e.g. vLLM)
            self._client = anthropic.AsyncAnthropic(
                api_key=settings.anthropic_api_key or "local",
                base_url=settings.llm_base_url,
            )

    async def generate_repo_plan(
        self,
        repo_id: str,
        ecosystem: str,
        fix_action: str,
        current_version: str,
        target_version: str,
        manifest_content: str,
        source_files: dict[str, str],   # {filename: content}
        cve_details: str,
        org_policy: dict,
        manifest_path: str = "",
    ) -> dict[str, Any]:
        """
        Call Claude with repo context. Returns the tool-use input dict
        (the submitted plan) or raises on failure.
        """
        source_files_str = "\n\n".join(
            f"### {fname}\n```\n{content[:3000]}\n```"   # cap per-file context
            for fname, content in source_files.items()
        ) or "N/A"

        system = SYSTEM_PROMPT.format(
            org_policy=_format_policy(org_policy),
            cve_details=cve_details,
        )
        user = REPO_CONTEXT_TEMPLATE.format(
            repo_id=repo_id,
            ecosystem=ecosystem,
            fix_action=fix_action,
            current_version=current_version,
            target_version=target_version,
            manifest_content=manifest_content[:5000],
            manifest_path=manifest_path or "(unknown — infer from content)",
            source_files=source_files_str,
        )

        model = _pick_model(fix_action)
        logger.debug("Calling %s for repo %s fix_action=%s", model, repo_id, fix_action)

        response = await self._client.messages.create(
            model=model,
            max_tokens=MAX_PLAN_TOKENS,
            temperature=0.1,
            system=system,
            tools=[SUBMIT_REPO_PLAN_TOOL],
            tool_choice={"type": "any"},   # force tool use
            messages=[{"role": "user", "content": user}],
        )

        # Extract the tool call input
        for block in response.content:
            if block.type == "tool_use" and block.name == "submit_repo_plan":
                plan = dict(block.input)
                plan["_model"] = model
                plan["_input_tokens"] = response.usage.input_tokens
                plan["_output_tokens"] = response.usage.output_tokens
                return plan

        raise ValueError(f"Claude did not call submit_repo_plan for {repo_id}")


def _format_policy(policy: dict) -> str:
    if not policy:
        return "Default policy: dep bumps allowed, source patches allowed, no business logic changes."
    lines = []
    for k, v in policy.items():
        lines.append(f"- {k}: {v}")
    return "\n".join(lines)


claude = ClaudeClient()
