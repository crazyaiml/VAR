"""
Prompt templates and tool schemas for the Remediation Planner.
Uses Claude tool use to enforce structured JSON output — no free-form text plans.
"""

SYSTEM_PROMPT = """You are a senior security engineer and software architect working inside
an automated vulnerability remediation system (VAR) for an enterprise bank.

Your task is to produce a precise, actionable remediation plan for a specific CVE
in a specific repository. The plan must:
- Specify exactly which files to change and how
- Prefer the least invasive fix (dep bump > config change > source patch)
- Never modify business logic, only security-relevant code
- Stay within the version constraints already in the manifest
- Follow the org coding standards provided

You MUST call the `submit_repo_plan` tool to return your plan.
Do not produce any free-form text response — only tool calls.

Org Policy:
{org_policy}

CVE Details:
{cve_details}
"""

REPO_CONTEXT_TEMPLATE = """
Repository: {repo_id}
Ecosystem: {ecosystem}
Fix action required: {fix_action}
Current dep version: {current_version}
Target dep version: {target_version}
Manifest file path (use this exact path in your changes): {manifest_path}

Relevant manifest file content:
```
{manifest_content}
```

IMPORTANT: The "file" field in each change MUST be the exact path shown above ("{manifest_path}").
Do not invent a different file path.

Relevant source files (if source patch needed):
{source_files}
"""

# ── Tool schema for structured plan output ────────────────────────

SUBMIT_REPO_PLAN_TOOL = {
    "name": "submit_repo_plan",
    "description": "Submit the remediation plan for this repository. Call exactly once.",
    "input_schema": {
        "type": "object",
        "required": ["fix_strategy", "rationale", "risk_level", "confidence", "changes", "test_strategy"],
        "properties": {
            "fix_strategy": {
                "type": "string",
                "enum": ["bump_dep", "patch_source", "bump_dep+patch_source", "config"],
                "description": "Primary fix approach"
            },
            "rationale": {
                "type": "string",
                "description": "1-2 sentences explaining why this fix addresses the CVE"
            },
            "estimated_effort": {
                "type": "string",
                "enum": ["low", "medium", "high"],
                "description": "Engineering effort to apply and review"
            },
            "risk_level": {
                "type": "string",
                "enum": ["low", "medium", "high"],
                "description": "Risk of the fix introducing regressions"
            },
            "confidence": {
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0,
                "description": "Your confidence this plan fully resolves the CVE"
            },
            "requires_human_review": {
                "type": "boolean",
                "description": "True if this plan has unusual complexity warranting extra reviewer attention"
            },
            "changes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["type", "file", "description"],
                    "properties": {
                        "type": {
                            "type": "string",
                            "enum": ["dep_bump", "source_patch", "config", "dockerfile"]
                        },
                        "file": {"type": "string"},
                        "description": {"type": "string"},
                        "from_value": {"type": "string"},
                        "to_value": {"type": "string"},
                        "diff_preview": {
                            "type": "string",
                            "description": "Unified diff snippet (optional, for source patches)"
                        },
                        "automated": {"type": "boolean", "default": True}
                    }
                }
            },
            "test_strategy": {
                "type": "object",
                "properties": {
                    "run_unit_tests": {"type": "boolean"},
                    "run_integration_tests": {"type": "boolean"},
                    "run_security_scan": {"type": "boolean"},
                    "specific_test_targets": {
                        "type": "array", "items": {"type": "string"}
                    },
                    "expected_scan_result": {"type": "string"}
                }
            },
            "policy_flags": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Any policy concerns (e.g. major bump, large diff, uncertain fix)"
            }
        }
    }
}
