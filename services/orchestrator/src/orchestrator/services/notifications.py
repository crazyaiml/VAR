"""
Notification dispatcher — called from the campaign state machine on every transition.
Dispatches to JIRA, Syslog/CEF, and optionally Slack in parallel.

HIL approval gates get dedicated rich Slack messages with action commands;
all other transitions get a simple status ping.
"""
import asyncio
import logging

import httpx

from var_core.config import settings
from var_core.db.models import CampaignModel, JiraIssueModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from orchestrator.services.jira_client import jira
from orchestrator.services.syslog_client import syslog

logger = logging.getLogger(__name__)

_HUMAN_READABLE: dict[str, str] = {
    "DISCOVERED":     "Vulnerability discovered, blast radius analysis starting.",
    "ANALYZING":      "Analyzing dependency blast radius across org repositories.",
    "AWAITING_SCOPE": "Blast radius complete. Awaiting security team scope approval.",
    "PLANNING":       "Scope approved. Claude is generating the remediation plan.",
    "AWAITING_PLAN":  "Remediation plan ready. Awaiting engineering approval.",
    "IN_PROGRESS":    "Automated fix in progress.",
    "VALIDATING":     "Patches applied. Running build + security scan validation.",
    "BLOCKED":        "Remediation blocked — human intervention required.",
    "PR_OPEN":        "Pull requests open for review.",
    "STALLED":        "Remediation stalled — SLA at risk.",
    "RESOLVED":       "All PRs merged. Vulnerability fully remediated.",
    "ABANDONED":      "Campaign abandoned.",
}


# ── campaign-lifecycle hooks ──────────────────────────────────────


async def on_campaign_created(
    campaign: CampaignModel,
    db: AsyncSession,
) -> None:
    """Create JIRA issue and log to syslog. Called once at campaign creation."""
    cve_id = campaign.cve_id
    summary = f"Remediate {cve_id} (CVSS {campaign.cvss_score:.1f})"

    issue_key = await jira.create_issue(
        campaign_id=campaign.id,
        cve_id=cve_id,
        cvss=campaign.cvss_score,
        summary=summary,
    )
    if issue_key:
        db.add(JiraIssueModel(
            id=f"jira-{campaign.id}",
            campaign_id=campaign.id,
            issue_key=issue_key,
            created_at=__import__("datetime").datetime.utcnow(),
        ))
        await db.commit()

    await syslog.emit(
        campaign_id=campaign.id,
        event="DISCOVERED",
        actor="system",
        cve_id=cve_id,
    )


async def on_transition(
    *,
    campaign_id: str,
    new_status: str,
    actor: str,
    cve_id: str,
    cvss_score: float,
    db: AsyncSession,
    extra: dict | None = None,
) -> None:
    """Dispatch JIRA + syslog + Slack on every state transition."""
    comment_text = _HUMAN_READABLE.get(new_status, new_status)
    if actor != "system":
        comment_text = f"{comment_text} (approved by {actor})"

    result = await db.execute(
        select(JiraIssueModel).where(JiraIssueModel.campaign_id == campaign_id)
    )
    jira_row = result.scalar_one_or_none()
    issue_key = jira_row.issue_key if jira_row else None

    # Fire in parallel — failures in any channel must not block the state machine
    await asyncio.gather(
        _jira_update(issue_key, new_status, comment_text),
        syslog.emit(
            campaign_id=campaign_id,
            event=new_status,
            actor=actor,
            cve_id=cve_id,
            extra=extra,
        ),
        _slack_status_ping(campaign_id, cve_id, new_status, comment_text, cvss_score),
        return_exceptions=True,
    )


# ── HIL approval notifications ────────────────────────────────────


async def dispatch_scope_approval_request(
    campaign_id: str,
    cve_id: str,
    cvss: float,
    brr: dict,
) -> None:
    """
    Rich HIL notification sent when a campaign enters AWAITING_SCOPE.
    Summarises the blast radius and tells the security team exactly how to approve.
    """
    api_base = settings.var_public_api_url.rstrip("/")
    affected = brr.get("affected_repos", [])
    flags = brr.get("flags", {})
    total = flags.get("total_affected_repos", len(affected))
    vuln_pkg = brr.get("vulnerable_package", "unknown")
    fixed_v = brr.get("fixed_version", "?")

    repo_lines = "\n".join(
        f"• `{r['repo_id']}` — layer {r.get('hop_distance', '?')}, "
        f"{r.get('fix_action', 'bump_dep')}"
        for r in affected[:10]
    )
    if len(affected) > 10:
        repo_lines += f"\n• _…and {len(affected) - 10} more_"

    flag_warnings = []
    if flags.get("has_cycles"):
        flag_warnings.append(":warning: Dependency cycles detected")
    if flags.get("has_breaking_consumers"):
        flag_warnings.append(":warning: Breaking API consumers found")
    if flags.get("has_major_bumps"):
        flag_warnings.append(":warning: Major version bump required")
    flags_text = "\n".join(flag_warnings) if flag_warnings else ":white_check_mark: No risk flags"

    approve_cmd = (
        f"curl -s -X POST {api_base}/api/v1/campaigns/{campaign_id}/approve-scope \\\n"
        f'  -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"decision":"approved","excluded_repos":[],"actor":"<your-name>"}}\''
    )

    blocks = [
        {"type": "header", "text": {"type": "plain_text",
         "text": f"\U0001f440 Scope Approval Required — {cve_id}"}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*CVE*\n{cve_id}"},
            {"type": "mrkdwn", "text": f"*CVSS*\n{cvss:.1f}"},
            {"type": "mrkdwn", "text": f"*Vulnerable package*\n`{vuln_pkg}`"},
            {"type": "mrkdwn", "text": f"*Fixed version*\n`{fixed_v}`"},
            {"type": "mrkdwn", "text": f"*Affected repos*\n{total}"},
            {"type": "mrkdwn", "text": f"*Effort*\n{flags.get('estimated_total_effort', '?')}"},
        ]},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Risk flags*\n{flags_text}"}},
        {"type": "section", "text": {"type": "mrkdwn",
         "text": f"*Affected repositories*\n{repo_lines or '_None_'}"}},
        {"type": "divider"},
        {"type": "section", "text": {"type": "mrkdwn",
         "text": "→ *To approve scope, run:*\n```" + approve_cmd + "```"}},
        {"type": "context", "elements": [
            {"type": "mrkdwn",
             "text": (
                 f"Campaign `{campaign_id}` | "
                 f"Add repo IDs to `excluded_repos` to exclude them from remediation"
             )},
        ]},
    ]

    await _post_slack_blocks(blocks, campaign_id)
    logger.info(
        "Scope approval notification dispatched for campaign %s (%d repos)",
        campaign_id, total,
    )


async def dispatch_plan_approval_request(
    campaign_id: str,
    cve_id: str,
    cvss: float,
    plan: dict,
) -> None:
    """
    Rich HIL notification sent when a campaign enters AWAITING_PLAN.
    Summarises the remediation plan and tells engineering exactly how to approve or reject.
    """
    api_base = settings.var_public_api_url.rstrip("/")
    summary = plan.get("summary", {})
    repo_plans = plan.get("repo_plans", [])

    risk_emoji = {
        "high": "\U0001f534",
        "medium": "\U0001f7e1",
        "low": "\U0001f7e2",
    }.get(summary.get("estimated_risk", "low"), "⚪")
    confidence_pct = int(summary.get("confidence", 0) * 100)

    repo_lines = []
    for rp in repo_plans[:10]:
        changes = rp.get("changes", [])
        change_desc = "; ".join(
            f"`{c.get('file', '?')}` {c.get('from_value', '')} → {c.get('to_value', '')}"
            for c in changes[:3]
        )
        policy_flags = rp.get("policy_checks", {}).get("flags", [])
        flag_str = f" ⚠️ `{'`, `'.join(policy_flags)}`" if policy_flags else ""
        review_str = " \U0001f440 _needs human review_" if rp.get("requires_human_review") else ""
        repo_lines.append(
            f"• *{rp['repo_id']}* — {rp.get('fix_strategy', '?')} "
            f"({rp.get('risk_level', '?')} risk, {int(rp.get('confidence', 0) * 100)}% confidence)"
            f"{flag_str}{review_str}\n  {change_desc}"
        )
    if len(repo_plans) > 10:
        repo_lines.append(f"• _…and {len(repo_plans) - 10} more_")

    extras = []
    if summary.get("requires_major_bump"):
        extras.append("⚠️ Major version bump required")
    if summary.get("requires_code_change"):
        extras.append("⚠️ Source code changes (not just dep bump)")
    extras_text = "\n".join(extras) if extras else "✅ Automated dep bump only — no source changes"

    approve_cmd = (
        f"curl -s -X POST {api_base}/api/v1/campaigns/{campaign_id}/approve-plan \\\n"
        f'  -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"decision":"approved","actor":"<your-name>"}}\''
    )
    reject_cmd = (
        f"curl -s -X POST {api_base}/api/v1/campaigns/{campaign_id}/approve-plan \\\n"
        f'  -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"decision":"rejected","notes":"<reason>","actor":"<your-name>"}}\''
    )

    blocks = [
        {"type": "header", "text": {"type": "plain_text",
         "text": f"\U0001f4cb Plan Approval Required — {cve_id}"}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*CVE*\n{cve_id}"},
            {"type": "mrkdwn", "text": f"*CVSS*\n{cvss:.1f}"},
            {"type": "mrkdwn", "text": f"*Repos*\n{summary.get('total_repos', '?')}"},
            {"type": "mrkdwn", "text": f"*Files to change*\n{summary.get('total_files_to_change', '?')}"},
            {"type": "mrkdwn", "text": f"*Risk*\n{risk_emoji} {summary.get('estimated_risk', '?')}"},
            {"type": "mrkdwn", "text": f"*Confidence*\n{confidence_pct}%"},
        ]},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Plan notes*\n{extras_text}"}},
        {"type": "section", "text": {"type": "mrkdwn",
         "text": "*Proposed changes*\n" + ("\n".join(repo_lines) or "_None_")}},
        {"type": "divider"},
        {"type": "section", "text": {"type": "mrkdwn",
         "text": "✅ *To approve:*\n```" + approve_cmd + "```"}},
        {"type": "section", "text": {"type": "mrkdwn",
         "text": "❌ *To reject / replan:*\n```" + reject_cmd + "```"}},
        {"type": "context", "elements": [
            {"type": "mrkdwn",
             "text": f"Campaign `{campaign_id}` | Plan `{plan.get('id', '?')}`"},
        ]},
    ]

    await _post_slack_blocks(blocks, campaign_id)
    logger.info("Plan approval notification dispatched for campaign %s", campaign_id)


# ── shared Slack helpers ──────────────────────────────────────────


async def _post_slack_blocks(blocks: list, campaign_id: str) -> None:
    webhook = settings.slack_webhook_url
    if not webhook:
        logger.debug(
            "Slack webhook not configured — skipping approval notification for %s", campaign_id
        )
        return
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(webhook, json={"blocks": blocks})
            if resp.status_code != 200:
                logger.warning(
                    "Slack returned %s for campaign %s: %s",
                    resp.status_code, campaign_id, resp.text[:100],
                )
    except Exception:
        logger.warning("Slack approval notification failed for campaign %s", campaign_id)


async def _jira_update(issue_key: str | None, new_status: str, comment_text: str) -> None:
    if not issue_key:
        return
    await asyncio.gather(
        jira.add_comment(issue_key, comment_text),
        jira.transition_issue(issue_key, new_status),
        return_exceptions=True,
    )


async def _slack_status_ping(
    campaign_id: str, cve_id: str, status: str, text: str, cvss: float
) -> None:
    """Simple status update ping. Skipped for HIL gates that get their own rich messages."""
    webhook = settings.slack_webhook_url
    if not webhook:
        return

    # HIL approval gates have dedicated rich messages via dispatch_*_approval_request;
    # suppress the generic ping to avoid duplicate noise.
    if status in ("AWAITING_SCOPE", "AWAITING_PLAN"):
        return

    emoji = {
        "RESOLVED": "✅",
        "BLOCKED":  "⚠️",
        "STALLED":  "\U0001f198",
        "ABANDONED": "❌",
        "PR_OPEN":  "\U0001f4e4",
    }.get(status, "\U0001f916")

    payload = {
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn",
             "text": f"{emoji} *VAR | {cve_id}* (CVSS {cvss:.1f})\n{text}"}},
            {"type": "context", "elements": [
                {"type": "mrkdwn", "text": f"Campaign `{campaign_id[:16]}…` → `{status}`"}
            ]},
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(webhook, json=payload)
    except Exception:
        logger.warning("Slack notification failed for campaign %s", campaign_id)
