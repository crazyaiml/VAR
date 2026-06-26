"""
JIRA client — creates/updates issues as campaign state progresses.
One JIRA issue per campaign. State transitions are mirrored as comments + status changes.

Issue type and transition names are resolved dynamically from the project at first use,
so this works across any JIRA project configuration without hardcoding.
"""
import logging

import httpx

from var_core.config import settings

logger = logging.getLogger(__name__)

# Preference order when picking an issue type for security vulnerabilities.
# The first name found in the project's actual issue types wins.
_ISSUE_TYPE_PREFERENCE = [
    "Security Bug",
    "Security",
    "Bug",
    "Defect",
    "Task",
]

# Semantic buckets → candidate transition names in preference order.
# At runtime we match against the project's actual available transitions.
_TRANSITION_CANDIDATES: dict[str, list[str]] = {
    "todo":        ["To Do", "Open", "Backlog", "New", "Reopen"],
    "in_progress": ["In Progress", "Start Progress", "Active", "Working"],
    "in_review":   ["In Review", "Needs Review", "Code Review", "Under Review", "Review"],
    "done":        ["Done", "Closed", "Resolved", "Complete", "Won't Fix", "Wont Fix"],
}

# campaign status → semantic bucket
_STATUS_BUCKET: dict[str, str] = {
    "DISCOVERED":     "todo",
    "ANALYZING":      "in_progress",
    "AWAITING_SCOPE": "in_review",
    "PLANNING":       "in_progress",
    "AWAITING_PLAN":  "in_review",
    "IN_PROGRESS":    "in_progress",
    "VALIDATING":     "in_progress",
    "BLOCKED":        "todo",
    "PR_OPEN":        "in_review",
    "STALLED":        "todo",
    "RESOLVED":       "done",
    "ABANDONED":      "done",
}


class JiraClient:
    def __init__(self) -> None:
        self._base = settings.jira_base_url.rstrip("/")
        self._auth = (settings.jira_user_email, settings.jira_api_token)
        self._project = settings.jira_project_key
        self._enabled = bool(self._base and settings.jira_api_token)
        self._issue_type: str | None = None   # resolved on first use

    def _headers(self) -> dict:
        return {"Content-Type": "application/json", "Accept": "application/json"}

    async def _resolve_issue_type(self, client: httpx.AsyncClient) -> str:
        """Fetch the project's issue types and return the best match for security bugs."""
        if self._issue_type:
            return self._issue_type

        resp = await client.get(
            f"{self._base}/rest/api/3/project/{self._project}",
            headers=self._headers(), timeout=10,
        )
        if resp.status_code != 200:
            logger.warning("Could not fetch JIRA project issue types (%s), defaulting to 'Bug'", resp.status_code)
            return "Bug"

        available = {
            it["name"]: it["name"]
            for it in resp.json().get("issueTypes", [])
            if not it.get("subtask", False)
        }

        for candidate in _ISSUE_TYPE_PREFERENCE:
            if candidate in available:
                self._issue_type = candidate
                logger.info("JIRA issue type resolved: '%s' for project %s", candidate, self._project)
                return candidate

        # Fall back to first non-subtask type in the project
        if available:
            first = next(iter(available))
            self._issue_type = first
            logger.warning("No preferred issue type found; using '%s'", first)
            return first

        return "Bug"

    async def create_issue(self, campaign_id: str, cve_id: str, cvss: float, summary: str) -> str | None:
        if not self._enabled:
            return None

        async with httpx.AsyncClient(auth=self._auth) as client:
            issue_type = await self._resolve_issue_type(client)
            body = {
                "fields": {
                    "project": {"key": self._project},
                    "summary": f"[VAR] {cve_id} — {summary[:80]}",
                    "description": {
                        "type": "doc", "version": 1,
                        "content": [{
                            "type": "paragraph",
                            "content": [{"type": "text", "text":
                                f"Campaign: {campaign_id}\nCVE: {cve_id}\nCVSS: {cvss}\n"
                                f"Automated remediation initiated by VAR."
                            }]
                        }]
                    },
                    "issuetype": {"name": issue_type},
                    "priority": {"name": _cvss_to_priority(cvss)},
                    "labels": ["var-auto", "security", cve_id.lower()],
                }
            }
            resp = await client.post(
                f"{self._base}/rest/api/3/issue",
                json=body, headers=self._headers(), timeout=10,
            )
            if resp.status_code not in (200, 201):
                logger.error("JIRA create failed: %s %s", resp.status_code, resp.text[:200])
                return None
            issue_key = resp.json().get("key")
            logger.info("Created JIRA issue %s (type=%s) for campaign %s", issue_key, issue_type, campaign_id)
            return issue_key

    async def add_comment(self, issue_key: str, text: str) -> None:
        if not self._enabled or not issue_key:
            return
        body = {
            "body": {
                "type": "doc", "version": 1,
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}],
            }
        }
        async with httpx.AsyncClient(auth=self._auth) as client:
            resp = await client.post(
                f"{self._base}/rest/api/3/issue/{issue_key}/comment",
                json=body, headers=self._headers(), timeout=10,
            )
            if resp.status_code not in (200, 201):
                logger.warning("JIRA comment failed on %s: %s", issue_key, resp.status_code)

    async def transition_issue(self, issue_key: str, campaign_status: str) -> None:
        if not self._enabled or not issue_key:
            return

        bucket = _STATUS_BUCKET.get(campaign_status)
        if not bucket:
            return
        candidates = _TRANSITION_CANDIDATES.get(bucket, [])

        async with httpx.AsyncClient(auth=self._auth) as client:
            r = await client.get(
                f"{self._base}/rest/api/3/issue/{issue_key}/transitions",
                headers=self._headers(), timeout=10,
            )
            if r.status_code != 200:
                return

            available = {t["name"].lower(): t["id"] for t in r.json().get("transitions", [])}
            transition_id = next(
                (available[c.lower()] for c in candidates if c.lower() in available),
                None,
            )
            if not transition_id:
                logger.debug(
                    "No matching JIRA transition for bucket '%s' on %s (available: %s)",
                    bucket, issue_key, list(available.keys()),
                )
                return

            resp = await client.post(
                f"{self._base}/rest/api/3/issue/{issue_key}/transitions",
                json={"transition": {"id": transition_id}},
                headers=self._headers(), timeout=10,
            )
            if resp.status_code not in (200, 204):
                logger.warning("JIRA transition failed: %s", resp.status_code)


def _cvss_to_priority(cvss: float) -> str:
    if cvss >= 9.0:
        return "Highest"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low"


jira = JiraClient()
