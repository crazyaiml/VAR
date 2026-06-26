"""
GitHub App authentication — issues short-lived installation tokens for repo access.

Flow:
  1. Sign a JWT with the App's RSA private key (valid 10 min, GitHub max)
  2. GET /app/installations to find the installation ID for our org
  3. POST /app/installations/{id}/access_tokens → 1-hour token
  4. Return authenticated clone URL: https://x-access-token:{token}@github.com/org/repo.git

Token is cached in-process for 50 minutes (safe margin before 60-min expiry).
"""
import time
import logging
from pathlib import Path
from typing import NamedTuple

import httpx

from var_core.config import settings

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"

# Cache: (token, expires_at_unix)
_token_cache: tuple[str, float] | None = None


class InstallationToken(NamedTuple):
    token: str
    expires_at: float   # unix timestamp


async def get_installation_token() -> InstallationToken:
    """Return a cached or fresh GitHub App installation token."""
    global _token_cache
    now = time.time()

    if _token_cache and _token_cache[1] > now + 120:   # 2-min buffer
        return InstallationToken(*_token_cache)

    jwt = _make_app_jwt()
    installation_id = await _get_installation_id(jwt)
    token, expires_at = await _create_access_token(jwt, installation_id)

    _token_cache = (token, expires_at)
    logger.debug("Refreshed GitHub App installation token (expires in %.0fs)", expires_at - now)
    return InstallationToken(token, expires_at)


async def authed_clone_url(repo_id: str, scm: str = "github") -> str:
    """
    Return an authenticated HTTPS clone URL for the given repo_id (org/name).
    repo_id must be in 'owner/repo' format.
    """
    if scm != "github":
        raise NotImplementedError(f"SCM '{scm}' auth not implemented yet")

    if not settings.github_app_id or not settings.github_app_private_key_path:
        # No App credentials configured — return unauthenticated URL (works for public repos)
        logger.warning("GITHUB_APP_ID not set — using unauthenticated clone URL for %s", repo_id)
        return f"https://github.com/{repo_id}.git"

    token_info = await get_installation_token()
    return f"https://x-access-token:{token_info.token}@github.com/{repo_id}.git"


# ── Internal helpers ─────────────────────────────────────────────

def _make_app_jwt() -> str:
    """Create a signed JWT for GitHub App authentication (RS256, 10-minute expiry)."""
    try:
        import jwt as pyjwt
    except ImportError:
        raise RuntimeError("PyJWT is required: pip install PyJWT cryptography")

    key_path = Path(settings.github_app_private_key_path)
    if not key_path.exists():
        raise FileNotFoundError(f"GitHub App private key not found: {key_path}")

    private_key = key_path.read_text()
    now = int(time.time())
    payload = {
        "iat": now - 60,      # issued 60s ago (clock skew tolerance)
        "exp": now + 540,     # expires in 9 minutes (GitHub max is 10)
        "iss": settings.github_app_id,
    }
    return pyjwt.encode(payload, private_key, algorithm="RS256")


async def _get_installation_id(app_jwt: str) -> int:
    """
    Find the installation ID for the configured account (org or personal).
    GitHub has separate endpoints for orgs vs users — we try both, then fall
    back to listing all installations and matching by login.
    """
    account = settings.org_scm_namespace
    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15) as client:
        # Try org endpoint first
        resp = await client.get(f"{GITHUB_API}/orgs/{account}/installation", headers=headers)
        if resp.status_code == 200:
            return resp.json()["id"]

        # Try personal account endpoint
        resp = await client.get(f"{GITHUB_API}/users/{account}/installation", headers=headers)
        if resp.status_code == 200:
            return resp.json()["id"]

        # Final fallback: list all installations and match by login
        resp2 = await client.get(f"{GITHUB_API}/app/installations", headers=headers)
        resp2.raise_for_status()
        for inst in resp2.json():
            if inst.get("account", {}).get("login", "").lower() == account.lower():
                return inst["id"]

    raise RuntimeError(
        f"GitHub App not installed on account '{account}'. "
        f"Go to: https://github.com/apps/<your-app-name>/installations/new"
    )


async def _create_access_token(app_jwt: str, installation_id: int) -> tuple[str, float]:
    """Exchange app JWT for a short-lived installation access token."""
    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(
            f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()

    token = data["token"]
    # Parse ISO timestamp → unix: "2024-01-01T12:00:00Z"
    from datetime import datetime, timezone
    expires_dt = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00"))
    expires_at = expires_dt.timestamp()
    return token, expires_at
