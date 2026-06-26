"""
Integration settings API.
Stores SCM (GitHub/Bitbucket) and scanner (Trivy/Snyk) config in the DB.
Sensitive values (tokens, PEM content) are stored as-is for dev; swap for Vault refs in prod.
"""
import logging
from datetime import datetime

import httpx
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from var_core.db.session import get_db
from var_core.db.models import IntegrationSettingsModel
from var_core.config import settings as app_settings

logger = logging.getLogger(__name__)
router = APIRouter()

VALID_KEYS = {"github", "bitbucket", "snyk", "trivy"}


# ── models ────────────────────────────────────────────────────────

class SettingsUpsert(BaseModel):
    value: dict


class TestResult(BaseModel):
    ok: bool
    message: str
    detail: dict = {}


# ── helpers ───────────────────────────────────────────────────────

async def _get_setting(key: str, db: AsyncSession) -> dict:
    row = await db.get(IntegrationSettingsModel, key)
    return row.value if row else {}


async def _upsert_setting(key: str, value: dict, db: AsyncSession) -> dict:
    row = await db.get(IntegrationSettingsModel, key)
    if row:
        row.value = value
        row.updated_at = datetime.utcnow()
    else:
        db.add(IntegrationSettingsModel(key=key, value=value, updated_at=datetime.utcnow()))
    await db.commit()
    return value


# ── CRUD ──────────────────────────────────────────────────────────

@router.get("/{key}")
async def get_setting(key: str, db: AsyncSession = Depends(get_db)):
    if key not in VALID_KEYS:
        raise HTTPException(400, f"Unknown integration key '{key}'")
    value = await _get_setting(key, db)
    # Mask sensitive fields before returning
    return {"key": key, "value": _mask(key, value)}


@router.get("")
async def list_settings(db: AsyncSession = Depends(get_db)):
    rows = await db.execute(select(IntegrationSettingsModel))
    out = {}
    for row in rows.scalars().all():
        out[row.key] = {"value": _mask(row.key, row.value), "updated_at": row.updated_at}
    # Fill defaults for unconfigured integrations
    for key in VALID_KEYS:
        if key not in out:
            out[key] = {"value": {}, "updated_at": None}
    return out


@router.put("/{key}")
async def upsert_setting(key: str, body: SettingsUpsert, db: AsyncSession = Depends(get_db)):
    if key not in VALID_KEYS:
        raise HTTPException(400, f"Unknown key '{key}'")
    # Preserve existing sensitive values if placeholder sent
    existing = await _get_setting(key, db)
    merged = {**existing, **body.value}
    for field in _sensitive_fields(key):
        if merged.get(field) in ("", "***", None) and existing.get(field):
            merged[field] = existing[field]  # keep existing secret
    value = await _upsert_setting(key, merged, db)
    return {"key": key, "value": _mask(key, value)}


@router.post("/github/upload-pem")
async def upload_github_pem(
    pem: UploadFile = File(...),
    app_id: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    """Accept a PEM file upload for the GitHub App private key."""
    content = (await pem.read()).decode("utf-8")
    if "BEGIN" not in content:
        raise HTTPException(422, "File does not look like a PEM key")
    existing = await _get_setting("github", db)
    merged = {**existing, "app_id": app_id, "pem_content": content, "auth_type": "github_app"}
    await _upsert_setting("github", merged, db)
    return {"ok": True, "app_id": app_id, "pem_size": len(content)}


# ── connectivity tests ─────────────────────────────────────────────

@router.post("/{key}/test", response_model=TestResult)
async def test_connection(key: str, db: AsyncSession = Depends(get_db)):
    if key not in VALID_KEYS:
        raise HTTPException(400, f"Unknown key '{key}'")
    cfg = await _get_setting(key, db)
    try:
        if key == "github":
            return await _test_github(cfg)
        if key == "bitbucket":
            return await _test_bitbucket(cfg)
        if key == "snyk":
            return await _test_snyk(cfg)
        if key == "trivy":
            return await _test_trivy(cfg)
    except Exception as e:
        return TestResult(ok=False, message=str(e))


async def _test_github(cfg: dict) -> TestResult:
    app_id = cfg.get("app_id") or app_settings.github_app_id
    pem = cfg.get("pem_content") or ""

    # Try reading key from filesystem path if no pem_content stored
    if not pem:
        try:
            with open(app_settings.github_app_private_key_path) as f:
                pem = f.read()
        except FileNotFoundError:
            pass

    if not app_id:
        return TestResult(ok=False, message="GitHub App ID not configured")
    if not pem:
        return TestResult(ok=False, message="GitHub App private key not configured")

    # Generate JWT and call /app to verify
    try:
        import jwt, time
        now = int(time.time())
        payload = {"iat": now - 60, "exp": now + 300, "iss": str(app_id)}
        token = jwt.encode(payload, pem, algorithm="RS256")
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(
                "https://api.github.com/app",
                headers={"Authorization": f"Bearer {token}",
                         "Accept": "application/vnd.github+json"},
            )
        if r.status_code == 200:
            data = r.json()
            return TestResult(ok=True, message=f"Connected as GitHub App '{data.get('name')}'",
                              detail={"app_id": app_id, "slug": data.get("slug")})
        return TestResult(ok=False, message=f"GitHub API returned {r.status_code}", detail=r.json())
    except Exception as e:
        return TestResult(ok=False, message=str(e))


async def _test_bitbucket(cfg: dict) -> TestResult:
    username = cfg.get("username", "")
    password = cfg.get("app_password", "")
    if not username or not password:
        return TestResult(ok=False, message="Username and App Password required")
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get("https://api.bitbucket.org/2.0/user", auth=(username, password))
    if r.status_code == 200:
        data = r.json()
        return TestResult(ok=True, message=f"Connected as {data.get('display_name', username)}",
                          detail={"account_id": data.get("account_id")})
    return TestResult(ok=False, message=f"Bitbucket returned {r.status_code}")


async def _test_snyk(cfg: dict) -> TestResult:
    token = cfg.get("api_token", "")
    if not token:
        return TestResult(ok=False, message="Snyk API token not configured")
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get("https://api.snyk.io/v1/user/me",
                             headers={"Authorization": f"token {token}"})
    if r.status_code == 200:
        data = r.json()
        return TestResult(ok=True, message=f"Connected as {data.get('username', 'unknown')}",
                          detail={"org_count": len(data.get("orgs", []))})
    return TestResult(ok=False, message=f"Snyk returned {r.status_code}")


async def _test_trivy(cfg: dict) -> TestResult:
    import shutil, subprocess
    # Trivy runs as CLI inside the validator container; test from host if available
    if shutil.which("trivy"):
        result = subprocess.run(["trivy", "--version"], capture_output=True, text=True)
        return TestResult(ok=True, message=result.stdout.strip().split("\n")[0],
                          detail={"host": True})
    return TestResult(ok=True,
                      message="Trivy runs inside the validator container (not available on host)",
                      detail={"container": "var-validator-1"})


# ── masking ───────────────────────────────────────────────────────

def _sensitive_fields(key: str) -> list[str]:
    return {
        "github":    ["pem_content"],
        "bitbucket": ["app_password"],
        "snyk":      ["api_token"],
        "trivy":     [],
    }.get(key, [])


def _mask(key: str, value: dict) -> dict:
    out = dict(value)
    for field in _sensitive_fields(key):
        if out.get(field):
            out[field] = "***"
    return out
