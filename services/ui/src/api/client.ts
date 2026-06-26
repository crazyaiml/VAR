const BASE = "/api/v1";

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const r = await fetch(BASE + path, {
    headers: { "Content-Type": "application/json", ...opts?.headers },
    ...opts,
  });
  if (!r.ok) {
    const text = await r.text().catch(() => r.statusText);
    throw new Error(`${r.status} ${text}`);
  }
  return r.json() as Promise<T>;
}

// ── campaigns ─────────────────────────────────────────────────────

export const api = {
  campaigns: {
    list: (params?: { status?: string; page?: number }) =>
      req<{ items: Campaign[]; page: number; total: number }>(
        `/campaigns?${new URLSearchParams(params as Record<string, string> ?? {})}`
      ),
    get: (id: string) => req<CampaignDetail>(`/campaigns/${id}`),
    create: (body: CreateCampaignBody) =>
      req<{ campaign_id: string }>("/campaigns", { method: "POST", body: JSON.stringify(body) }),
    approveScope: (id: string, body: { decision: string; excluded_repos?: string[]; actor: string; reason?: string }) =>
      req(`/campaigns/${id}/approve-scope`, { method: "POST", body: JSON.stringify(body) }),
    approvePlan: (id: string, body: { decision: string; actor: string; notes?: string }) =>
      req(`/campaigns/${id}/approve-plan`, { method: "POST", body: JSON.stringify(body) }),
    abandon: (id: string, body: { reason: string; actor: string }) =>
      req(`/campaigns/${id}/abandon`, { method: "POST", body: JSON.stringify(body) }),
    auditLog: (id: string) => req<{ events: AuditEvent[] }>(`/campaigns/${id}/audit-log`),
  },

  vulnerabilities: {
    list: (params?: { severity?: string; ecosystem?: string; search?: string; page?: number }) =>
      req<{ items: Vulnerability[]; page: number }>(
        `/vulnerabilities?${new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null)) as Record<string, string>
        )}`
      ),
    ingest: (body: IngestBody) =>
      req<IngestResult>("/vulnerabilities/ingest", { method: "POST", body: JSON.stringify(body) }),
  },

  scans: {
    create: (body: ScanRequest) =>
      req<ScanJob>("/scans", { method: "POST", body: JSON.stringify(body) }),
    get: (id: string) => req<ScanJob>(`/scans/${id}`),
    list: (page?: number) =>
      req<{ items: ScanJob[]; page: number }>(`/scans?page=${page ?? 1}`),
    fixAll: (id: string) =>
      req<FixAllJob>(`/scans/${id}/fix-all`, { method: "POST" }),
    getFixAll: (id: string) =>
      req<FixAllJob>(`/scans/${id}/fix-all`),
    repositories: () =>
      req<RepoSummary[]>("/scans/repositories/list"),
    deleteRepository: (repo_url: string) =>
      req<{ deleted: boolean; repo_url: string; campaigns_removed: number }>(
        `/scans/repositories?repo_url=${encodeURIComponent(repo_url)}`,
        { method: "DELETE" }
      ),
  },

  settings: {
    list: () => req<Record<string, { value: Record<string, string>; updated_at: string | null }>>("/settings"),
    get: (key: string) => req<{ key: string; value: Record<string, string> }>(`/settings/${key}`),
    update: (key: string, value: Record<string, string>) =>
      req(`/settings/${key}`, { method: "PUT", body: JSON.stringify({ value }) }),
    test: (key: string) => req<TestResult>(`/settings/${key}/test`, { method: "POST" }),
    uploadPem: (appId: string, pem: File) => {
      const fd = new FormData();
      fd.append("app_id", appId);
      fd.append("pem", pem);
      return fetch(`${BASE}/settings/github/upload-pem`, { method: "POST", body: fd }).then(r => r.json());
    },
  },
};

// ── types ─────────────────────────────────────────────────────────

export interface Campaign {
  campaign_id: string;
  cve_id: string;
  status: string;
  sla_tier: string;
  sla_deadline: string | null;
  cvss_score: number;
  org_scope: string;
  created_at: string;
  updated_at: string;
  title: string;
  severity: string;
}

export interface CampaignDetail extends Campaign {
  description: string;
  current_layer: number;
  affected_package: Record<string, string>;
  blast_radius: BlastRadius | null;
  plan: PlanSummary | null;
  patches: Patch[];
  timeline: AuditEvent[];
  jira_issue_key: string | null;
}

export interface BlastRadius {
  total_repos: number;
  merge_order: string[][];
  affected_repos: AffectedRepo[];
  flags: Record<string, unknown>;
}

export interface AffectedRepo {
  repo_id: string;
  hop_distance: number;
  fix_action: string;
  current_version: string;
  target_version: string;
  tier: string;
}

export interface PlanSummary {
  plan_id: string;
  summary: {
    total_repos: number;
    total_files_to_change: number;
    estimated_risk: string;
    confidence: number;
    requires_major_bump: boolean;
    requires_code_change: boolean;
  };
  repo_plans: RepoPlan[];
}

export interface RepoPlan {
  repo_id: string;
  layer: number;
  fix_strategy: string;
  rationale: string;
  risk_level: string;
  confidence: number;
  requires_human_review: boolean;
  changes: PlanChange[];
}

export interface PlanChange {
  type: string;
  file: string;
  description: string;
  from_value: string;
  to_value: string;
}

export interface Patch {
  id: string;
  repo_id: string;
  layer: number;
  status: string;
  branch: string;
  commit_sha: string;
  pr_id: string;
  pr_url: string;
  build_passed: boolean | null;
  scan_clean: boolean | null;
  files_changed: string[];
  patch_summary: string;
}

export interface AuditEvent {
  event: string;
  actor: string;
  ts: string;
  data: Record<string, unknown>;
}

export interface Vulnerability {
  cve_id: string;
  title: string;
  description: string;
  severity: string;
  cvss_score: number;
  package_name: string;
  ecosystem: string;
  fix_type: string;
  fixed_version: string | null;
  sources: string[];
  open_campaigns: string[];
}

export interface IngestBody {
  source: "trivy" | "snyk";
  raw_report: unknown;
  repo_hint?: string;
  submitted_by?: string;
  auto_campaign?: boolean;
}

export interface IngestResult {
  ingestion_id: string;
  source: string;
  parsed: number;
  upserted: number;
  deduplicated: number;
  campaigns_created: number;
  campaigns: { cve_id: string; campaign_id: string; status: string }[];
  skipped_low_severity: number;
}

export interface TestResult {
  ok: boolean;
  message: string;
  detail: Record<string, unknown>;
}

export interface ScanRequest {
  repo_url: string;
  branch: string;
  scanner: "trivy" | "snyk";
  submitted_by?: string;
}

export interface ScanCampaign {
  cve_id: string;
  campaign_id: string;
  status: string;
  is_new: boolean;
}

export interface ScanJob {
  scan_id: string;
  repo_url: string;
  branch: string;
  scanner: string;
  status: "queued" | "running" | "completed" | "failed";
  vulns_found: number;
  campaigns_created: number;
  campaigns: ScanCampaign[];
  error: string;
  submitted_by: string;
  created_at: string;
  updated_at: string;
}

export interface RepoSummary {
  repo_url: string;
  latest_scan_id: string;
  last_scanned: string;
  scanner: string;
  vulns_found: number;
  fix_all_status: "none" | "running" | "completed" | "failed";
  fix_all_result: FixAllJob["fix_all_result"];
  open_campaigns: number;
  campaigns_by_status: Record<string, number>;
}

export interface FixAllApplied {
  cve_id: string;
  file: string;
  pkg: string;
  version: string;
}

export interface FixAllSkipped {
  cve_id: string;
  reason: string;
}

export interface FixAllJob {
  scan_id: string;
  fix_all_status: "none" | "running" | "completed" | "failed";
  fix_all_result: {
    prs?: string[];
    applied?: FixAllApplied[];
    skipped?: FixAllSkipped[];
    branch?: string;
    message?: string;
    error?: string;
  } | null;
}

export interface CreateCampaignBody {
  cve_id: string;
  cvss_score: number;
  title?: string;
  description?: string;
  vulnerable_package: {
    ecosystem: string;
    name: string;
    vulnerable_range?: string;
    fixed_version?: string;
  };
  org_scope?: string;
}
