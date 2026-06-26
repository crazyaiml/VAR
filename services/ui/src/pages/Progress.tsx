import { Link } from "react-router-dom";
import { api, type Campaign, type RepoSummary } from "../api/client";
import { StatusBadge, SeverityBadge } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";

const STATUS_ORDER = [
  "IN_PROGRESS", "VALIDATING", "PLANNING", "ANALYZING",
  "AWAITING_SCOPE", "AWAITING_PLAN", "BLOCKED",
  "PR_OPEN", "RESOLVED", "ABANDONED",
];

function sortStatus(a: Campaign, b: Campaign) {
  return STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status);
}

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 2) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// ── Per-repo section ──────────────────────────────────────────────

function RepoSection({ repo, campaigns }: { repo: RepoSummary; campaigns: Campaign[] }) {
  const sorted = [...campaigns].sort(sortStatus);
  const prs = repo.fix_all_result?.prs ?? [];
  const fixStatus = repo.fix_all_status;

  const openCount   = campaigns.filter(c => !["RESOLVED", "ABANDONED"].includes(c.status)).length;
  const resolvedCount = campaigns.filter(c => c.status === "RESOLVED").length;

  return (
    <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
      {/* Repo header */}
      <div className="flex items-center justify-between px-5 py-4 border-b border-gray-100 bg-gray-50/60">
        <div>
          <span className="font-semibold text-gray-800 font-mono">
            {repo.repo_url.replace("github.com/", "")}
          </span>
          <span className="ml-3 text-xs text-gray-400">
            {openCount} open · {resolvedCount} resolved
          </span>
        </div>
        <div className="flex items-center gap-3">
          {fixStatus === "running" && (
            <span className="flex items-center gap-1.5 text-xs text-indigo-600">
              <div className="w-3 h-3 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
              Fix-all running…
            </span>
          )}
          {fixStatus === "completed" && prs.length > 0 && (
            <a href={prs[0]} target="_blank" rel="noopener noreferrer"
              className="flex items-center gap-1.5 text-xs text-green-700 hover:underline">
              <span className="w-2 h-2 bg-green-500 rounded-full" />
              PR Opened
            </a>
          )}
          {fixStatus === "completed" && prs.length === 0 && (
            <span className="text-xs text-gray-500">Fix-all complete (no PR)</span>
          )}
          {fixStatus === "failed" && (
            <span className="text-xs text-red-600">Fix-all failed</span>
          )}
          <Link to={`/issues?repo=${encodeURIComponent(repo.repo_url)}`}
            className="text-xs text-indigo-600 hover:underline">
            View issues →
          </Link>
        </div>
      </div>

      {/* Campaign rows */}
      {sorted.length === 0 ? (
        <p className="text-sm text-gray-400 text-center py-6">No campaigns for this repo</p>
      ) : (
        <table className="w-full text-sm">
          <tbody className="divide-y divide-gray-50">
            {sorted.map(c => (
              <CampaignRow key={c.campaign_id} campaign={c} />
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function CampaignRow({ campaign: c }: { campaign: Campaign }) {
  const needsAction = ["AWAITING_SCOPE", "AWAITING_PLAN", "BLOCKED"].includes(c.status);
  const active      = ["ANALYZING", "PLANNING", "IN_PROGRESS", "VALIDATING"].includes(c.status);

  return (
    <tr className={`hover:bg-gray-50/80 transition-colors ${needsAction ? "bg-amber-50/30" : ""}`}>
      <td className="pl-5 pr-3 py-3 w-8">
        {active && <div className="w-2 h-2 bg-indigo-400 rounded-full animate-pulse" />}
        {needsAction && <div className="w-2 h-2 bg-amber-400 rounded-full animate-pulse" />}
        {c.status === "RESOLVED" && <div className="w-2 h-2 bg-green-400 rounded-full" />}
        {c.status === "PR_OPEN" && <div className="w-2 h-2 bg-purple-400 rounded-full" />}
      </td>
      <td className="px-3 py-3">
        <Link to={`/campaigns/${c.campaign_id}`} className="group">
          <span className="font-mono text-xs text-indigo-600 group-hover:underline">{c.cve_id}</span>
        </Link>
      </td>
      <td className="px-3 py-3">
        <Link to={`/campaigns/${c.campaign_id}`}
          className="text-xs text-gray-700 hover:text-indigo-600 truncate max-w-xs block">
          {c.title}
        </Link>
      </td>
      <td className="px-3 py-3"><SeverityBadge severity={c.severity} /></td>
      <td className="px-3 py-3">
        <div className="flex items-center gap-1.5">
          <StatusBadge status={c.status} />
        </div>
      </td>
      <td className="px-3 py-3 pr-5 text-xs text-gray-400 text-right">
        {timeAgo(c.updated_at)}
      </td>
    </tr>
  );
}

// ── Main page ─────────────────────────────────────────────────────

export function Progress() {
  const { data: campaigns, loading: cLoading, error: cErr } =
    usePolling(() => api.campaigns.list({ page: 1 }), 5000, []);
  const { data: repos, loading: rLoading } =
    usePolling(() => api.scans.repositories(), 10000, []);

  const allCampaigns: Campaign[] = campaigns?.items ?? [];
  const allRepos: RepoSummary[]  = repos ?? [];

  // Group campaigns by repo name (org_scope matches repo slug)
  const byRepo = new Map<string, Campaign[]>();
  for (const c of allCampaigns) {
    const key = c.org_scope || "unknown";
    if (!byRepo.has(key)) byRepo.set(key, []);
    byRepo.get(key)!.push(c);
  }

  // Match repos to their campaigns
  const sections: Array<{ repo: RepoSummary; campaigns: Campaign[] }> = [];
  for (const repo of allRepos) {
    const slug = repo.repo_url.split("/").pop() ?? "";
    // Find campaigns whose org_scope contains the repo slug
    let repoKey = "";
    for (const k of byRepo.keys()) {
      if (k.toLowerCase().includes(slug.toLowerCase())) { repoKey = k; break; }
    }
    sections.push({ repo, campaigns: repoKey ? (byRepo.get(repoKey) ?? []) : [] });
  }

  // If there are campaigns for repos not in our repo list, show them at the end
  const accountedKeys = new Set(sections.flatMap(s => s.campaigns.map(c => c.org_scope)));
  for (const [key, camps] of byRepo.entries()) {
    if (!accountedKeys.has(key)) {
      sections.push({
        repo: {
          repo_url: key,
          latest_scan_id: "",
          last_scanned: "",
          scanner: "",
          vulns_found: 0,
          fix_all_status: "none",
          fix_all_result: null,
          open_campaigns: camps.filter(c => !["RESOLVED", "ABANDONED"].includes(c.status)).length,
          campaigns_by_status: {},
        },
        campaigns: camps,
      });
    }
  }

  const loading = cLoading || rLoading;
  const error   = cErr;

  // Summary counts
  const total    = allCampaigns.length;
  const active   = allCampaigns.filter(c => ["ANALYZING","PLANNING","IN_PROGRESS","VALIDATING"].includes(c.status)).length;
  const prOpen   = allCampaigns.filter(c => c.status === "PR_OPEN").length;
  const resolved = allCampaigns.filter(c => c.status === "RESOLVED").length;

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Progress</h1>
        <p className="text-sm text-gray-500 mt-1">
          Campaign and fix-all status across all repositories.
        </p>
      </div>

      {/* Summary bar */}
      {total > 0 && (
        <div className="grid grid-cols-4 gap-4">
          {[
            ["Campaigns", total, "text-gray-800"],
            ["Active", active, "text-indigo-600"],
            ["PR Open", prOpen, "text-purple-600"],
            ["Resolved", resolved, "text-green-600"],
          ].map(([label, val, cls]) => (
            <div key={String(label)} className="bg-white rounded-xl border border-gray-200 p-4 text-center">
              <div className={`text-3xl font-bold ${cls}`}>{val}</div>
              <div className="text-xs text-gray-500 uppercase tracking-wide mt-1">{label}</div>
            </div>
          ))}
        </div>
      )}

      {loading && <p className="text-sm text-gray-400 py-8 text-center">Loading…</p>}
      {error   && <p className="text-sm text-red-500 py-4">{error}</p>}

      {!loading && sections.length === 0 && (
        <div className="text-center py-20 bg-white rounded-xl border border-gray-200 text-gray-400">
          <div className="text-5xl mb-4">📊</div>
          <p className="text-base font-medium text-gray-500">No campaigns yet</p>
          <p className="text-sm mt-1">
            <Link to="/repositories" className="text-indigo-600 hover:underline">Scan a repository</Link>
            {" "}to find and fix vulnerabilities.
          </p>
        </div>
      )}

      <div className="space-y-4">
        {sections.map(({ repo, campaigns }) => (
          <RepoSection key={repo.repo_url} repo={repo} campaigns={campaigns} />
        ))}
      </div>
    </div>
  );
}
