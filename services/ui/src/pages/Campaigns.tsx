import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type Campaign } from "../api/client";
import { StatusBadge, SeverityBadge, CvssBadge } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";

const STATUS_GROUPS = [
  { label: "Needs Action", statuses: ["AWAITING_SCOPE", "AWAITING_PLAN", "BLOCKED"], color: "amber" },
  { label: "Agent Running", statuses: ["ANALYZING", "PLANNING", "IN_PROGRESS", "VALIDATING"], color: "blue" },
  { label: "Review",  statuses: ["PR_OPEN", "STALLED"], color: "purple" },
  { label: "Closed",  statuses: ["RESOLVED", "ABANDONED"], color: "gray" },
];

export function Campaigns() {
  const [filter, setFilter] = useState("");
  const { data, loading, error } = usePolling(() => api.campaigns.list({ page: 1 }), 5000, []);

  const campaigns = data?.items ?? [];
  const filtered = filter
    ? campaigns.filter(c => c.status === filter)
    : campaigns;

  const countFor = (statuses: string[]) =>
    campaigns.filter(c => statuses.includes(c.status)).length;

  return (
    <div className="p-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Campaigns</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            {campaigns.length} total · auto-refreshes every 5s
          </p>
        </div>
        <Link to="/ingest"
          className="px-4 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700">
          + New Ingest
        </Link>
      </div>

      {/* Status group summary */}
      <div className="grid grid-cols-4 gap-3 mb-6">
        {STATUS_GROUPS.map(g => {
          const count = countFor(g.statuses);
          const active = g.statuses.includes(filter);
          return (
            <button key={g.label}
              onClick={() => setFilter(active ? "" : g.statuses[0])}
              className={`rounded-xl border p-3 text-left transition-all ${
                active ? "border-indigo-400 bg-indigo-50" : "border-gray-200 bg-white hover:border-indigo-300"
              }`}>
              <div className="text-2xl font-bold text-gray-800">{count}</div>
              <div className="text-xs text-gray-500 font-medium mt-0.5">{g.label}</div>
            </button>
          );
        })}
      </div>

      {/* Filter chips */}
      <div className="flex flex-wrap gap-2 mb-4">
        <button onClick={() => setFilter("")}
          className={`px-3 py-1 rounded-full text-xs font-medium border ${
            !filter ? "bg-gray-900 text-white border-gray-900" : "bg-white text-gray-600 border-gray-200 hover:border-gray-400"
          }`}>
          All
        </button>
        {["AWAITING_SCOPE","AWAITING_PLAN","BLOCKED","ANALYZING","PLANNING","IN_PROGRESS","VALIDATING","PR_OPEN","RESOLVED"].map(s => (
          <button key={s} onClick={() => setFilter(filter === s ? "" : s)}
            className={`px-3 py-1 rounded-full text-xs font-medium border ${
              filter === s ? "bg-gray-900 text-white border-gray-900" : "bg-white text-gray-600 border-gray-200 hover:border-gray-400"
            }`}>
            {s.replace(/_/g," ")}
          </button>
        ))}
      </div>

      {/* Table */}
      {loading && <p className="text-sm text-gray-400 py-8 text-center">Loading…</p>}
      {error && <p className="text-sm text-red-500 py-4">{error}</p>}
      {!loading && !error && filtered.length === 0 && (
        <div className="text-center py-16 text-gray-400">
          <div className="text-4xl mb-3">🎯</div>
          <p>No campaigns yet. <Link to="/ingest" className="text-indigo-600 underline">Ingest a scan</Link> to get started.</p>
        </div>
      )}
      {filtered.length > 0 && (
        <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-100 bg-gray-50">
                {["CVE", "Severity", "CVSS", "Status", "SLA", "Scope", "Updated"].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-xs font-semibold text-gray-500 uppercase tracking-wide">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-50">
              {filtered.map(c => (
                <CampaignRow key={c.campaign_id} campaign={c} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function CampaignRow({ campaign: c }: { campaign: Campaign }) {
  const needsAction = ["AWAITING_SCOPE", "AWAITING_PLAN", "BLOCKED"].includes(c.status);
  return (
    <tr className={`hover:bg-gray-50 transition-colors ${needsAction ? "bg-amber-50/40" : ""}`}>
      <td className="px-4 py-3">
        <Link to={`/campaigns/${c.campaign_id}`} className="group">
          <div className="font-mono text-xs text-indigo-600 group-hover:underline">{c.cve_id}</div>
          <div className="text-gray-700 text-xs mt-0.5 truncate max-w-[220px]">{c.title}</div>
        </Link>
      </td>
      <td className="px-4 py-3"><SeverityBadge severity={c.severity} /></td>
      <td className="px-4 py-3"><CvssBadge score={c.cvss_score} /></td>
      <td className="px-4 py-3">
        <div className="flex items-center gap-1.5">
          <StatusBadge status={c.status} />
          {needsAction && <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />}
        </div>
      </td>
      <td className="px-4 py-3">
        <span className="text-xs font-medium text-gray-600 uppercase">{c.sla_tier}</span>
      </td>
      <td className="px-4 py-3 text-xs text-gray-500 font-mono">{c.org_scope}</td>
      <td className="px-4 py-3 text-xs text-gray-400">
        {new Date(c.updated_at).toLocaleDateString()} {new Date(c.updated_at).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}
      </td>
    </tr>
  );
}
