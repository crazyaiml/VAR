import { useState, useCallback } from "react";
import { useSearchParams, Link } from "react-router-dom";
import { api, type Vulnerability } from "../api/client";
import { SeverityBadge, CvssBadge } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const ECOSYSTEMS = ["npm", "pip", "maven", "go", "cargo"] as const;

type Sev = typeof SEVERITIES[number] | "";
type Eco = typeof ECOSYSTEMS[number] | "";

const SEV_COLOR: Record<string, string> = {
  CRITICAL: "bg-red-600 text-white border-red-600",
  HIGH:     "bg-orange-500 text-white border-orange-500",
  MEDIUM:   "bg-yellow-400 text-gray-900 border-yellow-400",
  LOW:      "bg-gray-200 text-gray-700 border-gray-200",
};

export function Issues() {
  const [params, setParams] = useSearchParams();

  const repoFilter  = params.get("repo") ?? "";
  const [severity,  setSeverity]  = useState<Sev>("");
  const [ecosystem, setEcosystem] = useState<Eco>("");
  const [search,    setSearch]    = useState("");

  const fetchFn = useCallback(() =>
    api.vulnerabilities.list({
      ...(severity  ? { severity }  : {}),
      ...(ecosystem ? { ecosystem } : {}),
      ...(search    ? { search }    : {}),
    }), [severity, ecosystem, search]);

  const { data, loading, error } = usePolling(fetchFn, 15000, [severity, ecosystem, search]);
  const all: Vulnerability[] = data?.items ?? [];

  // Client-side repo filter (vulns don't store repo directly — filter by open campaigns)
  const items = repoFilter
    ? all.filter(v => (v.open_campaigns ?? []).length > 0 || (v.sources ?? []).some(s =>
        s.toLowerCase().includes(repoFilter.split("/").pop()?.toLowerCase() ?? "")))
    : all;

  const counts: Record<string, number> = {};
  for (const v of all) counts[v.severity] = (counts[v.severity] ?? 0) + 1;

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Issues</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            {all.length} vulnerabilities · auto-refreshes every 15s
            {repoFilter && (
              <span className="ml-2 inline-flex items-center gap-1">
                <span className="text-indigo-600">filtered by</span>
                <span className="font-mono text-xs bg-indigo-50 border border-indigo-200 px-2 py-0.5 rounded">
                  {repoFilter.replace("github.com/", "")}
                </span>
                <button onClick={() => { setParams({}); }} className="text-gray-400 hover:text-gray-600 text-xs ml-1">✕</button>
              </span>
            )}
          </p>
        </div>
        <Link to="/repositories" className="text-sm text-indigo-600 hover:underline">← Repositories</Link>
      </div>

      {/* Severity pills */}
      <div className="flex flex-wrap gap-2">
        <button
          onClick={() => setSeverity("")}
          className={`px-4 py-1.5 rounded-full text-xs font-semibold border transition-colors ${
            !severity ? "bg-gray-900 text-white border-gray-900" : "border-gray-300 text-gray-600 hover:border-gray-400 bg-white"
          }`}>
          All ({all.length})
        </button>
        {SEVERITIES.map(s => (
          <button key={s} onClick={() => setSeverity(severity === s ? "" : s)}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold border transition-colors ${
              severity === s ? SEV_COLOR[s] : "border-gray-200 text-gray-600 hover:border-gray-300 bg-white"
            }`}>
            {s} ({counts[s] ?? 0})
          </button>
        ))}
      </div>

      {/* Filter bar */}
      <div className="flex flex-wrap gap-3 items-center">
        <input
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder="Search CVE ID or package…"
          className="flex-1 min-w-[200px] rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
        />
        <select
          value={ecosystem}
          onChange={e => setEcosystem(e.target.value as Eco)}
          className="rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400 bg-white">
          <option value="">All ecosystems</option>
          {ECOSYSTEMS.map(e => <option key={e} value={e}>{e}</option>)}
        </select>
        {(severity || ecosystem || search) && (
          <button onClick={() => { setSeverity(""); setEcosystem(""); setSearch(""); }}
            className="px-3 py-2 text-sm text-gray-500 hover:text-gray-700">
            Clear filters
          </button>
        )}
      </div>

      {/* Table */}
      {loading && <p className="text-sm text-gray-400 py-8 text-center">Loading…</p>}
      {error   && <p className="text-sm text-red-500 py-4">{error}</p>}

      {!loading && items.length === 0 && (
        <div className="text-center py-16 text-gray-400 bg-white rounded-xl border border-gray-200">
          <div className="text-4xl mb-3">✓</div>
          <p className="text-base font-medium text-gray-500">No vulnerabilities found</p>
          <p className="text-sm mt-1">
            {severity || ecosystem || search || repoFilter
              ? "Try clearing some filters."
              : <Link to="/repositories" className="text-indigo-600 hover:underline">Scan a repository</Link>}
          </p>
        </div>
      )}

      {items.length > 0 && (
        <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-100 bg-gray-50">
                {["CVE", "Package", "Ecosystem", "Severity", "CVSS", "Fix", "Campaigns"].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-xs font-semibold text-gray-500 uppercase tracking-wide">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-50">
              {items.map(v => <IssueRow key={v.cve_id} vuln={v} />)}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function IssueRow({ vuln: v }: { vuln: Vulnerability }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <>
      <tr className="hover:bg-gray-50 transition-colors cursor-pointer"
          onClick={() => setExpanded(x => !x)}>
        <td className="px-4 py-3">
          <span className="font-mono text-xs text-indigo-700">{v.cve_id}</span>
        </td>
        <td className="px-4 py-3">
          <span className="font-medium text-gray-800">{v.package_name}</span>
          {v.fixed_version && (
            <span className="ml-2 text-[10px] text-green-700 bg-green-50 border border-green-200 px-1.5 py-0.5 rounded">
              → {v.fixed_version}
            </span>
          )}
        </td>
        <td className="px-4 py-3">
          <span className="text-xs text-gray-500 uppercase font-mono">{v.ecosystem}</span>
        </td>
        <td className="px-4 py-3"><SeverityBadge severity={v.severity} /></td>
        <td className="px-4 py-3"><CvssBadge score={v.cvss_score} /></td>
        <td className="px-4 py-3">
          <span className="text-xs text-gray-500">{v.fix_type || "—"}</span>
        </td>
        <td className="px-4 py-3">
          {(v.open_campaigns ?? []).length > 0 ? (
            <div className="flex flex-wrap gap-1">
              {(v.open_campaigns ?? []).slice(0, 2).map(cid => (
                <Link key={cid} to={`/campaigns/${cid}`}
                  onClick={e => e.stopPropagation()}
                  className="text-[10px] font-mono text-indigo-600 hover:underline bg-indigo-50 px-1.5 py-0.5 rounded">
                  {cid.slice(0, 8)}…
                </Link>
              ))}
              {(v.open_campaigns ?? []).length > 2 && (
                <span className="text-[10px] text-gray-400">+{(v.open_campaigns ?? []).length - 2} more</span>
              )}
            </div>
          ) : (
            <span className="text-xs text-gray-400">—</span>
          )}
        </td>
      </tr>
      {expanded && (
        <tr className="bg-gray-50">
          <td colSpan={7} className="px-4 py-3 text-xs text-gray-600">
            <p className="font-medium text-gray-700 mb-1">{v.title}</p>
            <p className="text-gray-500 leading-relaxed line-clamp-3">{v.description}</p>
            {(v.sources ?? []).length > 0 && (
              <p className="mt-2 text-gray-400">Sources: {(v.sources ?? []).join(", ")}</p>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
