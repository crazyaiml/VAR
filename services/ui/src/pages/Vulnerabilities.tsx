import { Link } from "react-router-dom";
import { api, type Vulnerability } from "../api/client";
import { SeverityBadge, CvssBadge } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";

export function Vulnerabilities() {
  const { data, loading, error } = usePolling(() => api.vulnerabilities.list({ page: 1 }), 15000, []);
  const vulns: Vulnerability[] = data?.items ?? [];

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Vulnerabilities</h1>
          <p className="text-sm text-gray-500 mt-0.5">{vulns.length} known CVEs · auto-refreshes every 15s</p>
        </div>
        <Link to="/ingest"
          className="px-4 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700">
          + Ingest Report
        </Link>
      </div>

      {loading && <p className="text-sm text-gray-400 py-8 text-center">Loading…</p>}
      {error   && <p className="text-sm text-red-500 py-4">{error}</p>}

      {!loading && !error && vulns.length === 0 && (
        <div className="text-center py-16 text-gray-400">
          <div className="text-4xl mb-3">🛡️</div>
          <p>No vulnerabilities ingested yet. <Link to="/ingest" className="text-indigo-600 underline">Ingest a scan</Link> to get started.</p>
        </div>
      )}

      {vulns.length > 0 && (
        <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-100 bg-gray-50">
                {["CVE", "Package", "Ecosystem", "Severity", "CVSS", "Fix", "Sources", "Campaigns"].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-xs font-semibold text-gray-500 uppercase tracking-wide">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-50">
              {vulns.map(v => <VulnRow key={v.cve_id} vuln={v} />)}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function VulnRow({ vuln: v }: { vuln: Vulnerability }) {
  return (
    <tr className="hover:bg-gray-50 transition-colors">
      <td className="px-4 py-3">
        <div className="font-mono text-xs font-semibold text-gray-800">{v.cve_id}</div>
        <div className="text-gray-400 text-xs mt-0.5 max-w-[200px] truncate">{v.title}</div>
      </td>
      <td className="px-4 py-3 font-mono text-xs text-gray-700">{v.package_name}</td>
      <td className="px-4 py-3">
        <span className="text-xs px-2 py-0.5 rounded-full bg-gray-100 text-gray-600 font-medium capitalize">{v.ecosystem}</span>
      </td>
      <td className="px-4 py-3"><SeverityBadge severity={v.severity} /></td>
      <td className="px-4 py-3"><CvssBadge score={v.cvss_score} /></td>
      <td className="px-4 py-3">
        <FixTypeBadge fixType={v.fix_type} />
        {v.fixed_version && (
          <div className="text-xs text-green-700 font-mono mt-0.5">→ {v.fixed_version}</div>
        )}
      </td>
      <td className="px-4 py-3 text-xs text-gray-400">{v.sources?.join(", ")}</td>
      <td className="px-4 py-3">
        {v.open_campaigns?.length > 0 ? (
          <div className="flex flex-col gap-1">
            {v.open_campaigns.map(id => (
              <Link key={id} to={`/campaigns/${id}`}
                className="text-xs text-indigo-600 hover:underline font-mono">
                {id.slice(0,8)}…
              </Link>
            ))}
          </div>
        ) : (
          <Link to="/ingest"
            className="text-xs text-gray-400 hover:text-indigo-600">
            + Start campaign
          </Link>
        )}
      </td>
    </tr>
  );
}

function FixTypeBadge({ fixType }: { fixType: string }) {
  const cls: Record<string, string> = {
    DEP_BUMP:         "bg-green-100 text-green-700",
    MAJOR_BUMP:       "bg-orange-100 text-orange-700",
    SOURCE_PATCH:     "bg-purple-100 text-purple-700",
    CONFIG:           "bg-blue-100 text-blue-700",
    NO_FIX_AVAILABLE: "bg-red-100 text-red-600",
  };
  return (
    <span className={`text-[10px] px-1.5 py-0.5 rounded font-semibold uppercase tracking-wide ${cls[fixType] ?? "bg-gray-100 text-gray-600"}`}>
      {fixType?.replace(/_/g, " ")}
    </span>
  );
}
