import { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { api, type RepoSummary, type ScanJob, type FixAllJob } from "../api/client";
import { usePolling } from "../hooks/usePolling";

type Scanner = "trivy" | "snyk";

// ── Inline scan form ──────────────────────────────────────────────

function ScanForm({ onComplete }: { onComplete: () => void }) {
  const [url, setUrl]         = useState("");
  const [branch, setBranch]   = useState("main");
  const [scanner, setScanner] = useState<Scanner>("snyk");
  const [busy, setBusy]       = useState(false);
  const [scan, setScan]       = useState<ScanJob | null>(null);
  const [err, setErr]         = useState("");
  const pollRef               = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (!scan || scan.status === "completed" || scan.status === "failed") {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      if (scan?.status === "completed") onComplete();
      return;
    }
    if (pollRef.current) return;
    pollRef.current = setInterval(async () => {
      try { setScan(await api.scans.get(scan.scan_id)); } catch { /* ignore */ }
    }, 3000);
    return () => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } };
  }, [scan?.status]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setBusy(true); setErr(""); setScan(null);
    try { setScan(await api.scans.create({ repo_url: url.trim(), branch, scanner })); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  return (
    <form onSubmit={submit} className="bg-white rounded-xl border border-gray-200 p-5">
      <h2 className="text-sm font-semibold text-gray-700 mb-4">Scan a Repository</h2>
      <div className="flex gap-3 flex-wrap">
        <input
          value={url}
          onChange={e => setUrl(e.target.value)}
          placeholder="github.com/org/repo"
          className="flex-1 min-w-[260px] rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
        />
        <input
          value={branch}
          onChange={e => setBranch(e.target.value)}
          placeholder="Branch (main)"
          className="w-36 rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
        />
        <div className="flex rounded-lg border border-gray-300 overflow-hidden text-sm">
          {(["snyk","trivy"] as Scanner[]).map(s => (
            <button type="button" key={s} onClick={() => setScanner(s)}
              className={`px-3 py-2 font-medium transition-colors ${
                scanner === s ? "bg-indigo-600 text-white" : "text-gray-600 hover:bg-gray-50"
              }`}>
              {s === "snyk" ? "🐍 Snyk" : "🔍 Trivy"}
            </button>
          ))}
        </div>
        <button type="submit" disabled={busy || !url.trim()}
          className="px-5 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40 transition-colors">
          {busy ? "Queuing…" : "Scan"}
        </button>
      </div>

      {err && <p className="mt-2 text-xs text-red-600">{err}</p>}

      {scan && (
        <div className="mt-3 flex items-center gap-3 text-sm">
          {scan.status === "completed" ? (
            <span className="text-green-700">✓ Scan complete — {scan.vulns_found} vulns found in {scan.repo_url}</span>
          ) : scan.status === "failed" ? (
            <span className="text-red-600">✗ Scan failed: {scan.error}</span>
          ) : (
            <>
              <div className="w-4 h-4 border-2 border-indigo-600 border-t-transparent rounded-full animate-spin" />
              <span className="text-indigo-700">
                {scan.status === "queued" ? "Waiting for scanner…" : "Cloning and scanning…"}
              </span>
            </>
          )}
        </div>
      )}
    </form>
  );
}

// ── Per-repo Fix All inline ───────────────────────────────────────

function FixAllButton({ repo }: { repo: RepoSummary }) {
  const [job, setJob]   = useState<FixAllJob | null>(
    repo.fix_all_status !== "none" ? {
      scan_id: repo.latest_scan_id,
      fix_all_status: repo.fix_all_status,
      fix_all_result: repo.fix_all_result,
    } : null
  );
  const [busy, setBusy] = useState(false);
  const pollRef         = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (!job || job.fix_all_status !== "running") {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      return;
    }
    if (pollRef.current) return;
    pollRef.current = setInterval(async () => {
      try { setJob(await api.scans.getFixAll(repo.latest_scan_id)); } catch { /* ignore */ }
    }, 3000);
    return () => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } };
  }, [job?.fix_all_status]);

  const start = async () => {
    setBusy(true);
    try { setJob(await api.scans.fixAll(repo.latest_scan_id)); }
    catch { /* ignore */ }
    finally { setBusy(false); }
  };

  const status = job?.fix_all_status ?? "none";
  const prs = job?.fix_all_result?.prs ?? [];

  if (status === "completed" && prs.length > 0) {
    return (
      <a href={prs[0]} target="_blank" rel="noopener noreferrer"
        className="text-xs text-indigo-600 hover:underline font-medium">
        PR opened →
      </a>
    );
  }
  if (status === "completed") return <span className="text-xs text-green-700">✓ Fixed</span>;
  if (status === "failed") return (
    <button onClick={start} className="text-xs text-red-600 hover:underline">Retry fix-all</button>
  );
  if (status === "running") return (
    <span className="flex items-center gap-1 text-xs text-indigo-600">
      <div className="w-3 h-3 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
      Fixing…
    </span>
  );

  return (
    <button onClick={start} disabled={busy || repo.vulns_found === 0}
      className="px-3 py-1 text-xs font-semibold bg-indigo-600 text-white rounded-lg hover:bg-indigo-700 disabled:opacity-40 transition-colors">
      {busy ? "…" : "⚡ Fix All"}
    </button>
  );
}

// ── Repo table row ────────────────────────────────────────────────

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 2) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function RepoRow({ repo, onSelect, onDeleted }: {
  repo: RepoSummary;
  onSelect: () => void;
  onDeleted: () => void;
}) {
  const totalOpen = repo.open_campaigns;
  const [confirming, setConfirming] = useState(false);
  const [deleting,   setDeleting]   = useState(false);

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await api.scans.deleteRepository(repo.repo_url);
      onDeleted();
    } catch {
      setDeleting(false);
      setConfirming(false);
    }
  };

  return (
    <tr className="hover:bg-gray-50 transition-colors group">
      <td className="px-4 py-3">
        <button onClick={onSelect} className="text-left">
          <div className="font-mono text-sm text-indigo-700 group-hover:underline">
            {repo.repo_url.replace("github.com/", "")}
          </div>
          <div className="text-xs text-gray-400 mt-0.5">
            {repo.scanner.toUpperCase()} · {timeAgo(repo.last_scanned)}
          </div>
        </button>
      </td>
      <td className="px-4 py-3 text-center">
        <span className={`text-sm font-bold ${repo.vulns_found > 0 ? "text-red-600" : "text-gray-400"}`}>
          {repo.vulns_found}
        </span>
      </td>
      <td className="px-4 py-3 text-center">
        {totalOpen > 0 ? (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-amber-50 border border-amber-200 rounded-full text-xs font-medium text-amber-700">
            {totalOpen} open
          </span>
        ) : (
          <span className="text-xs text-gray-400">—</span>
        )}
      </td>
      <td className="px-4 py-3">
        <div className="flex gap-1 flex-wrap">
          {Object.entries(repo.campaigns_by_status).map(([s, n]) => n > 0 && (
            <span key={s} className="text-[10px] px-1.5 py-0.5 bg-gray-100 text-gray-600 rounded font-mono">
              {s.replace(/_/g, " ")} ×{n}
            </span>
          ))}
        </div>
      </td>
      <td className="px-4 py-3">
        <FixAllButton repo={repo} />
      </td>
      <td className="px-4 py-3">
        {confirming ? (
          <span className="flex items-center gap-2">
            <span className="text-xs text-gray-600">Delete all data?</span>
            <button onClick={handleDelete} disabled={deleting}
              className="px-2 py-1 text-xs font-semibold bg-red-600 text-white rounded hover:bg-red-700 disabled:opacity-50">
              {deleting ? "…" : "Yes"}
            </button>
            <button onClick={() => setConfirming(false)}
              className="px-2 py-1 text-xs text-gray-500 hover:text-gray-700">
              Cancel
            </button>
          </span>
        ) : (
          <button onClick={() => setConfirming(true)}
            className="opacity-0 group-hover:opacity-100 transition-opacity p-1 text-gray-400 hover:text-red-500 rounded">
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
            </svg>
          </button>
        )}
      </td>
    </tr>
  );
}

// ── Main page ─────────────────────────────────────────────────────

export function Repositories() {
  const navigate  = useNavigate();
  const [rev, setRev] = useState(0);
  const { data: repos, loading, error } = usePolling(
    () => api.scans.repositories(), 10000, [rev]
  );

  const list: RepoSummary[] = repos ?? [];

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Repositories</h1>
        <p className="text-sm text-gray-500 mt-1">
          Scan repositories to detect vulnerabilities, then fix them with one click.
        </p>
      </div>

      <ScanForm onComplete={() => setRev(r => r + 1)} />

      {/* Summary bar */}
      {list.length > 0 && (
        <div className="grid grid-cols-3 gap-4">
          {[
            ["Repositories", list.length, "text-gray-800"],
            ["Total Vulns", list.reduce((s, r) => s + r.vulns_found, 0), "text-red-600"],
            ["Open Issues", list.reduce((s, r) => s + r.open_campaigns, 0), "text-amber-600"],
          ].map(([label, val, cls]) => (
            <div key={String(label)} className="bg-white rounded-xl border border-gray-200 p-4 text-center">
              <div className={`text-3xl font-bold ${cls}`}>{val}</div>
              <div className="text-xs text-gray-500 uppercase tracking-wide mt-1">{label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Repo table */}
      {loading && <p className="text-sm text-gray-400 py-8 text-center">Loading…</p>}
      {error   && <p className="text-sm text-red-500 py-4">{error}</p>}

      {!loading && list.length === 0 && (
        <div className="text-center py-20 text-gray-400 bg-white rounded-xl border border-gray-200">
          <div className="text-5xl mb-4">📦</div>
          <p className="text-base font-medium text-gray-500">No repositories scanned yet</p>
          <p className="text-sm mt-1">Paste a repo URL above and hit Scan to get started.</p>
        </div>
      )}

      {list.length > 0 && (
        <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-100 bg-gray-50">
                {["Repository", "Vulns", "Issues", "Campaign Status", "Fix All", ""].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-xs font-semibold text-gray-500 uppercase tracking-wide">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-50">
              {list.map(repo => (
                <RepoRow
                  key={repo.repo_url}
                  repo={repo}
                  onSelect={() => navigate(`/issues?repo=${encodeURIComponent(repo.repo_url)}`)}
                  onDeleted={() => setRev(r => r + 1)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
