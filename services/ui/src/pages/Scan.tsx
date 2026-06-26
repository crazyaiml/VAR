import { useState, useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import { api, type ScanJob, type IngestResult, type FixAllJob } from "../api/client";

type Tab = "scan" | "upload";
type Scanner = "trivy" | "snyk";

// ── Scan Repository tab ───────────────────────────────────────────

function ScanRepoTab() {
  const [repoUrl, setRepoUrl]   = useState("");
  const [branch, setBranch]     = useState("main");
  const [scanner, setScanner]   = useState<Scanner>("trivy");
  const [busy, setBusy]         = useState(false);
  const [scan, setScan]         = useState<ScanJob | null>(null);
  const [err, setErr]           = useState("");
  const pollRef                 = useRef<ReturnType<typeof setInterval> | null>(null);

  // Poll while queued or running
  useEffect(() => {
    if (!scan || scan.status === "completed" || scan.status === "failed") {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      return;
    }
    if (pollRef.current) return;
    pollRef.current = setInterval(async () => {
      try {
        const updated = await api.scans.get(scan.scan_id);
        setScan(updated);
      } catch { /* ignore */ }
    }, 3000);
    return () => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } };
  }, [scan?.status]);

  const submit = async () => {
    if (!repoUrl.trim()) return;
    setBusy(true); setErr(""); setScan(null);
    try {
      const job = await api.scans.create({ repo_url: repoUrl.trim(), branch, scanner });
      setScan(job);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <p className="text-sm text-gray-500">
        Provide a repository and VAR will clone it, run the scanner, parse findings,
        and auto-create remediation campaigns for CRITICAL/HIGH vulnerabilities.
      </p>

      {/* Repo + branch */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="sm:col-span-2">
          <label className="block text-xs font-medium text-gray-600 mb-1">Repository URL</label>
          <input
            value={repoUrl}
            onChange={e => setRepoUrl(e.target.value)}
            placeholder="github.com/org/repo  or  org/repo"
            className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-gray-600 mb-1">Branch</label>
          <input
            value={branch}
            onChange={e => setBranch(e.target.value)}
            placeholder="main"
            className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
          />
        </div>
      </div>

      {/* Scanner select */}
      <div>
        <label className="block text-xs font-medium text-gray-600 mb-2">Scanner</label>
        <div className="flex gap-3">
          {(["trivy", "snyk"] as Scanner[]).map(s => (
            <button
              key={s}
              onClick={() => setScanner(s)}
              className={`flex items-center gap-2 px-4 py-2.5 rounded-lg border text-sm font-medium transition-colors ${
                scanner === s
                  ? "bg-indigo-600 text-white border-indigo-600"
                  : "bg-white text-gray-600 border-gray-300 hover:border-indigo-400"
              }`}
            >
              {s === "trivy" ? "🔍" : "🐍"} {s.charAt(0).toUpperCase() + s.slice(1)}
              {s === "trivy" && <span className="ml-1 text-[10px] opacity-70">open-source</span>}
              {s === "snyk" && <span className="ml-1 text-[10px] opacity-70">requires token</span>}
            </button>
          ))}
        </div>
        {scanner === "snyk" && (
          <p className="text-xs text-amber-600 mt-1.5">
            Snyk requires an API token configured in{" "}
            <Link to="/settings" className="underline">Settings → Snyk</Link>.
          </p>
        )}
      </div>

      {err && (
        <div className="rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">{err}</div>
      )}

      <button
        onClick={submit}
        disabled={busy || !repoUrl.trim()}
        className="w-full py-3 bg-indigo-600 text-white font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40 transition-colors"
      >
        {busy ? "Queuing scan…" : `Scan with ${scanner.charAt(0).toUpperCase() + scanner.slice(1)}`}
      </button>

      {scan && <ScanStatusCard scan={scan} />}
    </div>
  );
}

function FixAllPanel({ scanId, initialJob }: { scanId: string; initialJob: FixAllJob | null }) {
  const [job, setJob]     = useState<FixAllJob | null>(initialJob);
  const [busy, setBusy]   = useState(false);
  const [err, setErr]     = useState("");
  const pollRef           = useRef<ReturnType<typeof setInterval> | null>(null);

  // Poll while running
  useEffect(() => {
    if (!job || job.fix_all_status !== "running") {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      return;
    }
    if (pollRef.current) return;
    pollRef.current = setInterval(async () => {
      try { setJob(await api.scans.getFixAll(scanId)); } catch { /* ignore */ }
    }, 3000);
    return () => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } };
  }, [job?.fix_all_status, scanId]);

  const start = async () => {
    setBusy(true); setErr("");
    try { setJob(await api.scans.fixAll(scanId)); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  const status = job?.fix_all_status ?? "none";
  const result = job?.fix_all_result;

  return (
    <div className="border-t border-current/20 pt-4 mt-2 space-y-3">
      {status === "none" && (
        <button onClick={start} disabled={busy}
          className="w-full py-2.5 bg-indigo-600 text-white font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40 text-sm transition-colors">
          {busy ? "Starting…" : "⚡ Fix All Issues"}
        </button>
      )}
      {err && <p className="text-xs text-red-600">{err}</p>}

      {status === "running" && (
        <div className="flex items-center gap-2 text-sm text-indigo-700">
          <div className="w-4 h-4 border-2 border-indigo-600 border-t-transparent rounded-full animate-spin" />
          Applying fixes and opening PR…
        </div>
      )}

      {(status === "completed" || status === "failed") && result && (
        <div className={`rounded-lg border p-4 space-y-3 text-sm ${
          status === "completed" ? "bg-green-50 border-green-200 text-green-800"
                                 : "bg-red-50 border-red-200 text-red-800"}`}>
          <div className="font-semibold">{status === "completed" ? "✓ Fix-All Complete" : "✗ Fix-All Failed"}</div>

          {result.error && <p className="text-xs opacity-80">{result.error}</p>}
          {result.message && <p className="text-xs opacity-80">{result.message}</p>}

          {result.prs && result.prs.length > 0 && (
            <div className="space-y-1">
              <p className="text-xs font-semibold uppercase tracking-wide">Pull Request</p>
              {result.prs.map(url => (
                <a key={url} href={url} target="_blank" rel="noopener noreferrer"
                  className="flex items-center gap-2 bg-white border border-current/20 rounded px-3 py-1.5 hover:border-indigo-400 group text-xs font-mono text-gray-700">
                  {url}
                  <span className="ml-auto text-indigo-600 group-hover:underline">Open →</span>
                </a>
              ))}
            </div>
          )}

          {result.applied && result.applied.length > 0 && (
            <div>
              <p className="text-xs font-semibold uppercase tracking-wide mb-1">Applied ({result.applied.length})</p>
              <div className="space-y-0.5">
                {result.applied.map(a => (
                  <div key={a.cve_id} className="text-xs font-mono bg-white/60 rounded px-2 py-1">
                    <span className="font-semibold">{a.cve_id}</span>
                    {" — "}{a.pkg} → {a.version}
                    <span className="opacity-50 ml-1">in {a.file}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.skipped && result.skipped.length > 0 && (
            <div>
              <p className="text-xs font-semibold uppercase tracking-wide mb-1 opacity-70">Skipped ({result.skipped.length})</p>
              <div className="space-y-0.5">
                {result.skipped.map(s => (
                  <div key={s.cve_id} className="text-xs opacity-60 font-mono bg-white/40 rounded px-2 py-1">
                    <span className="font-semibold">{s.cve_id}</span>{" — "}{s.reason}
                  </div>
                ))}
              </div>
            </div>
          )}

          {status === "failed" && (
            <button onClick={start} className="text-xs underline opacity-70 hover:opacity-100">Retry</button>
          )}
        </div>
      )}
    </div>
  );
}

function ScanStatusCard({ scan }: { scan: ScanJob }) {
  const statusConfig = {
    queued:    { color: "text-yellow-600 bg-yellow-50 border-yellow-200", label: "Queued",     icon: "⏳" },
    running:   { color: "text-blue-600 bg-blue-50 border-blue-200",       label: "Running…",   icon: "🔄" },
    completed: { color: "text-green-700 bg-green-50 border-green-200",    label: "Completed",  icon: "✓"  },
    failed:    { color: "text-red-700 bg-red-50 border-red-200",          label: "Failed",     icon: "✗"  },
  }[scan.status] ?? { color: "text-gray-600 bg-gray-50 border-gray-200", label: scan.status, icon: "?" };

  return (
    <div className={`rounded-xl border p-5 space-y-4 ${statusConfig.color}`}>
      <div className="flex items-center gap-3">
        <span className="text-xl">{statusConfig.icon}</span>
        <div>
          <div className="font-semibold">{statusConfig.label}</div>
          <div className="text-xs opacity-70 font-mono">{scan.repo_url} @ {scan.branch}</div>
        </div>
        <span className="ml-auto text-[10px] font-mono opacity-50">{scan.scan_id.slice(0, 8)}</span>
      </div>

      {(scan.status === "queued" || scan.status === "running") && (
        <div className="flex items-center gap-2 text-sm">
          <div className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" />
          {scan.status === "queued" ? "Waiting for scanner to pick up the job…" : "Cloning repo and running scan…"}
        </div>
      )}

      {scan.status === "completed" && (
        <div className="space-y-3">
          <div className="grid grid-cols-4 gap-3">
            {[
              ["Vulns found",  scan.vulns_found],
              ["New campaigns", scan.campaigns.filter(c => c.is_new).length],
              ["In progress",  scan.campaigns.filter(c => !c.is_new).length],
              ["Scanner",      scan.scanner.toUpperCase()],
            ].map(([label, val]) => (
              <div key={String(label)} className="bg-white rounded-lg border border-current/20 px-3 py-2 text-center">
                <div className="font-bold text-gray-800">{val}</div>
                <div className="text-[10px] text-gray-500 uppercase tracking-wide mt-0.5">{label}</div>
              </div>
            ))}
          </div>

          {scan.campaigns.length > 0 && (
            <div className="space-y-1.5">
              {scan.campaigns.filter(c => c.is_new).length > 0 && (
                <p className="text-xs font-semibold uppercase tracking-wide">New campaigns:</p>
              )}
              {scan.campaigns.filter(c => c.is_new).map(c => (
                <Link key={c.campaign_id} to={`/campaigns/${c.campaign_id}`}
                  className="flex items-center justify-between bg-white border border-current/20 rounded-lg px-3 py-2 hover:border-indigo-300 group">
                  <span className="font-mono text-sm text-gray-700">{c.cve_id}</span>
                  <span className="text-xs bg-green-100 text-green-700 px-1.5 py-0.5 rounded">new</span>
                  <span className="text-xs text-indigo-600 group-hover:underline">View →</span>
                </Link>
              ))}

              {scan.campaigns.filter(c => !c.is_new).length > 0 && (
                <>
                  <p className="text-xs font-semibold uppercase tracking-wide mt-2">Already in progress:</p>
                  {scan.campaigns.filter(c => !c.is_new).map(c => (
                    <Link key={c.campaign_id} to={`/campaigns/${c.campaign_id}`}
                      className="flex items-center justify-between bg-white border border-current/20 rounded-lg px-3 py-2 hover:border-indigo-300 group">
                      <span className="font-mono text-sm text-gray-700">{c.cve_id}</span>
                      <span className="text-xs bg-blue-100 text-blue-700 px-1.5 py-0.5 rounded">{c.status.toLowerCase().replace(/_/g, ' ')}</span>
                      <span className="text-xs text-indigo-600 group-hover:underline">View →</span>
                    </Link>
                  ))}
                </>
              )}
            </div>
          )}

          {scan.campaigns.length === 0 && (
            <p className="text-sm">All findings are below CRITICAL/HIGH severity threshold — no campaigns triggered.</p>
          )}

          {scan.campaigns.length > 0 && <FixAllPanel scanId={scan.scan_id} initialJob={null} />}
        </div>
      )}

      {scan.status === "failed" && (
        <pre className="text-xs bg-white/60 rounded p-3 overflow-auto max-h-32 whitespace-pre-wrap">{scan.error}</pre>
      )}
    </div>
  );
}

// ── Upload Report tab (existing ingest) ───────────────────────────

const EXAMPLE_TRIVY = JSON.stringify({
  SchemaVersion: 2, ArtifactName: ".", ArtifactType: "filesystem",
  Results: [{ Target: "pom.xml", Class: "lang-pkgs", Type: "pom",
    Vulnerabilities: [{ VulnerabilityID: "CVE-2021-44228",
      PkgName: "org.apache.logging.log4j:log4j-core", InstalledVersion: "2.14.1",
      FixedVersion: "2.15.0", Severity: "CRITICAL",
      Title: "Apache Log4j2 Remote Code Execution (Log4Shell)",
      CVSS: { nvd: { V3Score: 10.0 } } }] }],
}, null, 2);

const EXAMPLE_SNYK = JSON.stringify({
  vulnerabilities: [{ id: "SNYK-JAVA-LOG4J-2314720", title: "Remote Code Execution",
    severity: "critical", cvssScore: 10.0, identifiers: { CVE: ["CVE-2021-44228"] },
    packageName: "log4j-core", version: "2.14.1", fixedIn: ["2.15.0"],
    packageManager: "maven", isUpgradable: true }],
  projectName: "my-service", packageManager: "maven",
}, null, 2);

function UploadReportTab() {
  const [source, setSource] = useState<"trivy" | "snyk">("trivy");
  const [json, setJson]     = useState(EXAMPLE_TRIVY);
  const [repoHint, setRepo] = useState("");
  const [busy, setBusy]     = useState(false);
  const [result, setResult] = useState<IngestResult | null>(null);
  const [err, setErr]       = useState("");

  const switchSource = (s: "trivy" | "snyk") => {
    setSource(s); setJson(s === "trivy" ? EXAMPLE_TRIVY : EXAMPLE_SNYK);
    setResult(null); setErr("");
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) f.text().then(t => { setJson(t); setResult(null); });
  };

  const submit = async () => {
    setBusy(true); setErr(""); setResult(null);
    try {
      let parsed: unknown;
      try { parsed = JSON.parse(json); } catch { throw new Error("Invalid JSON"); }
      const r = await api.vulnerabilities.ingest({
        source, raw_report: parsed, repo_hint: repoHint || undefined,
        submitted_by: "ui", auto_campaign: true,
      });
      setResult(r);
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <p className="text-sm text-gray-500">
        Paste or upload a Trivy/Snyk JSON report you already have.
      </p>

      <div className="flex border-b border-gray-200">
        {(["trivy", "snyk"] as const).map(s => (
          <button key={s} onClick={() => switchSource(s)}
            className={`flex-1 py-2.5 text-sm font-semibold capitalize transition-colors ${
              source === s ? "text-indigo-600 border-b-2 border-indigo-600" : "text-gray-400 hover:text-gray-600"
            }`}>
            {s === "trivy" ? "🔍 Trivy" : "🐍 Snyk"}
          </button>
        ))}
      </div>

      <div className="grid sm:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs font-medium text-gray-600 mb-1">Repository hint</label>
          <input value={repoHint} onChange={e => setRepo(e.target.value)}
            placeholder="org/repo-name"
            className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
        </div>
        <div className="flex items-end">
          <label className="cursor-pointer px-3 py-1.5 rounded-lg border border-dashed border-gray-300 text-xs text-gray-500 hover:border-indigo-400 hover:text-indigo-600">
            📁 Upload JSON file
            <input type="file" accept=".json" className="hidden" onChange={handleFile} />
          </label>
        </div>
      </div>

      <textarea value={json} onChange={e => { setJson(e.target.value); setResult(null); }}
        rows={12}
        className="w-full rounded-lg border border-gray-300 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-indigo-400 resize-y" />

      {err && <div className="rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">{err}</div>}

      <button onClick={submit} disabled={busy || !json.trim()}
        className="w-full py-3 bg-indigo-600 text-white font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40 transition-colors">
        {busy ? "Ingesting…" : `Ingest ${source.charAt(0).toUpperCase() + source.slice(1)} Report`}
      </button>

      {result && (
        <div className="bg-green-50 border border-green-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <span className="text-green-600 text-xl">✓</span>
            <h3 className="font-semibold text-green-900">Ingestion complete</h3>
          </div>
          <div className="grid grid-cols-4 gap-3">
            {[["Parsed", result.parsed], ["New", result.upserted],
              ["Campaigns", result.campaigns_created], ["Skipped", result.skipped_low_severity]].map(([l, v]) => (
              <div key={String(l)} className="bg-white rounded-lg border border-green-100 px-3 py-2 text-center">
                <div className="font-bold text-gray-800">{v}</div>
                <div className="text-[10px] text-gray-400 uppercase mt-0.5">{l}</div>
              </div>
            ))}
          </div>
          {result.campaigns.map(c => (
            <Link key={c.campaign_id} to={`/campaigns/${c.campaign_id}`}
              className="flex items-center justify-between bg-white border border-green-100 rounded-lg px-3 py-2 hover:border-indigo-300 group">
              <span className="font-mono text-sm text-gray-700">{c.cve_id}</span>
              <span className="text-xs text-indigo-600 group-hover:underline">View →</span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Page shell ────────────────────────────────────────────────────

export function Scan() {
  const [tab, setTab] = useState<Tab>("scan");

  return (
    <div className="p-6 max-w-3xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Scan &amp; Ingest</h1>
        <p className="text-sm text-gray-500 mt-1">
          Trigger a live scan on a repository, or upload a pre-existing report.
          CRITICAL/HIGH findings auto-create AI remediation campaigns.
        </p>
      </div>

      {/* Tab bar */}
      <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
        <div className="flex border-b border-gray-200">
          <button
            onClick={() => setTab("scan")}
            className={`flex-1 py-3 text-sm font-semibold transition-colors ${
              tab === "scan"
                ? "bg-white text-indigo-600 border-b-2 border-indigo-600"
                : "bg-gray-50 text-gray-500 hover:text-gray-700"
            }`}
          >
            🔬 Scan Repository
          </button>
          <button
            onClick={() => setTab("upload")}
            className={`flex-1 py-3 text-sm font-semibold transition-colors ${
              tab === "upload"
                ? "bg-white text-indigo-600 border-b-2 border-indigo-600"
                : "bg-gray-50 text-gray-500 hover:text-gray-700"
            }`}
          >
            📥 Upload Report
          </button>
        </div>

        <div className="p-5">
          {tab === "scan"   && <ScanRepoTab />}
          {tab === "upload" && <UploadReportTab />}
        </div>
      </div>

      {/* Workflow explanation */}
      <div className="bg-white rounded-xl border border-gray-200 p-5">
        <h2 className="text-sm font-semibold text-gray-700 mb-3">AI Remediation Workflow</h2>
        <div className="flex items-start gap-2 flex-wrap">
          {[
            ["🔬", "Scan"],
            ["📊", "Analyze blast radius"],
            ["👤", "Scope approval (HITL)"],
            ["🤖", "AI plans fix"],
            ["👤", "Plan approval (HITL)"],
            ["🔧", "AI patches code"],
            ["✅", "Validate fix"],
            ["📝", "Open PR"],
          ].map(([icon, label], i, arr) => (
            <div key={label} className="flex items-center gap-2">
              <div className="flex items-center gap-1.5 bg-gray-50 border border-gray-200 rounded-lg px-2.5 py-1.5">
                <span>{icon}</span>
                <span className="text-xs text-gray-600 whitespace-nowrap">{label}</span>
              </div>
              {i < arr.length - 1 && <span className="text-gray-300 text-sm">→</span>}
            </div>
          ))}
        </div>
        <p className="text-xs text-gray-400 mt-3">
          HITL steps pause for human approval before continuing. All decisions are logged.
        </p>
      </div>
    </div>
  );
}
