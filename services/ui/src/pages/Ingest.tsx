import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type IngestResult } from "../api/client";

const EXAMPLE_TRIVY = JSON.stringify({
  SchemaVersion: 2,
  ArtifactName: ".",
  ArtifactType: "filesystem",
  Results: [{
    Target: "pom.xml",
    Class: "lang-pkgs",
    Type: "pom",
    Vulnerabilities: [{
      VulnerabilityID: "CVE-2021-44228",
      PkgName: "org.apache.logging.log4j:log4j-core",
      InstalledVersion: "2.14.1",
      FixedVersion: "2.15.0",
      Severity: "CRITICAL",
      Title: "Apache Log4j2 Remote Code Execution (Log4Shell)",
      Description: "JNDI injection allows remote code execution.",
      CVSS: { nvd: { V3Score: 10.0, V3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" } },
    }],
  }],
}, null, 2);

const EXAMPLE_SNYK = JSON.stringify({
  vulnerabilities: [{
    id: "SNYK-JAVA-ORGAPACHELOGGINGLOG4J-2314720",
    title: "Remote Code Execution (RCE)",
    severity: "critical",
    cvssScore: 10.0,
    CVSSv3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    identifiers: { CVE: ["CVE-2021-44228"] },
    packageName: "log4j-core",
    version: "2.14.1",
    fixedIn: ["2.15.0"],
    packageManager: "maven",
    isUpgradable: true,
    from: ["myapp@1.0.0", "log4j-core@2.14.1"],
  }],
  projectName: "my-service",
  packageManager: "maven",
}, null, 2);

export function Ingest() {
  const [source, setSource] = useState<"trivy" | "snyk">("trivy");
  const [json, setJson]         = useState(EXAMPLE_TRIVY);
  const [repoHint, setRepoHint] = useState("");
  const [actor, setActor]       = useState("ci-pipeline");
  const [autoCampaign, setAuto] = useState(true);
  const [busy, setBusy]         = useState(false);
  const [result, setResult]     = useState<IngestResult | null>(null);
  const [err, setErr]           = useState("");

  const switchSource = (s: "trivy" | "snyk") => {
    setSource(s);
    setJson(s === "trivy" ? EXAMPLE_TRIVY : EXAMPLE_SNYK);
    setResult(null); setErr("");
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    f.text().then(t => { setJson(t); setResult(null); });
  };

  const submit = async () => {
    setBusy(true); setErr(""); setResult(null);
    try {
      let parsed: unknown;
      try { parsed = JSON.parse(json); }
      catch { throw new Error("Invalid JSON — please check your report"); }
      const r = await api.vulnerabilities.ingest({
        source, raw_report: parsed,
        repo_hint: repoHint || undefined,
        submitted_by: actor,
        auto_campaign: autoCampaign,
      });
      setResult(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Ingest Scan Report</h1>
        <p className="text-sm text-gray-500 mt-1">
          Paste a Trivy or Snyk JSON report. CRITICAL/HIGH findings auto-create campaigns.
        </p>
      </div>

      {/* Source tabs */}
      <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
        <div className="flex border-b border-gray-200">
          {(["trivy", "snyk"] as const).map(s => (
            <button key={s} onClick={() => switchSource(s)}
              className={`flex-1 py-3 text-sm font-semibold capitalize transition-colors ${
                source === s ? "bg-white text-indigo-600 border-b-2 border-indigo-600" : "bg-gray-50 text-gray-500 hover:text-gray-700"
              }`}>
              {s === "trivy" ? "🔍 Trivy" : "🐍 Snyk"}
            </button>
          ))}
        </div>

        <div className="p-5 space-y-4">
          {/* Options row */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Repository hint</label>
              <input value={repoHint} onChange={e => setRepoHint(e.target.value)}
                placeholder="org/repo-name"
                className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
              <p className="text-[10px] text-gray-400 mt-0.5">Used when scanner doesn't embed it</p>
            </div>
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Submitted by</label>
              <input value={actor} onChange={e => setActor(e.target.value)}
                className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
            </div>
            <div className="flex items-end pb-0.5">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={autoCampaign} onChange={e => setAuto(e.target.checked)}
                  className="w-4 h-4 rounded text-indigo-600" />
                <span className="text-sm text-gray-700">Auto-create campaigns</span>
              </label>
            </div>
          </div>

          {/* File upload */}
          <div className="flex items-center gap-3">
            <label className="cursor-pointer px-3 py-1.5 rounded-lg border border-dashed border-gray-300 text-xs text-gray-500 hover:border-indigo-400 hover:text-indigo-600 transition-colors">
              📁 Upload JSON file
              <input type="file" accept=".json" className="hidden" onChange={handleFile} />
            </label>
            <span className="text-xs text-gray-400">or paste below</span>
          </div>

          {/* JSON input */}
          <div>
            <label className="block text-xs font-medium text-gray-600 mb-1">
              {source === "trivy" ? "Trivy" : "Snyk"} JSON report
            </label>
            <textarea value={json} onChange={e => { setJson(e.target.value); setResult(null); }}
              rows={14}
              className="w-full rounded-lg border border-gray-300 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-indigo-400 resize-y" />
          </div>

          {err && (
            <div className="rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">{err}</div>
          )}

          <button onClick={submit} disabled={busy || !json.trim()}
            className="w-full py-3 bg-indigo-600 text-white font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40 transition-colors">
            {busy ? "Ingesting…" : `Ingest ${source.charAt(0).toUpperCase() + source.slice(1)} Report`}
          </button>
        </div>
      </div>

      {/* Result */}
      {result && <IngestResultCard result={result} />}

      {/* Manual campaign */}
      <details className="bg-white rounded-xl border border-gray-200">
        <summary className="px-5 py-4 cursor-pointer text-sm font-semibold text-gray-700 hover:text-indigo-600">
          + Manually create a campaign
        </summary>
        <ManualCampaignForm />
      </details>
    </div>
  );
}

function IngestResultCard({ result: r }: { result: IngestResult }) {
  return (
    <div className="bg-green-50 border border-green-200 rounded-xl p-5 space-y-4">
      <div className="flex items-center gap-2">
        <span className="text-green-600 text-xl">✓</span>
        <h3 className="font-semibold text-green-900">Ingestion complete</h3>
        <span className="ml-auto text-xs text-green-600 font-mono">{r.ingestion_id.slice(0,8)}</span>
      </div>

      <div className="grid grid-cols-3 sm:grid-cols-5 gap-3">
        {[
          ["Parsed",        r.parsed],
          ["New",           r.upserted],
          ["Deduped",       r.deduplicated],
          ["Campaigns",     r.campaigns_created],
          ["Skipped (low)", r.skipped_low_severity],
        ].map(([label, val]) => (
          <div key={String(label)} className="bg-white rounded-lg border border-green-100 px-3 py-2 text-center">
            <div className="font-bold text-gray-800">{val}</div>
            <div className="text-[10px] text-gray-400 uppercase tracking-wide mt-0.5">{label}</div>
          </div>
        ))}
      </div>

      {r.campaigns.length > 0 && (
        <div className="space-y-2">
          <p className="text-xs font-semibold text-green-800 uppercase tracking-wide">New campaigns created:</p>
          {r.campaigns.map(c => (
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

function ManualCampaignForm() {
  const [form, setForm] = useState({
    cve_id: "", cvss_score: "9.8", ecosystem: "maven",
    name: "", vulnerable_range: "", fixed_version: "", org_scope: "all",
  });
  const [busy, setBusy]     = useState(false);
  const [done, setDone]     = useState<string | null>(null);
  const [err, setErr]       = useState("");

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  const submit = async () => {
    setBusy(true); setErr(""); setDone(null);
    try {
      const r = await api.campaigns.create({
        cve_id: form.cve_id,
        cvss_score: parseFloat(form.cvss_score),
        vulnerable_package: {
          ecosystem: form.ecosystem,
          name: form.name,
          vulnerable_range: form.vulnerable_range,
          fixed_version: form.fixed_version || undefined,
        },
        org_scope: form.org_scope,
      });
      setDone(r.campaign_id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="px-5 pb-5 space-y-4 border-t border-gray-100 pt-4">
      <div className="grid grid-cols-2 gap-4">
        {[
          ["CVE ID",    "cve_id",          "CVE-2021-44228"],
          ["CVSS",      "cvss_score",       "9.8"],
          ["Package",   "name",             "org.apache.logging.log4j:log4j-core"],
          ["Vuln range","vulnerable_range", "< 2.15.0"],
          ["Fixed ver", "fixed_version",    "2.15.0"],
          ["Org scope", "org_scope",        "all"],
        ].map(([label, key, ph]) => (
          <div key={key}>
            <label className="text-xs font-medium text-gray-600">{label}</label>
            <input value={form[key as keyof typeof form]} onChange={set(key)} placeholder={ph}
              className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
        ))}
        <div>
          <label className="text-xs font-medium text-gray-600">Ecosystem</label>
          <select value={form.ecosystem} onChange={set("ecosystem")}
            className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400">
            {["maven","npm","pip","go","cargo","gem","docker","terraform","helm"].map(e => (
              <option key={e} value={e}>{e}</option>
            ))}
          </select>
        </div>
      </div>
      {err && <p className="text-xs text-red-600">{err}</p>}
      {done && (
        <Link to={`/campaigns/${done}`} className="text-sm text-indigo-600 hover:underline">
          ✓ Campaign created → View {done.slice(0,8)}…
        </Link>
      )}
      <button onClick={submit} disabled={busy || !form.cve_id || !form.name}
        className="px-5 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-40">
        {busy ? "Creating…" : "Create Campaign"}
      </button>
    </div>
  );
}
