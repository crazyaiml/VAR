import { useState, useEffect } from "react";
import { api } from "../api/client";

type SettingsMap = Record<string, { value: Record<string, string>; updated_at: string | null }>;

export function Settings() {
  const [settings, setSettings] = useState<SettingsMap>({});
  const [active, setActive] = useState<"github" | "bitbucket" | "snyk" | "trivy">("github");
  const [loading, setLoading] = useState(true);

  const reload = () => {
    setLoading(true);
    api.settings.list().then(s => { setSettings(s); setLoading(false); }).catch(() => setLoading(false));
  };

  useEffect(() => { reload(); }, []);

  const TABS = [
    { key: "github",    icon: "🐙", label: "GitHub"    },
    { key: "bitbucket", icon: "🪣", label: "Bitbucket" },
    { key: "snyk",      icon: "🐍", label: "Snyk"      },
    { key: "trivy",     icon: "🔍", label: "Trivy"     },
  ] as const;

  if (loading) return (
    <div className="p-6 text-sm text-gray-400">Loading settings…</div>
  );

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Integrations</h1>
        <p className="text-sm text-gray-500 mt-1">Configure SCM providers and security scanners.</p>
      </div>

      <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
        {/* Tab bar */}
        <div className="flex border-b border-gray-200 bg-gray-50">
          {TABS.map(t => (
            <button key={t.key} onClick={() => setActive(t.key)}
              className={`flex-1 flex items-center justify-center gap-2 py-3 text-sm font-medium transition-colors ${
                active === t.key
                  ? "bg-white text-indigo-600 border-b-2 border-indigo-600"
                  : "text-gray-500 hover:text-gray-700"
              }`}>
              <span>{t.icon}</span> {t.label}
              {settings[t.key]?.updated_at && (
                <span className="w-2 h-2 rounded-full bg-green-400 flex-shrink-0" title="Configured" />
              )}
            </button>
          ))}
        </div>

        <div className="p-6">
          {active === "github"    && <GitHubSettings value={settings.github?.value ?? {}} onSave={reload} />}
          {active === "bitbucket" && <BitbucketSettings value={settings.bitbucket?.value ?? {}} onSave={reload} />}
          {active === "snyk"      && <SnykSettings value={settings.snyk?.value ?? {}} onSave={reload} />}
          {active === "trivy"     && <TrivySettings value={settings.trivy?.value ?? {}} onSave={reload} />}
        </div>
      </div>
    </div>
  );
}

// ── GitHub ────────────────────────────────────────────────────────

function GitHubSettings({ value, onSave }: { value: Record<string, string>; onSave: () => void }) {
  const [authType, setAuthType] = useState<"github_app" | "pat">(
    (value.auth_type as "github_app" | "pat") ?? "github_app"
  );
  const [appId, setAppId]         = useState(value.app_id ?? "");
  const [orgs, setOrgs]           = useState(value.orgs ?? "");
  const [pat, setPat]             = useState(value.pat ?? "");
  const [pemFile, setPemFile]     = useState<File | null>(null);
  const [pemConfigured, setPemConfigured] = useState(!!value.pem_content);
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy]           = useState(false);
  const [err, setErr]             = useState("");

  const save = async () => {
    setBusy(true); setErr(""); setTestResult(null);
    try {
      if (authType === "github_app" && pemFile) {
        await api.settings.uploadPem(appId, pemFile);
        setPemConfigured(true);
      }
      const payload: Record<string, string> = { auth_type: authType, orgs };
      if (authType === "github_app") payload.app_id = appId;
      if (authType === "pat") payload.pat = pat;
      await api.settings.update("github", payload);
      onSave();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setBusy(true); setTestResult(null);
    try { setTestResult(await api.settings.test("github")); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <InfoBox>
        VAR uses a <b>GitHub App</b> to clone repositories and create PRs.
        Alternatively, use a <b>Personal Access Token</b> for simpler setups.
      </InfoBox>

      {/* Auth type toggle */}
      <div>
        <label className="text-xs font-semibold text-gray-600 uppercase tracking-wide">Authentication type</label>
        <div className="mt-2 flex rounded-lg border border-gray-200 overflow-hidden text-sm">
          {(["github_app", "pat"] as const).map(t => (
            <button key={t} onClick={() => setAuthType(t)}
              className={`flex-1 py-2 font-medium transition-colors ${
                authType === t ? "bg-indigo-600 text-white" : "bg-white text-gray-600 hover:bg-gray-50"
              }`}>
              {t === "github_app" ? "🤖 GitHub App" : "🔑 Personal Access Token"}
            </button>
          ))}
        </div>
      </div>

      {authType === "github_app" ? (
        <div className="space-y-4">
          <Field label="GitHub App ID" hint="Found in GitHub → Settings → Developer settings → Your App">
            <input value={appId} onChange={e => setAppId(e.target.value)} placeholder="123456"
              className={INPUT} />
          </Field>

          <div>
            <label className="text-xs font-medium text-gray-600">Private Key (.pem)</label>
            <div className={`mt-1 border-2 border-dashed rounded-lg p-4 text-center ${pemConfigured ? "border-green-300 bg-green-50" : "border-gray-300 hover:border-indigo-400"}`}>
              {pemConfigured ? (
                <div className="text-sm text-green-700 font-medium">✓ Private key configured</div>
              ) : (
                <div className="text-sm text-gray-500">Drop .pem file here or</div>
              )}
              <label className="mt-1 inline-block cursor-pointer text-xs text-indigo-600 hover:underline">
                {pemConfigured ? "Replace key" : "Choose file"}
                <input type="file" accept=".pem" className="hidden"
                  onChange={e => { setPemFile(e.target.files?.[0] ?? null); setPemConfigured(false); }} />
              </label>
              {pemFile && <div className="mt-1 text-xs text-gray-600">{pemFile.name}</div>}
            </div>
            <p className="text-[11px] text-gray-400 mt-1">
              Download from GitHub → Your App → Private keys. Stored server-side only.
            </p>
          </div>
        </div>
      ) : (
        <Field label="Personal Access Token" hint="Requires repo, read:org scopes">
          <input type="password" value={pat} onChange={e => setPat(e.target.value)}
            placeholder={value.pat ? "***" : "ghp_…"} className={INPUT} />
        </Field>
      )}

      <Field label="Organizations / personal accounts" hint="Comma-separated: myorg,anotherorg,myusername">
        <input value={orgs} onChange={e => setOrgs(e.target.value)}
          placeholder="myorg,anotherorg" className={INPUT} />
      </Field>

      <RepoAddHint />

      <ActionRow busy={busy} err={err} testResult={testResult} onSave={save} onTest={test} />
    </div>
  );
}

// ── Bitbucket ─────────────────────────────────────────────────────

function BitbucketSettings({ value, onSave }: { value: Record<string, string>; onSave: () => void }) {
  const [username, setUsername] = useState(value.username ?? "");
  const [password, setPassword] = useState(value.app_password ?? "");
  const [workspaces, setWorkspaces] = useState(value.workspaces ?? "");
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const save = async () => {
    setBusy(true); setErr("");
    try {
      await api.settings.update("bitbucket", { username, app_password: password, workspaces });
      onSave();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };

  const test = async () => {
    setBusy(true); setTestResult(null);
    try { setTestResult(await api.settings.test("bitbucket")); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <InfoBox>
        VAR uses Bitbucket <b>App Passwords</b> for repository access.
        Create one in Bitbucket → Personal Settings → App passwords (needs: Repositories read/write, Pull requests write).
      </InfoBox>

      <Field label="Username" hint="Your Bitbucket username (not email)">
        <input value={username} onChange={e => setUsername(e.target.value)}
          placeholder="myusername" className={INPUT} />
      </Field>

      <Field label="App Password" hint="Create at bitbucket.org → Personal Settings → App passwords">
        <input type="password" value={password} onChange={e => setPassword(e.target.value)}
          placeholder={value.app_password ? "***" : "ATBBxxxxxxxx"} className={INPUT} />
      </Field>

      <Field label="Workspaces" hint="Comma-separated workspace slugs">
        <input value={workspaces} onChange={e => setWorkspaces(e.target.value)}
          placeholder="my-workspace,another-workspace" className={INPUT} />
      </Field>

      <ActionRow busy={busy} err={err} testResult={testResult} onSave={save} onTest={test} />
    </div>
  );
}

// ── Snyk ─────────────────────────────────────────────────────────

function SnykSettings({ value, onSave }: { value: Record<string, string>; onSave: () => void }) {
  const [token, setToken] = useState(value.api_token ?? "");
  const [orgId, setOrgId] = useState(value.org_id ?? "");
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const save = async () => {
    setBusy(true); setErr("");
    try {
      await api.settings.update("snyk", { api_token: token, org_id: orgId });
      onSave();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };

  const test = async () => {
    setBusy(true); setTestResult(null);
    try { setTestResult(await api.settings.test("snyk")); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <InfoBox>
        Paste Snyk JSON output from <code className="bg-gray-100 px-1 rounded">snyk test --json</code> on the Ingest page.
        The API token is used to fetch org info and validate connectivity.
      </InfoBox>

      <Field label="Snyk API Token" hint="Found at app.snyk.io → Account Settings → API Token">
        <input type="password" value={token} onChange={e => setToken(e.target.value)}
          placeholder={value.api_token ? "***" : "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"} className={INPUT} />
      </Field>

      <Field label="Organization ID" hint="Optional — filters reports to a specific Snyk org">
        <input value={orgId} onChange={e => setOrgId(e.target.value)}
          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" className={INPUT} />
      </Field>

      <div className="bg-gray-50 rounded-lg p-4 text-xs text-gray-600 space-y-2">
        <p className="font-semibold">How to generate a Snyk report:</p>
        <pre className="bg-white rounded border border-gray-200 p-2 overflow-x-auto">snyk test --json &gt; snyk-report.json</pre>
        <pre className="bg-white rounded border border-gray-200 p-2 overflow-x-auto">snyk container test myimage:tag --json &gt; snyk-container.json</pre>
        <p>Then paste the file contents on the <b>Ingest</b> page.</p>
      </div>

      <ActionRow busy={busy} err={err} testResult={testResult} onSave={save} onTest={test} />
    </div>
  );
}

// ── Trivy ─────────────────────────────────────────────────────────

function TrivySettings({ value, onSave }: { value: Record<string, string>; onSave: () => void }) {
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const test = async () => {
    setBusy(true); setTestResult(null);
    try { setTestResult(await api.settings.test("trivy")); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <InfoBox>
        Trivy runs <b>inside the validator container</b> — no installation needed on your CI server.
        To generate reports for ingestion, install the Trivy CLI separately.
      </InfoBox>

      <div className="bg-gray-50 rounded-lg p-4 text-xs text-gray-600 space-y-2">
        <p className="font-semibold">Filesystem scan (dependencies):</p>
        <pre className="bg-white rounded border border-gray-200 p-2 overflow-x-auto">trivy fs --format json --quiet . &gt; trivy-fs.json</pre>
        <p className="font-semibold mt-3">Container image scan:</p>
        <pre className="bg-white rounded border border-gray-200 p-2 overflow-x-auto">trivy image --format json myimage:tag &gt; trivy-image.json</pre>
        <p className="font-semibold mt-3">Repository scan (git clone + scan):</p>
        <pre className="bg-white rounded border border-gray-200 p-2 overflow-x-auto">trivy repo --format json https://github.com/org/repo &gt; trivy-repo.json</pre>
        <p className="mt-2">Then paste the output on the <b>Ingest</b> page.</p>
      </div>

      <div className="flex items-center gap-3">
        <button onClick={test} disabled={busy}
          className="px-4 py-2 rounded-lg border border-gray-300 text-sm font-medium text-gray-700 hover:border-indigo-400 hover:text-indigo-600 disabled:opacity-40 transition-colors">
          {busy ? "Testing…" : "Test Trivy (validator container)"}
        </button>
        {testResult && <TestResultBadge result={testResult} />}
      </div>

      {value.updated_at && (
        <p className="text-xs text-gray-400">Last updated: {new Date(value.updated_at).toLocaleString()}</p>
      )}
    </div>
  );
}

// ── shared sub-components ─────────────────────────────────────────

const INPUT = "w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400";

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="block text-sm font-medium text-gray-700">{label}</label>
      {hint && <p className="text-xs text-gray-400 mt-0.5 mb-1.5">{hint}</p>}
      {children}
    </div>
  );
}

function InfoBox({ children }: { children: React.ReactNode }) {
  return (
    <div className="bg-blue-50 border border-blue-200 rounded-lg px-4 py-3 text-sm text-blue-800">
      {children}
    </div>
  );
}

function RepoAddHint() {
  return (
    <div className="bg-gray-50 border border-gray-200 rounded-lg px-4 py-3 text-xs text-gray-600 space-y-1">
      <p className="font-semibold">Installing the GitHub App on repositories:</p>
      <ol className="list-decimal list-inside space-y-0.5">
        <li>Go to your GitHub App settings → Install App</li>
        <li>Select the organization or personal account</li>
        <li>Choose "All repositories" or select specific repos</li>
        <li>The dep-graph crawler will automatically discover installed repos</li>
      </ol>
    </div>
  );
}

function TestResultBadge({ result }: { result: { ok: boolean; message: string } }) {
  return (
    <div className={`flex items-center gap-2 text-sm px-3 py-1.5 rounded-lg ${
      result.ok ? "bg-green-50 text-green-700 border border-green-200" : "bg-red-50 text-red-700 border border-red-200"
    }`}>
      <span>{result.ok ? "✓" : "✕"}</span>
      <span>{result.message}</span>
    </div>
  );
}

function ActionRow({ busy, err, testResult, onSave, onTest }: {
  busy: boolean; err: string;
  testResult: { ok: boolean; message: string } | null;
  onSave: () => void; onTest: () => void;
}) {
  return (
    <div className="space-y-3 pt-2 border-t border-gray-100">
      {err && <p className="text-xs text-red-600">{err}</p>}
      {testResult && <TestResultBadge result={testResult} />}
      <div className="flex gap-3">
        <button onClick={onTest} disabled={busy}
          className="px-4 py-2 rounded-lg border border-gray-300 text-sm font-medium text-gray-700 hover:border-indigo-400 hover:text-indigo-600 disabled:opacity-40 transition-colors">
          {busy ? "Testing…" : "Test Connection"}
        </button>
        <button onClick={onSave} disabled={busy}
          className="px-5 py-2 rounded-lg bg-indigo-600 text-white text-sm font-semibold hover:bg-indigo-700 disabled:opacity-40">
          {busy ? "Saving…" : "Save"}
        </button>
      </div>
    </div>
  );
}
