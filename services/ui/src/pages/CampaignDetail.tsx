import { useParams, Link } from "react-router-dom";
import { api, type CampaignDetail as CD } from "../api/client";
import { StatusBadge, SeverityBadge, CvssBadge } from "../components/StatusBadge";
import { Timeline } from "../components/Timeline";
import { HILPanel } from "../components/HILPanel";
import { useCampaignPolling } from "../hooks/usePolling";

const AGENT_STATUS_LABEL: Record<string, string> = {
  ANALYZING:   "🤖 Analyzing blast radius across org repositories…",
  PLANNING:    "🤖 Claude is generating the remediation plan…",
  IN_PROGRESS: "🤖 Automated fix agents are patching repositories…",
  VALIDATING:  "🤖 Running Trivy security scans & build validation…",
};

export function CampaignDetail() {
  const { id } = useParams<{ id: string }>();
  const { data: campaign, loading, error, refresh } =
    useCampaignPolling(() => api.campaigns.get(id!), undefined, [id]);

  // Once we have data, pass status to drive polling rate
  const { data: live, refresh: liveRefresh } =
    useCampaignPolling(() => api.campaigns.get(id!), campaign?.status, [id]);

  const c: CD | null = live ?? campaign;

  if (loading && !c) return (
    <div className="flex items-center justify-center h-64 text-gray-400">Loading campaign…</div>
  );
  if (error) return <div className="p-6 text-red-500">{error}</div>;
  if (!c) return null;

  const agentMsg = AGENT_STATUS_LABEL[c.status];
  const needsHil = ["AWAITING_SCOPE","AWAITING_PLAN","BLOCKED"].includes(c.status);

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      {/* Breadcrumb */}
      <div className="text-sm text-gray-400">
        <Link to="/campaigns" className="hover:text-indigo-600">Campaigns</Link>
        <span className="mx-2">/</span>
        <span className="font-mono text-gray-700">{c.cve_id}</span>
      </div>

      {/* Title bar */}
      <div className="bg-white rounded-xl border border-gray-200 p-5">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div>
            <div className="flex items-center gap-3 flex-wrap">
              <h1 className="text-xl font-bold text-gray-900 font-mono">{c.cve_id}</h1>
              <SeverityBadge severity={c.severity} />
              <CvssBadge score={c.cvss_score} />
            </div>
            <p className="text-gray-600 mt-1 text-sm">{c.title}</p>
            {c.description && (
              <p className="text-gray-500 mt-1 text-xs leading-relaxed max-w-2xl">{c.description}</p>
            )}
          </div>
          <div className="flex flex-col items-end gap-2">
            <StatusBadge status={c.status} />
            <span className="text-xs text-gray-400">SLA: {c.sla_tier.toUpperCase()}</span>
            {c.jira_issue_key && (
              <span className="text-xs font-mono text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded">
                {c.jira_issue_key}
              </span>
            )}
          </div>
        </div>

        {/* Meta row */}
        <div className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-xs text-gray-500 border-t border-gray-100 pt-4">
          <span><b>Package:</b> {c.affected_package?.name ?? "—"}</span>
          <span><b>Ecosystem:</b> {c.affected_package?.ecosystem ?? "—"}</span>
          <span><b>Scope:</b> {c.org_scope}</span>
          <span><b>Layer:</b> {c.current_layer}</span>
          <span><b>Created:</b> {new Date(c.created_at).toLocaleString()}</span>
          <span><b>Updated:</b> {new Date(c.updated_at).toLocaleString()}</span>
        </div>
      </div>

      {/* Agent activity banner */}
      {agentMsg && (
        <div className="flex items-center gap-3 bg-blue-50 border border-blue-200 rounded-xl px-5 py-3">
          <div className="w-3 h-3 rounded-full bg-blue-500 animate-pulse flex-shrink-0" />
          <p className="text-sm text-blue-800 font-medium">{agentMsg}</p>
        </div>
      )}

      {/* HIL action panel */}
      {needsHil && (
        <HILPanel campaign={c} onAction={() => { refresh(); liveRefresh(); }} />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left column: timeline + patches */}
        <div className="lg:col-span-2 space-y-6">

          {/* Patches */}
          {c.patches.length > 0 && (
            <Section title="Repository Patches" icon="🔧">
              <div className="space-y-2">
                {c.patches.map(p => (
                  <div key={p.id} className="bg-gray-50 rounded-lg border border-gray-200 p-3">
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <span className="font-mono text-sm font-medium text-gray-800">{p.repo_id}</span>
                      <div className="flex gap-2 items-center flex-wrap">
                        <PatchStatusBadge status={p.status} />
                        {p.build_passed != null && (
                          <span className={`text-xs px-1.5 py-0.5 rounded ${p.build_passed ? "bg-green-100 text-green-700" : "bg-red-100 text-red-700"}`}>
                            {p.build_passed ? "✓ build" : "✕ build"}
                          </span>
                        )}
                        {p.scan_clean != null && (
                          <span className={`text-xs px-1.5 py-0.5 rounded ${p.scan_clean ? "bg-green-100 text-green-700" : "bg-red-100 text-red-700"}`}>
                            {p.scan_clean ? "✓ scan" : "✕ scan"}
                          </span>
                        )}
                      </div>
                    </div>
                    {p.branch && (
                      <div className="mt-1.5 text-xs text-gray-500 font-mono">
                        branch: <span className="text-indigo-600">{p.branch}</span>
                        {p.commit_sha && <span className="ml-2 text-gray-400">{p.commit_sha.slice(0,8)}</span>}
                      </div>
                    )}
                    {p.pr_url && (
                      <a href={p.pr_url} target="_blank" rel="noreferrer"
                        className="mt-1.5 inline-flex items-center gap-1 text-xs text-purple-600 hover:underline">
                        ⤴ View Pull Request #{p.pr_id}
                      </a>
                    )}
                    {p.patch_summary && (
                      <p className="mt-1.5 text-xs text-gray-500">{p.patch_summary}</p>
                    )}
                    {p.files_changed?.length > 0 && (
                      <div className="mt-1.5 text-xs text-gray-400">
                        {p.files_changed.slice(0,5).map((f,i) => (
                          <span key={i} className="mr-2 font-mono">{f}</span>
                        ))}
                        {p.files_changed.length > 5 && <span>+{p.files_changed.length - 5} more</span>}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Timeline */}
          <Section title="Activity Timeline" icon="📅">
            <Timeline events={c.timeline} />
          </Section>
        </div>

        {/* Right column: blast radius + plan */}
        <div className="space-y-5">

          {/* Blast radius */}
          {c.blast_radius && (
            <Section title="Blast Radius" icon="💥" compact>
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <StatCard label="Affected repos" value={String(c.blast_radius.total_repos)} />
                  <StatCard label="Layers" value={String(c.blast_radius.merge_order.length)} />
                </div>
                <div className="space-y-1.5">
                  {c.blast_radius.affected_repos.map(r => (
                    <div key={r.repo_id} className="text-xs bg-gray-50 rounded px-2 py-1.5 border border-gray-100">
                      <div className="font-mono font-medium text-gray-700 truncate">{r.repo_id}</div>
                      <div className="text-gray-400 mt-0.5">
                        layer {r.hop_distance} · {r.fix_action}
                        {r.target_version && <> → <span className="text-green-600">{r.target_version}</span></>}
                      </div>
                    </div>
                  ))}
                </div>
                {/* Flags */}
                <div className="text-xs space-y-1">
                  {[
                    [c.blast_radius.flags.has_cycles,             "⚠ Dependency cycles"],
                    [c.blast_radius.flags.has_breaking_consumers, "⚠ Breaking consumers"],
                    [c.blast_radius.flags.has_major_bumps,        "⚠ Major bump"],
                  ].map(([flag, label]) =>
                    flag ? (
                      <div key={String(label)} className="text-amber-700">{String(label)}</div>
                    ) : null
                  )}
                  {!c.blast_radius.flags.has_cycles && !c.blast_radius.flags.has_breaking_consumers && (
                    <div className="text-green-600">✓ No risk flags</div>
                  )}
                </div>
              </div>
            </Section>
          )}

          {/* Plan */}
          {c.plan && (
            <Section title="Remediation Plan" icon="📋" compact>
              <div className="space-y-2 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <StatCard label="Repos" value={String(c.plan.summary.total_repos)} />
                  <StatCard label="Files" value={String(c.plan.summary.total_files_to_change)} />
                  <StatCard label="Risk" value={c.plan.summary.estimated_risk} />
                  <StatCard label="Confidence" value={`${Math.round(c.plan.summary.confidence * 100)}%`} />
                </div>
                {c.plan.repo_plans.map(rp => (
                  <div key={rp.repo_id} className="bg-gray-50 rounded px-2 py-1.5 border border-gray-100">
                    <div className="font-mono font-medium text-gray-700 truncate">{rp.repo_id}</div>
                    <div className="text-gray-400">{rp.fix_strategy} · {Math.round(rp.confidence * 100)}% conf</div>
                    {rp.changes.slice(0,2).map((ch, i) => (
                      <div key={i} className="text-gray-500 mt-0.5 font-mono">
                        {ch.file}: <span className="text-red-400 line-through">{ch.from_value}</span>
                        {" → "}<span className="text-green-600">{ch.to_value}</span>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </Section>
          )}
        </div>
      </div>
    </div>
  );
}

function Section({ title, icon, children, compact = false }: {
  title: string; icon: string; children: React.ReactNode; compact?: boolean;
}) {
  return (
    <div className="bg-white rounded-xl border border-gray-200 overflow-hidden">
      <div className="px-4 py-3 border-b border-gray-100 flex items-center gap-2">
        <span>{icon}</span>
        <h2 className="font-semibold text-gray-800 text-sm">{title}</h2>
      </div>
      <div className={compact ? "p-3" : "p-4"}>{children}</div>
    </div>
  );
}

function StatCard({ label, value }: { label: string; value: string }) {
  return (
    <div className="bg-gray-50 rounded-lg border border-gray-100 px-3 py-2 text-center">
      <div className="font-bold text-gray-800 text-sm">{value}</div>
      <div className="text-[10px] text-gray-400 uppercase tracking-wide">{label}</div>
    </div>
  );
}

function PatchStatusBadge({ status }: { status: string }) {
  const cls: Record<string, string> = {
    PENDING:  "bg-gray-100 text-gray-600",
    QUEUED:   "bg-blue-100 text-blue-700",
    TESTING:  "bg-violet-100 text-violet-700 animate-pulse",
    PASSED:   "bg-green-100 text-green-700",
    FAILED:   "bg-red-100 text-red-700",
    SKIPPED:  "bg-gray-100 text-gray-400",
  };
  return (
    <span className={`text-xs px-2 py-0.5 rounded font-medium ${cls[status] ?? "bg-gray-100 text-gray-600"}`}>
      {status}
    </span>
  );
}
