import { useState } from "react";
import type { CampaignDetail, AffectedRepo, RepoPlan } from "../api/client";
import { api } from "../api/client";

interface Props {
  campaign: CampaignDetail;
  onAction: () => void;
}

export function HILPanel({ campaign, onAction }: Props) {
  const { status } = campaign;

  if (status === "AWAITING_SCOPE") return <ScopeApproval campaign={campaign} onAction={onAction} />;
  if (status === "AWAITING_PLAN")  return <PlanApproval  campaign={campaign} onAction={onAction} />;
  if (status === "BLOCKED")        return <BlockedPanel  campaign={campaign} onAction={onAction} />;
  return null;
}

// ── Scope Approval ────────────────────────────────────────────────

function ScopeApproval({ campaign, onAction }: Props) {
  const [actor, setActor]       = useState("security-team");
  const [excluded, setExcluded] = useState<string[]>([]);
  const [busy, setBusy]         = useState(false);
  const [err, setErr]           = useState("");

  const repos: AffectedRepo[] = campaign.blast_radius?.affected_repos ?? [];

  const toggle = (repoId: string) =>
    setExcluded(ex => ex.includes(repoId) ? ex.filter(r => r !== repoId) : [...ex, repoId]);

  const submit = async (decision: "approved" | "rejected") => {
    setBusy(true); setErr("");
    try {
      await api.campaigns.approveScope(campaign.campaign_id, {
        decision, excluded_repos: excluded, actor,
      });
      onAction();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-xl border-2 border-amber-300 bg-amber-50 p-5 space-y-4">
      <div className="flex items-center gap-2">
        <span className="text-xl">👀</span>
        <div>
          <h3 className="font-semibold text-amber-900">Scope Approval Required</h3>
          <p className="text-sm text-amber-700">
            Review the {repos.length} affected repositories and approve or reject the remediation scope.
          </p>
        </div>
      </div>

      {/* Repo list */}
      {repos.length > 0 && (
        <div className="space-y-1.5">
          <p className="text-xs font-semibold text-amber-800 uppercase tracking-wide">
            Select repos to EXCLUDE from remediation:
          </p>
          <div className="grid gap-1.5 max-h-52 overflow-y-auto scrollbar-thin pr-1">
            {repos.map(r => (
              <label key={r.repo_id}
                className={`flex items-center gap-3 px-3 py-2 rounded-lg border cursor-pointer text-sm
                  ${excluded.includes(r.repo_id)
                    ? "border-red-300 bg-red-50 text-red-700 line-through"
                    : "border-gray-200 bg-white hover:border-amber-400"}`}>
                <input type="checkbox" className="rounded"
                  checked={excluded.includes(r.repo_id)}
                  onChange={() => toggle(r.repo_id)} />
                <span className="font-mono font-medium">{r.repo_id}</span>
                <span className="ml-auto text-xs text-gray-400">
                  layer {r.hop_distance} · {r.fix_action}
                  {r.target_version && ` → ${r.target_version}`}
                </span>
              </label>
            ))}
          </div>
        </div>
      )}

      {/* Flags */}
      {campaign.blast_radius?.flags && (
        <BlastFlags flags={campaign.blast_radius.flags} />
      )}

      <div className="flex items-end gap-3 pt-1">
        <div className="flex-1">
          <label className="text-xs font-medium text-gray-600">Your name / team</label>
          <input value={actor} onChange={e => setActor(e.target.value)}
            className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-amber-400" />
        </div>
        <button onClick={() => submit("rejected")} disabled={busy}
          className="px-4 py-2 rounded-lg border border-red-300 text-red-600 text-sm font-medium hover:bg-red-50 disabled:opacity-40">
          Reject
        </button>
        <button onClick={() => submit("approved")} disabled={busy || !actor}
          className="px-5 py-2 rounded-lg bg-green-600 text-white text-sm font-semibold hover:bg-green-700 disabled:opacity-40">
          {busy ? "Approving…" : `Approve${excluded.length ? ` (${repos.length - excluded.length} repos)` : " all"}`}
        </button>
      </div>
      {err && <p className="text-xs text-red-600">{err}</p>}
    </div>
  );
}

// ── Plan Approval ─────────────────────────────────────────────────

function PlanApproval({ campaign, onAction }: Props) {
  const [actor, setActor] = useState("engineering");
  const [notes, setNotes] = useState("");
  const [busy, setBusy]   = useState(false);
  const [err, setErr]     = useState("");

  const plans: RepoPlan[] = campaign.plan?.repo_plans ?? [];
  const summary = campaign.plan?.summary;

  const submit = async (decision: "approved" | "rejected") => {
    setBusy(true); setErr("");
    try {
      await api.campaigns.approvePlan(campaign.campaign_id, { decision, actor, notes });
      onAction();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-xl border-2 border-indigo-300 bg-indigo-50 p-5 space-y-4">
      <div className="flex items-center gap-2">
        <span className="text-xl">📋</span>
        <div>
          <h3 className="font-semibold text-indigo-900">Plan Approval Required</h3>
          <p className="text-sm text-indigo-700">
            Review the AI-generated remediation plan before automated patching begins.
          </p>
        </div>
      </div>

      {/* Summary pills */}
      {summary && (
        <div className="flex flex-wrap gap-2">
          {[
            ["Repos",  String(summary.total_repos)],
            ["Files",  String(summary.total_files_to_change)],
            ["Risk",   summary.estimated_risk],
            ["Confidence", `${Math.round(summary.confidence * 100)}%`],
          ].map(([label, val]) => (
            <div key={label} className="px-3 py-1 bg-white rounded-full border border-indigo-200 text-xs">
              <span className="text-gray-500">{label}: </span>
              <span className="font-semibold text-indigo-800">{val}</span>
            </div>
          ))}
          {summary.requires_major_bump && (
            <div className="px-3 py-1 bg-red-50 rounded-full border border-red-200 text-xs text-red-700 font-medium">
              ⚠ Major version bump
            </div>
          )}
          {summary.requires_code_change && (
            <div className="px-3 py-1 bg-orange-50 rounded-full border border-orange-200 text-xs text-orange-700 font-medium">
              ⚠ Source code changes
            </div>
          )}
        </div>
      )}

      {/* Per-repo plan */}
      <div className="space-y-2 max-h-60 overflow-y-auto scrollbar-thin pr-1">
        {plans.map(rp => (
          <div key={rp.repo_id} className="bg-white rounded-lg border border-indigo-100 p-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <span className="font-mono text-sm font-medium text-gray-800">{rp.repo_id}</span>
              <div className="flex gap-1.5 text-xs">
                <RiskPill risk={rp.risk_level} />
                <span className="px-2 py-0.5 rounded bg-gray-100 text-gray-600">
                  {Math.round(rp.confidence * 100)}% conf
                </span>
                {rp.requires_human_review && (
                  <span className="px-2 py-0.5 rounded bg-amber-100 text-amber-700">needs review</span>
                )}
              </div>
            </div>
            <div className="mt-2 space-y-1">
              {rp.changes.map((c, i) => (
                <div key={i} className="text-xs text-gray-600 flex gap-2">
                  <span className="text-gray-400 font-mono">{c.file}</span>
                  {c.from_value && (
                    <span className="text-red-500 line-through">{c.from_value}</span>
                  )}
                  {c.to_value && (
                    <span>→ <span className="text-green-600 font-medium">{c.to_value}</span></span>
                  )}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      <div className="space-y-2">
        <div className="flex gap-3">
          <div className="flex-1">
            <label className="text-xs font-medium text-gray-600">Your name</label>
            <input value={actor} onChange={e => setActor(e.target.value)}
              className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
        </div>
        <div>
          <label className="text-xs font-medium text-gray-600">Notes (optional)</label>
          <textarea value={notes} onChange={e => setNotes(e.target.value)} rows={2}
            className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400 resize-none" />
        </div>
      </div>

      <div className="flex gap-3 justify-end">
        <button onClick={() => submit("rejected")} disabled={busy}
          className="px-4 py-2 rounded-lg border border-red-300 text-red-600 text-sm font-medium hover:bg-red-50 disabled:opacity-40">
          Reject / Replan
        </button>
        <button onClick={() => submit("approved")} disabled={busy || !actor}
          className="px-5 py-2 rounded-lg bg-green-600 text-white text-sm font-semibold hover:bg-green-700 disabled:opacity-40">
          {busy ? "Approving…" : "Approve & Start Patching"}
        </button>
      </div>
      {err && <p className="text-xs text-red-600">{err}</p>}
    </div>
  );
}

// ── Blocked ───────────────────────────────────────────────────────

function BlockedPanel({ campaign, onAction }: Props) {
  const [actor, setActor] = useState("");
  const [busy, setBusy]   = useState(false);

  const unblock = async (action: "retry" | "replan" | "abandon") => {
    setBusy(true);
    try {
      await fetch(`/api/v1/campaigns/${campaign.campaign_id}/unblock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, actor, notes: "" }),
      });
      onAction();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-xl border-2 border-red-300 bg-red-50 p-5 space-y-4">
      <div className="flex items-center gap-2">
        <span className="text-xl">⚠️</span>
        <div>
          <h3 className="font-semibold text-red-900">Campaign Blocked</h3>
          <p className="text-sm text-red-700">Human intervention required to continue.</p>
        </div>
      </div>
      <div>
        <label className="text-xs font-medium text-gray-600">Your name</label>
        <input value={actor} onChange={e => setActor(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-red-400" />
      </div>
      <div className="flex gap-2">
        <button onClick={() => unblock("retry")}   disabled={busy || !actor}
          className="flex-1 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 disabled:opacity-40">Retry</button>
        <button onClick={() => unblock("replan")}  disabled={busy || !actor}
          className="flex-1 py-2 rounded-lg bg-indigo-600 text-white text-sm font-medium hover:bg-indigo-700 disabled:opacity-40">Replan</button>
        <button onClick={() => unblock("abandon")} disabled={busy || !actor}
          className="flex-1 py-2 rounded-lg border border-red-300 text-red-600 text-sm font-medium hover:bg-red-100 disabled:opacity-40">Abandon</button>
      </div>
    </div>
  );
}

// ── helpers ───────────────────────────────────────────────────────

function RiskPill({ risk }: { risk: string }) {
  const cls = risk === "high" ? "bg-red-100 text-red-700" :
              risk === "medium" ? "bg-yellow-100 text-yellow-700" : "bg-green-100 text-green-700";
  return <span className={`px-2 py-0.5 rounded text-xs ${cls}`}>{risk}</span>;
}

function BlastFlags({ flags }: { flags: Record<string, unknown> }) {
  const warnings = [
    flags.has_cycles           && "Dependency cycles detected",
    flags.has_breaking_consumers && "Breaking API consumers",
    flags.has_major_bumps      && "Major version bump required",
  ].filter(Boolean) as string[];

  if (!warnings.length) return (
    <div className="flex items-center gap-1.5 text-xs text-green-700">
      <span>✓</span> No risk flags detected
    </div>
  );

  return (
    <div className="space-y-1">
      {warnings.map(w => (
        <div key={w} className="flex items-center gap-1.5 text-xs text-amber-800">
          <span>⚠</span> {w}
        </div>
      ))}
    </div>
  );
}
