const STATUS_STYLES: Record<string, string> = {
  DISCOVERED:     "bg-gray-100 text-gray-700 border-gray-300",
  ANALYZING:      "bg-blue-100 text-blue-700 border-blue-300 animate-pulse",
  AWAITING_SCOPE: "bg-amber-100 text-amber-800 border-amber-400",
  PLANNING:       "bg-blue-100 text-blue-700 border-blue-300 animate-pulse",
  AWAITING_PLAN:  "bg-amber-100 text-amber-800 border-amber-400",
  IN_PROGRESS:    "bg-indigo-100 text-indigo-700 border-indigo-300 animate-pulse",
  VALIDATING:     "bg-violet-100 text-violet-700 border-violet-300 animate-pulse",
  BLOCKED:        "bg-red-100 text-red-700 border-red-400",
  PR_OPEN:        "bg-purple-100 text-purple-700 border-purple-300",
  STALLED:        "bg-yellow-100 text-yellow-800 border-yellow-400",
  RESOLVED:       "bg-green-100 text-green-700 border-green-300",
  ABANDONED:      "bg-gray-100 text-gray-500 border-gray-200",
};

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high:     "bg-orange-500 text-white",
  medium:   "bg-yellow-500 text-white",
  low:      "bg-blue-500 text-white",
  info:     "bg-gray-400 text-white",
};

const STATUS_ICONS: Record<string, string> = {
  DISCOVERED:     "○",
  ANALYZING:      "⟳",
  AWAITING_SCOPE: "👀",
  PLANNING:       "⟳",
  AWAITING_PLAN:  "📋",
  IN_PROGRESS:    "⟳",
  VALIDATING:     "⟳",
  BLOCKED:        "⚠",
  PR_OPEN:        "⤴",
  STALLED:        "⏸",
  RESOLVED:       "✓",
  ABANDONED:      "✕",
};

export function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_STYLES[status] ?? "bg-gray-100 text-gray-600 border-gray-200";
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold rounded-full border ${cls}`}>
      <span>{STATUS_ICONS[status] ?? "·"}</span>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const cls = SEVERITY_STYLES[severity.toLowerCase()] ?? "bg-gray-400 text-white";
  return (
    <span className={`inline-flex px-2 py-0.5 text-xs font-bold rounded ${cls}`}>
      {severity.toUpperCase()}
    </span>
  );
}

export function CvssBadge({ score }: { score: number | null | undefined }) {
  if (score == null) return <span className="text-gray-400 tabular-nums">N/A</span>;
  const color =
    score >= 9 ? "text-red-600" :
    score >= 7 ? "text-orange-500" :
    score >= 4 ? "text-yellow-600" : "text-blue-500";
  return <span className={`font-bold tabular-nums ${color}`}>{score.toFixed(1)}</span>;
}
