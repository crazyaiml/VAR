import type { AuditEvent } from "../api/client";
import { StatusBadge } from "./StatusBadge";

const AGENT_EVENTS = new Set([
  "ANALYZING", "PLANNING", "IN_PROGRESS", "VALIDATING",
]);

const HIL_EVENTS = new Set([
  "AWAITING_SCOPE", "AWAITING_PLAN", "BLOCKED",
]);

export function Timeline({ events }: { events: AuditEvent[] }) {
  if (!events.length) return <p className="text-sm text-gray-400">No events yet.</p>;

  return (
    <ol className="relative">
      {events.map((e, i) => {
        const isHil   = HIL_EVENTS.has(e.event);
        const isAgent = AGENT_EVENTS.has(e.event);
        const isLast  = i === events.length - 1;

        return (
          <li key={i} className="flex gap-4 pb-6 relative">
            {/* line */}
            {!isLast && (
              <div className="absolute left-[11px] top-6 bottom-0 w-px bg-gray-200" />
            )}

            {/* dot */}
            <div className="flex-shrink-0 mt-0.5">
              <div
                className={`w-6 h-6 rounded-full flex items-center justify-center text-[10px] font-bold border-2
                  ${isHil   ? "bg-amber-100 border-amber-400 text-amber-700" :
                    isAgent ? "bg-blue-100 border-blue-400 text-blue-700" :
                              "bg-white border-gray-300 text-gray-500"}`}
              >
                {isHil ? "👤" : isAgent ? "🤖" : "·"}
              </div>
            </div>

            {/* content */}
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <StatusBadge status={e.event} />
                <span className="text-xs text-gray-400">
                  {new Date(e.ts).toLocaleString()}
                  {e.actor && e.actor !== "system" && (
                    <span className="ml-1 text-indigo-500 font-medium">by {e.actor}</span>
                  )}
                </span>
              </div>
              {e.data && Object.keys(e.data).length > 0 && (
                <details className="mt-1">
                  <summary className="text-[11px] text-gray-400 cursor-pointer hover:text-gray-600">
                    data
                  </summary>
                  <pre className="mt-1 text-[11px] bg-gray-50 border border-gray-100 rounded p-2 overflow-x-auto text-gray-600">
                    {JSON.stringify(e.data, null, 2)}
                  </pre>
                </details>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
