import { NavLink } from "react-router-dom";

const NAV = [
  { to: "/repositories", icon: "📦", label: "Repositories" },
  { to: "/issues",       icon: "🔍", label: "Issues"       },
  { to: "/progress",     icon: "📊", label: "Progress"     },
  { to: "/settings",     icon: "⚙️",  label: "Settings"    },
];

export function Layout({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex h-screen overflow-hidden">
      {/* Sidebar */}
      <aside className="w-56 flex-shrink-0 bg-sidebar flex flex-col">
        {/* Logo */}
        <div className="px-5 py-5 border-b border-slate-700">
          <div className="flex items-center gap-2">
            <span className="text-2xl">🛡️</span>
            <div>
              <div className="text-white font-bold text-sm tracking-wide">VAR</div>
              <div className="text-slate-400 text-[10px] uppercase tracking-widest">Vuln Remediation</div>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav className="flex-1 px-3 py-4 space-y-0.5">
          {NAV.map(({ to, icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-slate-700 text-white"
                    : "text-slate-400 hover:text-white hover:bg-slate-800"
                }`
              }
            >
              <span className="text-base">{icon}</span>
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="px-5 py-3 border-t border-slate-700 text-[10px] text-slate-500">
          VAR v1.0 · Multi-agent
        </div>
      </aside>

      {/* Content */}
      <main className="flex-1 overflow-y-auto bg-gray-50">
        {children}
      </main>
    </div>
  );
}
