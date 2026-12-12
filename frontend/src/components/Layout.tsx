import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  BarChart3,
  BellRing,
  BookOpen,
  BrainCircuit,
  Database,
  FileDown,
  GitBranch,
  History,
  LayoutDashboard,
  Menu,
  Radio,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { api } from "../api";
import { useAnalysis } from "../context/AnalysisContext";

const NAV = [
  { to: "/", label: "Security Overview", icon: LayoutDashboard },
  { to: "/datasets", label: "Dataset Analysis", icon: Database },
  { to: "/live", label: "Live Monitoring", icon: Radio },
  { to: "/detection", label: "Threat Detection", icon: ScanSearch },
  { to: "/anomalies", label: "Unknown Anomalies", icon: Sparkles },
  { to: "/alerts", label: "Investigation Alerts", icon: BellRing },
  { to: "/explain", label: "Explainable AI", icon: BrainCircuit },
  { to: "/graph", label: "Network Graph", icon: GitBranch },
  { to: "/reports", label: "Reports", icon: FileDown },
  { to: "/about", label: "How It Works", icon: BookOpen },
  { to: "/history", label: "Analysis History", icon: History },
  { to: "/performance", label: "Model Performance", icon: BarChart3 },
];

export default function Layout() {
  const [open, setOpen] = useState(false);
  const [online, setOnline] = useState<boolean | null>(null);
  const { summaries, selectedId, selectAnalysis } = useAnalysis();

  useEffect(() => {
    api
      .health()
      .then(() => setOnline(true))
      .catch(() => setOnline(false));
  }, []);

  return (
    <div className="min-h-screen lg:flex">
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-72 shrink-0 border-r border-line/70 bg-panel/95 backdrop-blur-xl transition-transform lg:static lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between px-5 py-5">
          <NavLink to="/" className="flex items-center gap-3" onClick={() => setOpen(false)}>
            <span className="grid h-10 w-10 place-items-center rounded-xl border border-accent/30 bg-accent/10 text-accent shadow-glow">
              <ShieldCheck className="h-5 w-5" />
            </span>
            <div>
              <p className="text-base font-extrabold tracking-tight">NetSentry AI</p>
              <p className="text-[10px] uppercase tracking-[0.18em] text-muted">Security Analytics</p>
            </div>
          </NavLink>
          <button className="text-muted lg:hidden" onClick={() => setOpen(false)} aria-label="Close menu">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="px-4 pb-4">
          <label className="label mb-1.5 block">Active analysis</label>
          <select
            className="input text-xs"
            value={selectedId ?? ""}
            onChange={(event) => selectAnalysis(event.target.value ? Number(event.target.value) : null)}
          >
            <option value="">No analysis selected</option>
            {summaries
              .filter((item) => item.status === "completed")
              .map((item) => (
                <option key={item.id} value={item.id}>
                  #{item.id} · {item.dataset_name ?? `Dataset ${item.dataset_id}`}
                </option>
              ))}
          </select>
        </div>

        <nav className="space-y-1 px-3 pb-6">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={() => setOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition-colors ${
                  isActive
                    ? "bg-accent/10 text-accent font-semibold"
                    : "text-muted hover:bg-panel2 hover:text-ink"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="mx-4 mt-2 rounded-xl border border-line/70 bg-panel2/60 p-3 text-[11px] text-muted">
          <div className="flex items-center gap-2">
            <Activity className={`h-3.5 w-3.5 ${online ? "text-emerald-400" : "text-rose-400"}`} />
            API {online === null ? "checking…" : online ? "connected" : "offline"}
          </div>
          <p className="mt-1.5 leading-relaxed">
            Hybrid detection + SHAP explanations. Anomalies are investigation leads, not confirmed attacks.
          </p>
        </div>
      </aside>

      {open && <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setOpen(false)} />}

      <div className="min-w-0 flex-1">
        <header className="flex items-center justify-between border-b border-line/60 bg-base/70 px-4 py-3 backdrop-blur lg:px-8">
          <div className="flex items-center gap-3">
            <button className="text-muted lg:hidden" onClick={() => setOpen(true)} aria-label="Open menu">
              <Menu className="h-5 w-5" />
            </button>
            <p className="text-xs text-muted">
              Explainable hybrid intrusion detection · Cross-dataset behavioural analysis
            </p>
          </div>
          <div className="hidden items-center gap-2 sm:flex">
            <span className={`h-2 w-2 rounded-full ${online ? "bg-emerald-400" : "bg-rose-400"}`} />
            <span className="text-[11px] uppercase tracking-wider text-muted">
              {online ? "System online" : "Backend offline"}
            </span>
          </div>
        </header>
        <main className="mx-auto max-w-[1500px] px-4 py-6 lg:px-8 lg:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
