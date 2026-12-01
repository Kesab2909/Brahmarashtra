"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  Briefcase,
  CheckSquare,
  Handshake,
  KeyRound,
  LayoutDashboard,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { ReactNode } from "react";

import { useOperatorAuth } from "./AuthProvider";

interface NavItem {
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
  phaseBadge?: string;
}

const PRIMARY_NAV: NavItem[] = [
  { href: "/", label: "Executive Overview", icon: LayoutDashboard },
  { href: "/feed", label: "Opportunity Feed", icon: Radar },
  { href: "/outreach", label: "Outreach Workspace", icon: CheckSquare },
  { href: "/scorer", label: "YAML Blast-Radius Scorer", icon: ShieldAlert },
];

const PHASE_11_NAV: NavItem[] = [
  { href: "/partners", label: "Partnerships", icon: Handshake },
  { href: "/pipeline", label: "Deal Pipeline", icon: Briefcase },
  { href: "/analytics", label: "Source Analytics", icon: BarChart3 },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { openLoginModal, lockSession } = useOperatorAuth();

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-950 lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-800 px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-400">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-slate-100">
              BRAHMĀSTRA
            </div>
            <div className="font-mono text-[10px] uppercase tracking-widest text-emerald-400">
              Engine A // Ops
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-6 p-4">
          <div className="space-y-1">
            <div className="px-2.5 pb-1 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Acquisition Core
            </div>
            {PRIMARY_NAV.map((item) => {
              const active =
                item.href === "/"
                  ? pathname === "/"
                  : pathname.startsWith(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    active
                      ? "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border border-transparent text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>

          <div className="space-y-1">
            <div className="px-2.5 pb-1 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Lifecycle CRM
            </div>
            {PHASE_11_NAV.map((item) => {
              const active = pathname.startsWith(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`flex items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    active
                      ? "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border border-transparent text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                </Link>
              );
            })}
          </div>
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-400">
          <div className="flex items-center gap-2 font-mono text-[11px] text-emerald-400">
            <Activity className="h-3.5 w-3.5" />
            <span>HUMAN-IN-THE-LOOP ARMED</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">
            AWS + GitHub Actions Hardening
          </p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-slate-950/90 px-4 backdrop-blur lg:px-8">
          <div className="flex items-center gap-3">
            <span className="font-mono text-xs text-slate-400">
              SINGLE-OPERATOR COMMAND CENTER
            </span>
            <div className="flex flex-wrap items-center gap-1 lg:hidden">
              {[...PRIMARY_NAV, ...PHASE_11_NAV].map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`rounded px-2 py-1 text-xs ${
                    pathname === item.href
                      ? "bg-emerald-500/15 text-emerald-300"
                      : "text-slate-400 hover:text-slate-100"
                  }`}
                >
                  {item.label}
                </Link>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={openLoginModal}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800"
            >
              <KeyRound className="h-3.5 w-3.5 text-emerald-400" />
              <span>Operator Auth</span>
            </button>
            <button
              type="button"
              onClick={() => void lockSession()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-400 hover:border-slate-700 hover:text-slate-200"
              title="Clear session cookie & token"
            >
              <Lock className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8">{children}</main>
      </div>
    </div>
  );
}
