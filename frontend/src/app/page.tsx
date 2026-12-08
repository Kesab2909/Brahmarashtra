"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  Flame,
  Radar,
  RefreshCw,
  Send,
  ShieldAlert,
} from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import {
  ScoreBreakdownBar,
  StatusBadge,
  TierBadge,
} from "@/components/StatusBadges";
import {
  ApiError,
  fetchOpportunities,
  fetchOutreachQueue,
  runDiscoverySweep,
} from "@/lib/api";
import type { OpportunityListItem } from "@/lib/types";

interface DashboardMetrics {
  priorityACount: number;
  priorityBCount: number;
  pendingApprovalsCount: number;
  sentOutreachCount: number;
  topPriorityALeads: OpportunityListItem[];
}

export default function ExecutiveOverviewPage() {
  const { authVersion } = useOperatorAuth();
  const [metrics, setMetrics] = useState<DashboardMetrics>({
    priorityACount: 0,
    priorityBCount: 0,
    pendingApprovalsCount: 0,
    sentOutreachCount: 0,
    topPriorityALeads: [],
  });
  const [loading, setLoading] = useState(true);
  const [runningDiscovery, setRunningDiscovery] = useState(false);
  const [discoveryNotice, setDiscoveryNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleRunDiscovery() {
    setRunningDiscovery(true);
    setDiscoveryNotice(null);
    setErrorMsg(null);
    try {
      const res = await runDiscoverySweep();
      setDiscoveryNotice(res.message || "Discovery sweep queued across all connectors.");
      await loadOverview();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : "Failed to start discovery sweep.");
    } finally {
      setRunningDiscovery(false);
    }
  }

  async function loadOverview() {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [tierA, tierB, sentOpps, queue] = await Promise.all([
        fetchOpportunities({ priority_tier: "A", limit: 10 }),
        fetchOpportunities({ priority_tier: "B", limit: 1 }),
        fetchOpportunities({ status: "OUTREACH_SENT", limit: 1 }),
        fetchOutreachQueue(),
      ]);
      const pendingApprovals = queue.filter(
        (item) => item.message.approval_status === "PENDING_APPROVAL",
      ).length;

      setMetrics({
        priorityACount: tierA.total,
        priorityBCount: tierB.total,
        pendingApprovalsCount: pendingApprovals,
        sentOutreachCount: sentOpps.total,
        topPriorityALeads: tierA.items,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setErrorMsg("Operator authentication required to load acquisition metrics.");
      } else if (err instanceof Error) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg("Failed to fetch executive overview.");
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadOverview();
  }, [authVersion]);

  const cards = [
    {
      label: "Priority A Leads",
      value: metrics.priorityACount,
      hint: "Composite score >= 72",
      icon: Flame,
      accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/10",
    },
    {
      label: "Priority B Leads",
      value: metrics.priorityBCount,
      hint: "Composite score 52 – 71.9",
      icon: CheckCircle2,
      accent: "text-cyan-400 border-cyan-500/30 bg-cyan-500/10",
    },
    {
      label: "Pending Approvals",
      value: metrics.pendingApprovalsCount,
      hint: "Awaiting human gate",
      icon: Clock,
      accent: "text-amber-400 border-amber-500/30 bg-amber-500/10",
    },
    {
      label: "Sent Outreach",
      value: metrics.sentOutreachCount,
      hint: "Human-approved dispatches",
      icon: Send,
      accent: "text-violet-400 border-violet-500/30 bg-violet-500/10",
    },
  ];

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Executive Acquisition Overview
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Evidence-backed intent pipeline for AWS + GitHub Actions Security Hardening.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleRunDiscovery()}
            disabled={runningDiscovery}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            <Radar className={`h-3.5 w-3.5 ${runningDiscovery ? "animate-spin" : ""}`} />
            {runningDiscovery ? "Running..." : "Run Discovery"}
          </button>
          <button
            type="button"
            onClick={() => void loadOverview()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <Link
            href="/outreach"
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Open Approval Workspace
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      {discoveryNotice && (
        <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{discoveryNotice}</span>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs uppercase tracking-wider text-slate-400">
                  {card.label}
                </span>
                <span className={`rounded-lg border p-2 ${card.accent}`}>
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-3 font-mono text-3xl font-bold text-slate-100">
                {loading ? "—" : card.value}
              </div>
              <p className="mt-1 text-xs text-slate-500">{card.hint}</p>
            </div>
          );
        })}
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Top Priority A Opportunities
            </h2>
            <p className="text-xs text-slate-400">
              Highest-intent prospects ready for evidence review and 3-angle outreach.
            </p>
          </div>
          <Link
            href="/feed?priority_tier=A"
            className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            View full feed →
          </Link>
        </div>

        {loading ? (
          <div className="p-8 text-center font-mono text-xs text-slate-500">
            Loading Priority A opportunities...
          </div>
        ) : metrics.topPriorityALeads.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">
            No Priority A opportunities recorded yet. Run discovery or inspect the{" "}
            <Link href="/feed" className="text-emerald-400 underline">
              Opportunity Feed
            </Link>
            .
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {metrics.topPriorityALeads.map((opp) => (
              <div
                key={opp.id}
                className="flex flex-col gap-4 px-5 py-4 transition-colors hover:bg-slate-900 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-sm font-semibold text-slate-100">
                      {opp.company.name}
                    </span>
                    <span className="font-mono text-xs text-slate-400">
                      {opp.company.canonical_domain}
                    </span>
                    <TierBadge tier={opp.priority_tier} />
                    <StatusBadge status={opp.status} />
                  </div>
                  <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-slate-400">
                    <span>
                      Score:{" "}
                      <strong className="text-emerald-300">
                        {opp.total_score?.toFixed(2) ?? "—"}
                      </strong>
                    </span>
                    <span>Signals: {opp.signals.length}</span>
                    <span>Evidence: {opp.evidence_count}</span>
                    <span>
                      Demo:{" "}
                      <code className="text-slate-300">
                        {opp.recommended_demo_module ?? "—"}
                      </code>
                    </span>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-4">
                  <ScoreBreakdownBar opportunity={opp} />
                  <Link
                    href={`/feed?id=${opp.id}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Inspect &amp; Draft
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
