"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Clock,
  DollarSign,
  RefreshCw,
  ShieldAlert,
  TrendingUp,
  Trophy,
} from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import { ApiError, fetchAnalyticsOverview } from "@/lib/api";
import type { AnalyticsOverview } from "@/lib/types";

export default function AnalyticsPage() {
  const { authVersion } = useOperatorAuth();
  const [data, setData] = useState<AnalyticsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      setData(await fetchAnalyticsOverview());
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError ? err.message : "Failed to load analytics.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics, authVersion]);

  const maxFunnel = Math.max(
    1,
    ...(data?.funnel.map((stage) => stage.count) ?? [1]),
  );

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Acquisition Analytics &amp; Source ROI
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Conversion funnel velocity, per-channel precision/conversion rates, and effective hourly rate.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAnalytics()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between font-mono text-xs uppercase text-slate-400">
            <span>Effective Hourly Rate</span>
            <TrendingUp className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-emerald-300">
            {data ? `$${data.effective_hourly_rate.toFixed(2)}/hr` : "—"}
          </div>
          <p className="mt-1 text-xs text-slate-500">revenue_usd / hours_spent</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between font-mono text-xs uppercase text-slate-400">
            <span>Total Revenue</span>
            <DollarSign className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-slate-100">
            {data ? `$${data.total_revenue_usd.toFixed(2)}` : "—"}
          </div>
          <p className="mt-1 text-xs text-slate-500">Recorded across outcomes</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between font-mono text-xs uppercase text-slate-400">
            <span>Total Hours Spent</span>
            <Clock className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-slate-100">
            {data ? `${data.total_hours_spent.toFixed(1)}h` : "—"}
          </div>
          <p className="mt-1 text-xs text-slate-500">Delivery engineering effort</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between font-mono text-xs uppercase text-slate-400">
            <span>Closed-Won Deals</span>
            <Trophy className="h-4 w-4 text-violet-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-slate-100">
            {data ? data.won_deals_count : "—"}
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Out of {data?.total_opportunities ?? 0} total opportunities
          </p>
        </div>
      </div>

      <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <h2 className="text-sm font-semibold text-slate-100">
          Acquisition Conversion Funnel
        </h2>
        <div className="space-y-3">
          {(data?.funnel ?? []).map((item) => {
            const pct = Math.round((item.count / maxFunnel) * 100);
            return (
              <div key={item.stage} className="space-y-1">
                <div className="flex justify-between font-mono text-xs">
                  <span className="text-slate-300">{item.stage}</span>
                  <span className="font-bold text-emerald-300">{item.count}</span>
                </div>
                <div className="h-2.5 overflow-hidden rounded-full bg-slate-950">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-emerald-600 to-cyan-500"
                    style={{ width: `${Math.max(item.count > 0 ? 6 : 0, pct)}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-100">
            Source Channel Precision &amp; Conversion ROI
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3">Channel</th>
                <th className="px-4 py-3">Tier</th>
                <th className="px-4 py-3">Opps</th>
                <th className="px-4 py-3">Qualified (A/B)</th>
                <th className="px-4 py-3">Won</th>
                <th className="px-4 py-3">Precision</th>
                <th className="px-4 py-3">Conversion</th>
                <th className="px-4 py-3 text-right">Revenue</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(data?.channels ?? []).map((ch) => (
                <tr key={ch.channel_code} className="hover:bg-slate-900/80">
                  <td className="px-4 py-3">
                    <div className="font-mono font-semibold text-slate-100">
                      {ch.channel_code}
                    </div>
                    <div className="text-[11px] text-slate-400">{ch.channel_name}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">T{ch.tier}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">
                    {ch.opportunities_count}
                  </td>
                  <td className="px-4 py-3 font-mono text-cyan-300">
                    {ch.qualified_count}
                  </td>
                  <td className="px-4 py-3 font-mono text-emerald-300">
                    {ch.won_count}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">
                    {(ch.precision_rate * 100).toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">
                    {(ch.conversion_rate * 100).toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 text-right font-mono font-semibold text-emerald-300">
                    ${ch.revenue_usd.toFixed(2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
