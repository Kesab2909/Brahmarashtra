"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Clock,
  FileText,
  PhoneCall,
  RefreshCw,
  Send,
  ShieldAlert,
  Trophy,
} from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import { ApprovalBadge } from "@/components/StatusBadges";
import {
  ApiError,
  approveFollowUp,
  bookDiscoveryCall,
  closeWonOpportunity,
  createProposal,
  fetchFollowUps,
  fetchOpportunities,
  fetchPipelineOverview,
  sendFollowUp,
} from "@/lib/api";
import type {
  FollowUpItem,
  OpportunityListItem,
  PackageTier,
  PipelineOverview,
} from "@/lib/types";

export default function PipelinePage() {
  const { authVersion } = useOperatorAuth();
  const [followUps, setFollowUps] = useState<FollowUpItem[]>([]);
  const [pipeline, setPipeline] = useState<PipelineOverview>({
    discovery_calls: [],
    proposals: [],
    projects: [],
    clients: [],
    outcomes: [],
  });
  const [opportunities, setOpportunities] = useState<OpportunityListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{
    type: "ok" | "error";
    text: string;
  } | null>(null);

  const [selectedOppId, setSelectedOppId] = useState("");
  const [packageTier, setPackageTier] = useState<PackageTier>("founding");
  const [expandedBriefId, setExpandedBriefId] = useState<string | null>(null);
  const [expandedSowId, setExpandedSowId] = useState<string | null>(null);

  const [revenueUsd, setRevenueUsd] = useState("500");
  const [hoursSpent, setHoursSpent] = useState("5");
  const [targetRepo, setTargetRepo] = useState("");
  const [prUrl, setPrUrl] = useState("");
  const [verificationPassed, setVerificationPassed] = useState(true);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [fu, pipe, oppRes] = await Promise.all([
        fetchFollowUps(),
        fetchPipelineOverview(),
        fetchOpportunities({ limit: 100 }),
      ]);
      setFollowUps(fu);
      setPipeline(pipe);
      setOpportunities(oppRes.items);
      if (!selectedOppId && oppRes.items.length > 0) {
        setSelectedOppId(oppRes.items[0].id);
      }
    } catch (err) {
      setFeedback({
        type: "error",
        text:
          err instanceof ApiError ? err.message : "Failed to load pipeline state.",
      });
    } finally {
      setLoading(false);
    }
  }, [selectedOppId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, authVersion]);

  async function handleApproveFollowUp(id: string) {
    setBusy(true);
    setFeedback(null);
    try {
      await approveFollowUp(id);
      setFeedback({ type: "ok", text: "Follow-up approved. Ready for Step 2 dispatch." });
      await loadAll();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to approve follow-up.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleSendFollowUp(id: string) {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await sendFollowUp(id);
      setFeedback({
        type: "ok",
        text: `Follow-up sent (${res.dispatch_mode}).`,
      });
      await loadAll();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to send follow-up.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleBookCall() {
    if (!selectedOppId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const call = await bookDiscoveryCall(selectedOppId, { package_tier: packageTier });
      setExpandedBriefId(call.id);
      setFeedback({
        type: "ok",
        text: `Booked discovery call for ${call.company_name} with 1-page technical brief.`,
      });
      await loadAll();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to book discovery call.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateProposal() {
    if (!selectedOppId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const prop = await createProposal(selectedOppId, { package_tier: packageTier });
      setExpandedSowId(prop.id);
      setFeedback({
        type: "ok",
        text: `Generated $${prop.amount_usd} SOW proposal for ${prop.company_name}.`,
      });
      await loadAll();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to create proposal.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleCloseWon(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOppId) return;
    setBusy(true);
    setFeedback(null);
    try {
      await closeWonOpportunity(selectedOppId, {
        revenue_usd: Number(revenueUsd) || 500,
        hours_spent: Number(hoursSpent) || 5,
        target_repo: targetRepo.trim() || undefined,
        pr_url: prUrl.trim() || undefined,
        verification_passed: verificationPassed,
      });
      setFeedback({
        type: "ok",
        text: "Closed-won recorded: Client, Project, and Outcome persisted.",
      });
      setTargetRepo("");
      setPrUrl("");
      await loadAll();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Close-won failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Follow-Ups, Calls, Proposals &amp; Delivery Pipeline
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Human-gated Day-3/7/11 follow-ups, 1-page pre-call briefs, locked SOWs, and PR delivery.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {feedback && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-xs ${
            feedback.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          }`}
        >
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>{feedback.text}</span>
        </div>
      )}

      <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-[260px] flex-1">
            <label className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Target Opportunity
            </label>
            <select
              value={selectedOppId}
              onChange={(e) => setSelectedOppId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              {opportunities.length === 0 ? (
                <option value="">No opportunities available</option>
              ) : (
                opportunities.map((opp) => (
                  <option key={opp.id} value={opp.id}>
                    {opp.company.name} ({opp.company.canonical_domain}) — {opp.status}
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="w-56">
            <label className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Locked SOW Tier
            </label>
            <select
              value={packageTier}
              onChange={(e) => setPackageTier(e.target.value as PackageTier)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="founding">Founding Offer ($500)</option>
              <option value="partner_wholesale">Partner Wholesale ($350)</option>
              <option value="standard">Standard Sprint ($699)</option>
            </select>
          </div>

          <div className="flex flex-wrap items-end gap-2 pt-4">
            <button
              type="button"
              disabled={busy || !selectedOppId}
              onClick={() => void handleBookCall()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
            >
              <PhoneCall className="h-3.5 w-3.5" />
              Book Call + Brief
            </button>

            <button
              type="button"
              disabled={busy || !selectedOppId}
              onClick={() => void handleGenerateProposal()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
            >
              <FileText className="h-3.5 w-3.5" />
              Generate SOW Proposal
            </button>
          </div>
        </div>

        <form
          onSubmit={handleCloseWon}
          className="grid gap-3 border-t border-slate-800 pt-4 md:grid-cols-6"
        >
          <input
            type="number"
            min={1}
            step={1}
            value={revenueUsd}
            onChange={(e) => setRevenueUsd(e.target.value)}
            placeholder="Revenue USD"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <input
            type="number"
            min={0.5}
            step={0.5}
            value={hoursSpent}
            onChange={(e) => setHoursSpent(e.target.value)}
            placeholder="Hours Spent"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <input
            type="text"
            value={targetRepo}
            onChange={(e) => setTargetRepo(e.target.value)}
            placeholder="org/target-repo"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <input
            type="url"
            value={prUrl}
            onChange={(e) => setPrUrl(e.target.value)}
            placeholder="https://github.com/.../pull/1"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <label className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={verificationPassed}
              onChange={(e) => setVerificationPassed(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900"
            />
            IAM Verified
          </label>
          <button
            type="submit"
            disabled={busy || !selectedOppId}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40"
          >
            <Trophy className="h-3.5 w-3.5" />
            Close Won
          </button>
        </form>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Clock className="h-4 w-4 text-amber-400" />
            Day-3 / Day-7 / Day-11 Follow-Up Queue ({followUps.length})
          </h2>
          <span className="font-mono text-[11px] text-slate-400">
            2-STEP HUMAN GATE ENFORCED
          </span>
        </div>

        {followUps.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-400">
            No follow-ups scheduled yet. Sending an initial outreach message schedules Day-3, Day-7, and Day-11 drafts automatically.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {followUps.map((fu) => (
              <div
                key={fu.id}
                className="flex flex-col gap-3 px-5 py-4 lg:flex-row lg:items-center lg:justify-between"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      STEP {fu.step_number}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">
                      {fu.company_name}
                    </span>
                    <ApprovalBadge status={fu.approval_status} />
                    <span className="font-mono text-[11px] text-slate-500">
                      Due: {new Date(fu.scheduled_for).toLocaleDateString()}
                    </span>
                  </div>
                  <p className="max-w-3xl text-xs text-slate-300">{fu.body_text}</p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={
                      busy ||
                      fu.approval_status === "APPROVED" ||
                      fu.approval_status === "SENT" ||
                      fu.approval_status === "REJECTED"
                    }
                    onClick={() => void handleApproveFollowUp(fu.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-40"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    1. Approve
                  </button>

                  <button
                    type="button"
                    disabled={busy || fu.approval_status !== "APPROVED"}
                    onClick={() => void handleSendFollowUp(fu.id)}
                    className="inline-flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
                  >
                    <Send className="h-3.5 w-3.5" />
                    2. Send
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="grid gap-4 lg:grid-cols-3">
        <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
            Discovery Calls ({pipeline.discovery_calls.length})
          </h3>
          {pipeline.discovery_calls.map((call) => (
            <div
              key={call.id}
              className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-100">{call.company_name}</span>
                <span className="font-mono text-[10px] text-cyan-300">
                  {call.outcome ?? "SCHEDULED"}
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  setExpandedBriefId(expandedBriefId === call.id ? null : call.id)
                }
                className="text-[11px] font-medium text-emerald-400 hover:underline"
              >
                {expandedBriefId === call.id ? "Hide Brief" : "View 1-Page Brief"}
              </button>
              {expandedBriefId === call.id && (
                <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                  {call.pre_call_brief_md}
                </pre>
              )}
            </div>
          ))}
        </section>

        <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
            Proposals &amp; SOWs ({pipeline.proposals.length})
          </h3>
          {pipeline.proposals.map((prop) => (
            <div
              key={prop.id}
              className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-100">{prop.company_name}</span>
                <span className="font-mono text-emerald-300">
                  ${prop.amount_usd.toFixed(0)} · {prop.status}
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  setExpandedSowId(expandedSowId === prop.id ? null : prop.id)
                }
                className="text-[11px] font-medium text-emerald-400 hover:underline"
              >
                {expandedSowId === prop.id ? "Hide SOW" : "Inspect Locked SOW"}
              </button>
              {expandedSowId === prop.id && (
                <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                  {prop.sow_markdown}
                </pre>
              )}
            </div>
          ))}
        </section>

        <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
            Client Delivery Projects ({pipeline.projects.length})
          </h3>
          {pipeline.projects.map((proj) => (
            <div
              key={proj.id}
              className="space-y-1 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-100">{proj.company_name}</span>
                <span
                  className={`font-mono text-[10px] ${
                    proj.verification_passed ? "text-emerald-300" : "text-amber-300"
                  }`}
                >
                  {proj.status}
                </span>
              </div>
              {proj.target_repo && (
                <div className="font-mono text-[11px] text-cyan-300">
                  {proj.target_repo}
                </div>
              )}
              {proj.pr_url && (
                <a
                  href={proj.pr_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block truncate font-mono text-[11px] text-slate-400 hover:underline"
                >
                  {proj.pr_url}
                </a>
              )}
            </div>
          ))}
        </section>
      </div>
    </div>
  );
}
