"use client";

import Link from "next/link";
import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileText,
  Printer,
  Save,
  Send,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import {
  ApprovalBadge,
  SeverityBadge,
  TierBadge,
} from "@/components/StatusBadges";
import {
  ApiError,
  approveOutreachDraft,
  countWords,
  editOutreachDraft,
  fetchOpportunityDetail,
  fetchOutreachQueue,
  generateOutreachSow,
  rejectOutreachDraft,
  sendOutreachDraft,
} from "@/lib/api";
import type {
  OutreachQueueItem,
  OutreachSowResponse,
  PackageTier,
  TechnicalFindingItem,
} from "@/lib/types";

interface CompanyGroup {
  opportunityId: string;
  companyName: string;
  canonicalDomain: string;
  priorityTier: OutreachQueueItem["opportunity_priority_tier"];
  totalScore: number | null;
  items: OutreachQueueItem[];
}

function formatAngleTabLabel(workflowType: string, rank: number): string {
  const lower = workflowType.toLowerCase();
  if (lower.includes("angle_1") || lower.includes("direct")) {
    return "Angle 1: Direct Technical";
  }
  if (lower.includes("angle_2") || lower.includes("friction")) {
    return "Angle 2: Zero-Friction PR";
  }
  if (lower.includes("angle_3") || lower.includes("compliance")) {
    return "Angle 3: Compliance / Enterprise";
  }
  return `Angle ${rank}: ${workflowType}`;
}

function OutreachWorkspaceContent() {
  const { authVersion } = useOperatorAuth();
  const [queue, setQueue] = useState<OutreachQueueItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedOppId, setSelectedOppId] = useState<string | null>(null);
  const [selectedMessageId, setSelectedMessageId] = useState<string | null>(null);

  const [subjectInput, setSubjectInput] = useState("");
  const [bodyInput, setBodyInput] = useState("");
  const [findings, setFindings] = useState<TechnicalFindingItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [sowBusy, setSowBusy] = useState(false);
  const [sowModal, setSowModal] = useState<OutreachSowResponse | null>(null);
  const [sowCopied, setSowCopied] = useState(false);
  const [feedback, setFeedback] = useState<{
    type: "ok" | "error";
    text: string;
  } | null>(null);

  const loadQueue = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchOutreachQueue();
      setQueue(data);
    } catch (err) {
      setFeedback({
        type: "error",
        text:
          err instanceof ApiError
            ? err.message
            : "Failed to load outreach approval queue.",
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue, authVersion]);

  const groups: CompanyGroup[] = useMemo(() => {
    const map = new Map<string, CompanyGroup>();
    for (const item of queue) {
      let grp = map.get(item.opportunity_id);
      if (!grp) {
        grp = {
          opportunityId: item.opportunity_id,
          companyName: item.company.name,
          canonicalDomain: item.company.canonical_domain,
          priorityTier: item.opportunity_priority_tier,
          totalScore: item.opportunity_total_score,
          items: [],
        };
        map.set(item.opportunity_id, grp);
      }
      grp.items.push(item);
    }
    for (const grp of map.values()) {
      grp.items.sort(
        (a, b) => a.message.candidate_rank - b.message.candidate_rank,
      );
    }
    return Array.from(map.values());
  }, [queue]);

  const activeGroup = useMemo(() => {
    if (groups.length === 0) return null;
    return groups.find((g) => g.opportunityId === selectedOppId) ?? groups[0];
  }, [groups, selectedOppId]);

  const activeItem = useMemo(() => {
    if (!activeGroup) return null;
    return (
      activeGroup.items.find((i) => i.message.id === selectedMessageId) ??
      activeGroup.items[0] ??
      null
    );
  }, [activeGroup, selectedMessageId]);

  useEffect(() => {
    if (activeItem) {
      setSubjectInput(activeItem.message.subject_line ?? "");
      setBodyInput(activeItem.message.body_text);
    }
  }, [activeItem]);

  useEffect(() => {
    if (!activeGroup) {
      setFindings([]);
      return;
    }
    let cancelled = false;
    void fetchOpportunityDetail(activeGroup.opportunityId)
      .then((detail) => {
        if (!cancelled) {
          setFindings(detail.technical_findings);
        }
      })
      .catch(() => {
        if (!cancelled) setFindings([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeGroup]);

  const referencedEvidence = useMemo(() => {
    if (!activeItem) return [];
    const citedSet = new Set(activeItem.message.grounded_evidence_ids);
    return activeItem.evidence.filter((ev) => citedSet.has(ev.id));
  }, [activeItem]);

  const wordCount = countWords(bodyInput);
  const overWordLimit = wordCount > 95;
  const hasUnsavedEdits = Boolean(
    activeItem &&
      (subjectInput !== (activeItem.message.subject_line ?? "") ||
        bodyInput !== activeItem.message.body_text),
  );

  async function handleSaveEdit() {
    if (!activeItem) return;
    setBusy(true);
    setFeedback(null);
    try {
      await editOutreachDraft(activeItem.message.id, {
        subject_line: subjectInput,
        body_text: bodyInput,
      });
      setFeedback({
        type: "ok",
        text: "Draft saved and passed deterministic grounding validation.",
      });
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to save draft.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove() {
    if (!activeItem) return;
    setBusy(true);
    setFeedback(null);
    try {
      await approveOutreachDraft(activeItem.message.id);
      setFeedback({
        type: "ok",
        text: "Draft human-approved. Step 2 (Send / Log Dispatch) is now unlocked.",
      });
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Approval failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleSend() {
    if (!activeItem) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await sendOutreachDraft(activeItem.message.id);
      setFeedback({
        type: "ok",
        text: `Outreach dispatched (${res.dispatch_mode}). Opportunity transitioned to ${res.opportunity_status}.`,
      });
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Send blocked or failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    if (!activeItem) return;
    setBusy(true);
    setFeedback(null);
    try {
      await rejectOutreachDraft(activeItem.message.id);
      setFeedback({
        type: "ok",
        text: "Draft rejected and removed from active approval queue.",
      });
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Reject failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateSow(packageTier?: PackageTier) {
    if (!activeItem) return;
    setSowBusy(true);
    setFeedback(null);
    setSowCopied(false);
    try {
      const res = await generateOutreachSow(activeItem.opportunity_id, packageTier);
      setSowModal(res);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to generate 1-page SOW.",
      });
    } finally {
      setSowBusy(false);
    }
  }

  async function handleCopySow() {
    if (!sowModal) return;
    try {
      await navigator.clipboard.writeText(sowModal.sow_markdown);
      setSowCopied(true);
      setTimeout(() => setSowCopied(false), 2000);
    } catch {
      setFeedback({
        type: "error",
        text: "Clipboard write blocked by browser permissions.",
      });
    }
  }

  function handlePrintSow() {
    if (!sowModal) return;
    const printWin = window.open("", "_blank", "width=860,height=920");
    if (!printWin) {
      window.print();
      return;
    }
    const escaped = sowModal.sow_markdown
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
    printWin.document.write(
      `<!doctype html><html><head><title>${sowModal.company_name} — 1-Page SOW</title>` +
        `<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:740px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.55;}pre{white-space:pre-wrap;font-family:inherit;font-size:13.5px;}</style>` +
        `</head><body><pre>${escaped}</pre></body></html>`,
    );
    printWin.document.close();
    printWin.focus();
    printWin.print();
  }

  return (
    <div className="mx-auto max-w-[1600px] space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Outreach Approval Workspace
          </h1>
          <p className="text-xs text-slate-400">
            Verify every cited artifact against immutable evidence before approving outbound dispatch.
          </p>
        </div>
        <Link
          href="/feed"
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Generate More from Feed →
        </Link>
      </div>

      {feedback && (
        <div
          className={`flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs ${
            feedback.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          }`}
        >
          {feedback.type === "ok" ? (
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      {loading ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center font-mono text-xs text-slate-500">
          Loading approval queue...
        </div>
      ) : groups.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-sm text-slate-400">
          Approval queue is empty. Open the{" "}
          <Link href="/feed" className="text-emerald-400 underline">
            Opportunity Feed
          </Link>{" "}
          and click <strong>Generate 3 Outreach Angles</strong> on a Priority A or B lead.
        </div>
      ) : (
        <div className="grid gap-4 xl:grid-cols-12">
          {/* LEFT PANE: Queue */}
          <section className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-3 xl:col-span-3">
            <div className="px-2 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Queue ({groups.length} companies)
            </div>
            <div className="space-y-2">
              {groups.map((grp) => {
                const isSelected = activeGroup?.opportunityId === grp.opportunityId;
                const leadMsg = grp.items[0].message;
                const wc = countWords(leadMsg.body_text);
                return (
                  <button
                    key={grp.opportunityId}
                    type="button"
                    onClick={() => {
                      setSelectedOppId(grp.opportunityId);
                      setSelectedMessageId(grp.items[0].message.id);
                      setFeedback(null);
                    }}
                    className={`w-full rounded-lg border p-3 text-left transition-colors ${
                      isSelected
                        ? "border-emerald-500/50 bg-emerald-500/10"
                        : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-slate-100">
                        {grp.companyName}
                      </span>
                      <TierBadge tier={grp.priorityTier} />
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-400">
                      {grp.canonicalDomain}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-1 font-mono text-[10px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          wc <= 95
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                            : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {wc} / 95 words
                      </span>
                      <span className="text-slate-400">
                        {grp.items.length} draft(s)
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* CENTER PANE: Grounded Evidence Inspector */}
          <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 xl:col-span-4">
            <div className="flex items-center justify-between">
              <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                Grounded Evidence Inspector
              </h2>
              {activeItem?.message.grounding_verified && (
                <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                  <ShieldCheck className="h-3 w-3" />
                  GROUNDING VERIFIED
                </span>
              )}
            </div>

            <div className="space-y-2.5">
              <div className="font-mono text-[11px] text-slate-400">
                Cited Evidence ({referencedEvidence.length})
              </div>
              {referencedEvidence.length === 0 ? (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                  No matching evidence rows found for cited IDs.
                </div>
              ) : (
                referencedEvidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                        {ev.evidence_scope}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {ev.id.slice(0, 8)}
                      </span>
                    </div>
                    <a
                      href={ev.source_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mt-2 inline-flex items-center gap-1 break-all font-mono text-[11px] text-cyan-400 hover:underline"
                    >
                      {ev.source_url}
                      <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                      {ev.raw_excerpt}
                    </pre>
                  </div>
                ))
              )}
            </div>

            {findings.length > 0 && (
              <div className="space-y-2 pt-2">
                <div className="font-mono text-[11px] text-slate-400">
                  Technical Findings ({findings.length})
                </div>
                {findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-slate-200">
                        {f.finding_type}
                      </span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    {(f.repo_name || f.file_path) && (
                      <div className="mt-1 font-mono text-[11px] text-cyan-300">
                        {f.repo_name} · {f.file_path}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* RIGHT PANE: 3-Angle Editor & Human Gate */}
          <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 xl:col-span-5">
            {activeGroup && activeItem && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {activeGroup.items.map((item) => {
                      const active = item.message.id === activeItem.message.id;
                      return (
                        <button
                          key={item.message.id}
                          type="button"
                          onClick={() => {
                            setSelectedMessageId(item.message.id);
                            setFeedback(null);
                          }}
                          className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                            active
                              ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                              : "border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200"
                          }`}
                        >
                          {formatAngleTabLabel(
                            item.message.workflow_type,
                            item.message.candidate_rank,
                          )}
                        </button>
                      );
                    })}
                  </div>
                  <ApprovalBadge status={activeItem.message.approval_status} />
                </div>

                {activeItem.message.selection_rationale && (
                  <p className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-400">
                    <strong className="text-slate-300">Rationale:</strong>{" "}
                    {activeItem.message.selection_rationale}
                  </p>
                )}

                <div className="space-y-3">
                  <div>
                    <label
                      htmlFor="outreach-subject"
                      className="mb-1 block font-mono text-[11px] uppercase tracking-wider text-slate-400"
                    >
                      Subject Line
                    </label>
                    <input
                      id="outreach-subject"
                      type="text"
                      value={subjectInput}
                      onChange={(e) => setSubjectInput(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <label
                        htmlFor="outreach-body"
                        className="font-mono text-[11px] uppercase tracking-wider text-slate-400"
                      >
                        Message Body
                      </label>
                      <span
                        className={`font-mono text-xs font-semibold ${
                          overWordLimit ? "text-rose-400" : "text-emerald-400"
                        }`}
                      >
                        {wordCount} / 95 words
                      </span>
                    </div>
                    <textarea
                      id="outreach-body"
                      rows={8}
                      value={bodyInput}
                      onChange={(e) => setBodyInput(e.target.value)}
                      className={`w-full rounded-lg border bg-slate-950 p-3 text-sm leading-relaxed text-slate-100 focus:outline-none ${
                        overWordLimit
                          ? "border-rose-500 focus:border-rose-400"
                          : "border-slate-700 focus:border-emerald-500"
                      }`}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleSaveEdit()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                    >
                      <Save className="h-3.5 w-3.5" />
                      Save Edit
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleReject()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      Reject
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={
                        busy ||
                        hasUnsavedEdits ||
                        activeItem.message.approval_status === "APPROVED"
                      }
                      onClick={() => void handleApprove()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-40"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      1. Approve Draft
                    </button>

                    <button
                      type="button"
                      disabled={
                        busy ||
                        hasUnsavedEdits ||
                        activeItem.message.approval_status !== "APPROVED"
                      }
                      onClick={() => void handleSend()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Send className="h-3.5 w-3.5" />
                      2. Send / Log Dispatch
                    </button>

                    <button
                      type="button"
                      disabled={sowBusy}
                      onClick={() => void handleGenerateSow()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-2 text-xs font-semibold text-indigo-300 hover:bg-indigo-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <FileText className="h-3.5 w-3.5" />
                      {sowBusy ? "Generating SOW..." : "Generate 1-Page SOW"}
                    </button>
                  </div>
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {sowModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="flex max-h-[88vh] w-full max-w-3xl flex-col rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  1-Page Statement of Work — {sowModal.company_name}
                </h2>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  Locked Tier: {sowModal.package_tier} · ${sowModal.amount_usd} USD ·{" "}
                  {sowModal.is_partner ? "Partner Wholesale Mode" : "Direct CTO Mode"}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="SOW Package Tier"
                  value={sowModal.package_tier}
                  disabled={sowBusy}
                  onChange={(e) => void handleGenerateSow(e.target.value as PackageTier)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="founding">Founding CTO ($500)</option>
                  <option value="partner_wholesale">Partner Wholesale ($350)</option>
                  <option value="standard">Standard ($699)</option>
                </select>
                <button
                  type="button"
                  onClick={() => void handleCopySow()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  {sowCopied ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy SOW
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handlePrintSow}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                >
                  <Printer className="h-3.5 w-3.5" />
                  Print / PDF
                </button>
                <button
                  type="button"
                  onClick={() => setSowModal(null)}
                  className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-400 hover:text-slate-200"
                >
                  Close
                </button>
              </div>
            </div>
            <div className="overflow-y-auto p-5">
              <pre className="whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950/80 p-4 font-mono text-xs leading-relaxed text-slate-200">
                {sowModal.sow_markdown}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function OutreachWorkspacePage() {
  return (
    <Suspense
      fallback={
        <div className="p-8 font-mono text-xs text-slate-500">
          Loading Outreach Approval Workspace...
        </div>
      }
    >
      <OutreachWorkspaceContent />
    </Suspense>
  );
}
