import type {
  ApprovalStatus,
  FindingSeverity,
  OpportunityListItem,
  OpportunityState,
  OpportunityStatus,
  PriorityTier,
} from "@/lib/types";

export function TierBadge({ tier }: { tier: PriorityTier | null }) {
  const styles: Record<PriorityTier, string> = {
    A: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    B: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
    C: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    REJECTED: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  };
  const label = tier ? (tier === "REJECTED" ? "REJECTED" : `TIER ${tier}`) : "UNSCORED";
  const cls = tier
    ? styles[tier]
    : "border-slate-700 bg-slate-800/70 text-slate-400";

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-semibold tracking-wide ${cls}`}
    >
      {label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: FindingSeverity | string }) {
  const styles: Record<string, string> = {
    CRITICAL: "border-rose-500/50 bg-rose-500/20 text-rose-300",
    HIGH: "border-orange-500/50 bg-orange-500/20 text-orange-300",
    MEDIUM: "border-amber-500/50 bg-amber-500/15 text-amber-300",
    LOW: "border-slate-600 bg-slate-800 text-slate-300",
    INFO: "border-cyan-500/40 bg-cyan-500/10 text-cyan-300",
  };
  const cls = styles[severity] ?? "border-slate-700 bg-slate-800 text-slate-300";

  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${cls}`}
    >
      {severity}
    </span>
  );
}

export function ApprovalBadge({ status }: { status: ApprovalStatus }) {
  const styles: Record<ApprovalStatus, string> = {
    PENDING_APPROVAL: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    APPROVED: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    REJECTED: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    SENT: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  };

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${styles[status]}`}
    >
      {status}
    </span>
  );
}

export function StateBadge({ state }: { state: OpportunityState }) {
  const highlight =
    state === "QUALIFIED_OPPORTUNITY" || state === "ACTIVE_SEEKER"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
      : "border-slate-700 bg-slate-800/80 text-slate-300";

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] ${highlight}`}
    >
      {state}
    </span>
  );
}

export function StatusBadge({ status }: { status: OpportunityStatus }) {
  const styles: Partial<Record<OpportunityStatus, string>> = {
    OUTREACH_SENT: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
    APPROVED: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    DISQUALIFIED: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    WON: "border-emerald-400/50 bg-emerald-500/20 text-emerald-200",
    LOST: "border-rose-500/30 bg-rose-950/60 text-rose-300",
  };
  const cls = styles[status] ?? "border-slate-700 bg-slate-900 text-slate-300";

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] ${cls}`}
    >
      {status}
    </span>
  );
}

export function ScoreBreakdownBar({
  opportunity,
}: {
  opportunity: Pick<
    OpportunityListItem,
    "fit_score" | "tech_score" | "intent_score" | "urgency_score" | "contact_score"
  >;
}) {
  const dimensions = [
    { key: "Fit", val: opportunity.fit_score ?? 0, color: "bg-sky-500" },
    { key: "Tech", val: opportunity.tech_score ?? 0, color: "bg-rose-500" },
    { key: "Intent", val: opportunity.intent_score ?? 0, color: "bg-emerald-500" },
    { key: "Urgency", val: opportunity.urgency_score ?? 0, color: "bg-amber-500" },
    { key: "Contact", val: opportunity.contact_score ?? 0, color: "bg-violet-500" },
  ];
  const tooltip = dimensions
    .map((d) => `${d.key}: ${d.val.toFixed(0)}`)
    .join(" | ");

  return (
    <div title={tooltip} className="w-32 space-y-1">
      <div className="grid grid-cols-5 gap-1">
        {dimensions.map((d) => (
          <div
            key={d.key}
            className="h-1.5 overflow-hidden rounded-full bg-slate-800"
          >
            <div
              className={`h-full ${d.color}`}
              style={{ width: `${Math.min(100, Math.max(0, d.val))}%` }}
            />
          </div>
        ))}
      </div>
      <div className="flex justify-between font-mono text-[10px] text-slate-500">
        <span>F:{(opportunity.fit_score ?? 0).toFixed(0)}</span>
        <span>T:{(opportunity.tech_score ?? 0).toFixed(0)}</span>
        <span>I:{(opportunity.intent_score ?? 0).toFixed(0)}</span>
        <span>U:{(opportunity.urgency_score ?? 0).toFixed(0)}</span>
        <span>C:{(opportunity.contact_score ?? 0).toFixed(0)}</span>
      </div>
    </div>
  );
}
