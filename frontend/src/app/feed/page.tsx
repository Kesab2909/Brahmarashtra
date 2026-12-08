"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Fragment, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  Ban,
  Building2,
  CalendarDays,
  ExternalLink,
  Eye,
  FileCode2,
  Radar,
  Search,
  Sparkles,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import {
  ChannelBadge,
  ScoreBreakdownBar,
  SeverityBadge,
  SignalReasonBadge,
  StateBadge,
  StatusBadge,
  TierBadge,
  TrackBadge,
} from "@/components/StatusBadges";
import {
  ApiError,
  fetchOpportunities,
  fetchOpportunityDetail,
  generateOutreach,
  pruneOpportunityNoise,
  runDiscoverySweep,
  suppressCompany,
} from "@/lib/api";
import type {
  OpportunityDetail,
  OpportunityListItem,
  OpportunityState,
  OpportunityStatus,
  OpportunityTrack,
  PriorityTier,
  TrackCounts,
} from "@/lib/types";

const TRACK_PILLS: Array<{
  value: OpportunityTrack | "";
  label: string;
  countKey: keyof TrackCounts;
  activeCls: string;
  badgeCls: string;
}> = [
  {
    value: "",
    label: "All",
    countKey: "all",
    activeCls: "border-emerald-500/60 bg-emerald-500/15 text-emerald-200",
    badgeCls: "bg-emerald-500/25 text-emerald-100",
  },
  {
    value: "freelance",
    label: "Freelance",
    countKey: "freelance",
    activeCls: "border-amber-500/60 bg-amber-500/15 text-amber-200",
    badgeCls: "bg-amber-500/25 text-amber-100",
  },
  {
    value: "job",
    label: "Job",
    countKey: "job",
    activeCls: "border-sky-500/60 bg-sky-500/15 text-sky-200",
    badgeCls: "bg-sky-500/25 text-sky-100",
  },
  {
    value: "internship",
    label: "Internship",
    countKey: "internship",
    activeCls: "border-violet-500/60 bg-violet-500/15 text-violet-200",
    badgeCls: "bg-violet-500/25 text-violet-100",
  },
];

function parseTrackParam(raw: string | null): OpportunityTrack | "" {
  const norm = (raw ?? "").trim().toLowerCase();
  if (norm === "freelance" || norm === "job" || norm === "internship") {
    return norm;
  }
  return "";
}

const TIER_OPTIONS: Array<{ value: PriorityTier | ""; label: string }> = [
  { value: "", label: "All Tiers" },
  { value: "A", label: "Priority A (>=72)" },
  { value: "B", label: "Priority B (52-71)" },
  { value: "C", label: "Priority C (30-51)" },
  { value: "REJECTED", label: "Rejected" },
];

const STATE_OPTIONS: Array<OpportunityState | ""> = [
  "",
  "ICP_MATCH",
  "POTENTIAL_SIGNAL",
  "VERIFIED_TECH_GAP",
  "COMMERCIAL_TRIGGER",
  "ACTIVE_SEEKER",
  "REACHABLE_DECISION_MAKER",
  "QUALIFIED_OPPORTUNITY",
];

const STATUS_OPTIONS: Array<OpportunityStatus | ""> = [
  "",
  "NEW",
  "SCORED",
  "APPROVED",
  "OUTREACH_SENT",
  "REPLIED",
  "CALL_BOOKED",
  "PROPOSAL_SENT",
  "WON",
  "LOST",
  "DISQUALIFIED",
];

const INTERNAL_WRAPPER_CHANNELS = new Set([
  "marketplace",
  "marketplace_alert",
  "marketplace_imap",
  "live_discussion",
]);

const FALLBACK_CHANNEL_LABELS: Record<string, string> = {
  github: "GitHub",
  reddit: "Reddit",
  hacker_news: "Hacker News",
  upwork: "Upwork",
  fiverr: "Fiverr",
  himalayas: "Himalayas",
  wellfound: "Wellfound",
  contra: "Contra",
  bark: "Bark",
  peopleperhour: "PeoplePerHour",
  codeur: "Codeur.com",
  freelance_de: "freelance.de",
  infojobs: "InfoJobs",
  addlance: "AddLance",
  freelance_nl: "freelance.nl",
  linkedin: "LinkedIn",
  boutique: "Boutique",
};

const DATE_DISPLAY_FMT = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
});

const TIME_DISPLAY_FMT = new Intl.DateTimeFormat("en-US", {
  hour: "numeric",
  minute: "2-digit",
});

function toLocalYmd(d: Date): string {
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function formatYmdLabel(ymd: string): string {
  const [y, m, d] = ymd.split("-").map(Number);
  if (!y || !m || !d) return ymd;
  return DATE_DISPLAY_FMT.format(new Date(y, m - 1, d));
}

function getLocalDayKeys(): {
  today: string;
  yesterday: string;
  sevenDaysAgo: string;
  tzOffsetMinutes: number;
} {
  const now = new Date();
  const todayDate = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const yesterdayDate = new Date(todayDate);
  yesterdayDate.setDate(yesterdayDate.getDate() - 1);
  const sevenAgoDate = new Date(todayDate);
  sevenAgoDate.setDate(sevenAgoDate.getDate() - 6);
  return {
    today: toLocalYmd(todayDate),
    yesterday: toLocalYmd(yesterdayDate),
    sevenDaysAgo: toLocalYmd(sevenAgoDate),
    tzOffsetMinutes: -now.getTimezoneOffset(),
  };
}

function resolveDateRange(dayFilter: string): {
  date_from?: string;
  date_to?: string;
  tz_offset_minutes: number;
} {
  const { today, yesterday, sevenDaysAgo, tzOffsetMinutes } = getLocalDayKeys();
  if (dayFilter === "today") {
    return { date_from: today, date_to: today, tz_offset_minutes: tzOffsetMinutes };
  }
  if (dayFilter === "yesterday") {
    return {
      date_from: yesterday,
      date_to: yesterday,
      tz_offset_minutes: tzOffsetMinutes,
    };
  }
  if (dayFilter === "last_7_days") {
    return {
      date_from: sevenDaysAgo,
      date_to: today,
      tz_offset_minutes: tzOffsetMinutes,
    };
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(dayFilter)) {
    return {
      date_from: dayFilter,
      date_to: dayFilter,
      tz_offset_minutes: tzOffsetMinutes,
    };
  }
  return { tz_offset_minutes: tzOffsetMinutes };
}

interface DayCohortGroup {
  dateKey: string;
  heading: string;
  items: OpportunityListItem[];
}

function OpportunityFeedContent() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const initialTier = (searchParams.get("priority_tier") as PriorityTier | null) ?? "";
  const initialTrack = parseTrackParam(
    searchParams.get("track") ?? searchParams.get("opportunity_type"),
  );
  const initialChannel = (searchParams.get("channel") ?? "").trim().toLowerCase();
  const initialCompany = (searchParams.get("company") ?? "").trim();
  const initialSelectedId = searchParams.get("id");

  const { authVersion } = useOperatorAuth();
  const [trackFilter, setTrackFilter] = useState<OpportunityTrack | "">(initialTrack);
  const [channelFilter, setChannelFilter] = useState<string>(initialChannel);
  const [companyFilter, setCompanyFilter] = useState<string>(initialCompany);
  const [tierFilter, setTierFilter] = useState<PriorityTier | "">(initialTier);
  const [stateFilter, setStateFilter] = useState<OpportunityState | "">("");
  const [statusFilter, setStatusFilter] = useState<OpportunityStatus | "">("");
  const [dayFilter, setDayFilter] = useState<string>("");
  const [searchTerm, setSearchTerm] = useState("");

  const [items, setItems] = useState<OpportunityListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [trackCounts, setTrackCounts] = useState<TrackCounts>({
    all: 0,
    freelance: 0,
    job: 0,
    internship: 0,
  });
  const [channelCounts, setChannelCounts] = useState<Record<string, number>>({});
  const [channelLabels, setChannelLabels] = useState<Record<string, string>>({});
  const [availableDates, setAvailableDates] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [runningDiscovery, setRunningDiscovery] = useState(false);
  const [feedError, setFeedError] = useState<string | null>(null);
  const [cleaningNoise, setCleaningNoise] = useState(false);
  const [pruneNotice, setPruneNotice] = useState<{
    type: "ok" | "error";
    text: string;
  } | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(initialSelectedId);
  const [detail, setDetail] = useState<OpportunityDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [drawerNotice, setDrawerNotice] = useState<{
    type: "ok" | "error";
    text: string;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Sync active track, channel, and company filters when URL query string changes.
  useEffect(() => {
    const urlTrack = parseTrackParam(
      searchParams.get("track") ?? searchParams.get("opportunity_type"),
    );
    const urlChannel = (searchParams.get("channel") ?? "").trim().toLowerCase();
    const urlCompany = (searchParams.get("company") ?? "").trim();
    setTrackFilter(urlTrack);
    setChannelFilter(urlChannel);
    setCompanyFilter(urlCompany);
  }, [searchParams]);

  const updateUrlParams = useCallback(
    (updates: Record<string, string | null>) => {
      const nextParams = new URLSearchParams(searchParams.toString());
      nextParams.delete("opportunity_type");
      for (const [key, value] of Object.entries(updates)) {
        if (value && value.trim()) {
          nextParams.set(key, value.trim());
        } else {
          nextParams.delete(key);
        }
      }
      const nextQs = nextParams.toString();
      router.push(nextQs ? `${pathname}?${nextQs}` : pathname, { scroll: false });
    },
    [pathname, router, searchParams],
  );

  const handleSelectTrack = useCallback(
    (track: OpportunityTrack | "") => {
      setTrackFilter(track);
      updateUrlParams({ track });
    },
    [updateUrlParams],
  );

  const handleSelectChannel = useCallback(
    (slug: string) => {
      const normalized = slug.trim().toLowerCase();
      setChannelFilter(normalized);
      updateUrlParams({ channel: normalized });
    },
    [updateUrlParams],
  );

  const handleCompanyChange = useCallback(
    (value: string) => {
      setCompanyFilter(value);
      updateUrlParams({ company: value });
    },
    [updateUrlParams],
  );

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setFeedError(null);
    try {
      const dateRange = resolveDateRange(dayFilter);
      const res = await fetchOpportunities({
        priority_tier: tierFilter,
        state: stateFilter,
        status: statusFilter,
        opportunity_type: trackFilter,
        channel: channelFilter,
        company: companyFilter,
        date_from: dateRange.date_from,
        date_to: dateRange.date_to,
        tz_offset_minutes: dateRange.tz_offset_minutes,
        search: searchTerm,
        limit: 500,
      });
      setItems(res.items);
      setTotal(res.total);
      setTrackCounts(
        res.track_counts ?? {
          all: res.total,
          freelance: 0,
          job: 0,
          internship: 0,
        },
      );
      setChannelCounts(res.channel_counts ?? {});
      setChannelLabels(res.channel_labels ?? {});
      setAvailableDates(res.available_dates ?? []);
    } catch (err) {
      setFeedError(
        err instanceof ApiError ? err.message : "Failed to load opportunities.",
      );
    } finally {
      setLoading(false);
    }
  }, [
    tierFilter,
    stateFilter,
    statusFilter,
    trackFilter,
    channelFilter,
    companyFilter,
    dayFilter,
    searchTerm,
  ]);

  useEffect(() => {
    void loadFeed();
  }, [loadFeed, authVersion]);

  const loadDetail = useCallback(async (oppId: string) => {
    setDetailLoading(true);
    setDrawerNotice(null);
    try {
      const data = await fetchOpportunityDetail(oppId);
      setDetail(data);
    } catch (err) {
      setDrawerNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Failed to load opportunity detail.",
      });
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail, authVersion]);

  const channelTabs = useMemo(() => {
    const slugSet = new Set<string>([
      ...Object.keys(channelLabels),
      ...Object.keys(channelCounts),
    ]);
    if (slugSet.size === 0) {
      for (const slug of Object.keys(FALLBACK_CHANNEL_LABELS)) {
        slugSet.add(slug);
      }
    }
    if (channelFilter) {
      slugSet.add(channelFilter);
    }

    return Array.from(slugSet)
      .map((slug) => ({
        slug,
        label:
          channelLabels[slug] ??
          FALLBACK_CHANNEL_LABELS[slug] ??
          slug
            .replace(/_/g, " ")
            .replace(/\b\w/g, (ch) => ch.toUpperCase()),
        count: channelCounts[slug] ?? 0,
      }))
      .filter(
        (tab) =>
          tab.count > 0 ||
          tab.slug === channelFilter ||
          !INTERNAL_WRAPPER_CHANNELS.has(tab.slug),
      )
      .sort(
        (a, b) =>
          b.count - a.count ||
          a.label.localeCompare(b.label, undefined, { sensitivity: "base" }) ||
          a.slug.localeCompare(b.slug),
      );
  }, [channelCounts, channelLabels, channelFilter]);

  const allChannelsTotal = useMemo(
    () => Object.values(channelCounts).reduce((sum, count) => sum + count, 0),
    [channelCounts],
  );

  const knownCompanyNames = useMemo(() => {
    const set = new Set<string>();
    for (const opp of items) {
      if (opp.company?.name) {
        set.add(opp.company.name);
      }
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [items]);

  const dayGroups: DayCohortGroup[] = useMemo(() => {
    const { today, yesterday } = getLocalDayKeys();
    const byDay = new Map<string, OpportunityListItem[]>();

    for (const opp of items) {
      const rawTs = opp.discovered_at || opp.created_at;
      const parsed = new Date(rawTs);
      const dateKey = Number.isNaN(parsed.getTime())
        ? "unknown"
        : toLocalYmd(parsed);
      const bucket = byDay.get(dateKey);
      if (bucket) {
        bucket.push(opp);
      } else {
        byDay.set(dateKey, [opp]);
      }
    }

    const sortedKeys = Array.from(byDay.keys()).sort((a, b) => {
      if (a === "unknown") return 1;
      if (b === "unknown") return -1;
      return b.localeCompare(a);
    });

    return sortedKeys.map((dateKey) => {
      const groupItems = [...(byDay.get(dateKey) ?? [])].sort((a, b) => {
        const scoreDiff = (b.total_score ?? -1) - (a.total_score ?? -1);
        if (scoreDiff !== 0) return scoreDiff;
        const aTime = new Date(a.discovered_at || a.created_at).getTime();
        const bTime = new Date(b.discovered_at || b.created_at).getTime();
        return bTime - aTime;
      });

      let dayLabel = "Undated";
      if (dateKey === today) {
        dayLabel = `Today — ${formatYmdLabel(dateKey)}`;
      } else if (dateKey === yesterday) {
        dayLabel = `Yesterday — ${formatYmdLabel(dateKey)}`;
      } else if (dateKey !== "unknown") {
        dayLabel = formatYmdLabel(dateKey);
      }
      const leadWord = groupItems.length === 1 ? "lead" : "leads";
      return {
        dateKey,
        heading: `${dayLabel} (${groupItems.length} ${leadWord})`,
        items: groupItems,
      };
    });
  }, [items]);

  async function handleRunDiscovery() {
    setRunningDiscovery(true);
    setPruneNotice(null);
    try {
      const res = await runDiscoverySweep();
      setPruneNotice({
        type: "ok",
        text: res.message || "Discovery sweep queued across all connectors.",
      });
      await loadFeed();
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : "Failed to run discovery.";
      setPruneNotice({ type: "error", text: msg });
    } finally {
      setRunningDiscovery(false);
    }
  }

  async function handleCleanNoise() {
    setCleaningNoise(true);
    setPruneNotice(null);
    try {
      const res = await pruneOpportunityNoise();
      const tc = res.track_counts ?? { all: res.remaining, freelance: 0, job: 0, internship: 0 };
      setPruneNotice({
        type: "ok",
        text:
          `Scanned ${res.scanned} row(s): purged ${res.deleted_noise} false positive(s)` +
          ` and reclassified ${res.updated_tracks}. Remaining: ` +
          `${tc.freelance} Freelance, ${tc.job} Job, ${tc.internship} Internship (${res.remaining} total).`,
      });
      await loadFeed();
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : "Failed to clean noise.";
      setPruneNotice({
        type: "error",
        text: msg,
      });
    } finally {
      setCleaningNoise(false);
    }
  }

  async function handleGenerateOutreach() {
    if (!detail) return;
    setActionBusy(true);
    setDrawerNotice(null);
    try {
      const created = await generateOutreach(detail.id);
      setDrawerNotice({
        type: "ok",
        text: `Generated ${created.length} verified PENDING_APPROVAL outreach candidate(s).`,
      });
      await Promise.all([loadDetail(detail.id), loadFeed()]);
    } catch (err) {
      setDrawerNotice({
        type: "error",
        text:
          err instanceof ApiError
            ? err.message
            : "Outreach generation failed.",
      });
    } finally {
      setActionBusy(false);
    }
  }

  async function handleSuppress() {
    if (!detail) return;
    setActionBusy(true);
    setDrawerNotice(null);
    try {
      const res = await suppressCompany(detail.company.id);
      setDrawerNotice({
        type: "ok",
        text: `Company suppressed (${res.disqualification_reason}). Rejected ${res.rejected_outreach_count} pending draft(s).`,
      });
      await Promise.all([loadDetail(detail.id), loadFeed()]);
    } catch (err) {
      setDrawerNotice({
        type: "error",
        text: err instanceof ApiError ? err.message : "Suppression failed.",
      });
    } finally {
      setActionBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Opportunity Feed
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            {total} tracked opportunity record(s)
            {trackFilter ? ` (${trackFilter})` : ""}
            {channelFilter
              ? ` in ${channelTabs.find((t) => t.slug === channelFilter)?.label ?? channelFilter}`
              : " across passive discovery channels"}
            {companyFilter ? ` matching "${companyFilter}"` : ""}.
          </p>
        </div>

        {/* Track Filter Pill Bar + Clean Noise */}
        <div className="flex flex-wrap items-center gap-2">
          <div
            role="tablist"
            aria-label="Opportunity tracks"
            className="flex flex-wrap items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/70 p-1.5"
          >
            {TRACK_PILLS.map((pill) => {
              const isActive = trackFilter === pill.value;
              const count = trackCounts[pill.countKey] ?? 0;
              return (
                <button
                  key={pill.label}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => handleSelectTrack(pill.value)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                    isActive
                      ? pill.activeCls
                      : "border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:text-slate-100"
                  }`}
                >
                  <span>{pill.label}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                      isActive ? pill.badgeCls : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            disabled={runningDiscovery}
            onClick={() => void handleRunDiscovery()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition-colors hover:border-cyan-400/60 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            <Radar className={`h-3.5 w-3.5 ${runningDiscovery ? "animate-spin" : ""}`} />
            {runningDiscovery ? "Running..." : "Run Discovery"}
          </button>

          <button
            type="button"
            disabled={cleaningNoise}
            onClick={() => void handleCleanNoise()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-200 transition-colors hover:border-rose-400/60 hover:bg-rose-500/20 disabled:opacity-50"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {cleaningNoise ? "Cleaning..." : "Clean Noise"}
          </button>
        </div>
      </div>

      {pruneNotice && (
        <div
          role="alert"
          className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs font-medium ${
            pruneNotice.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-300"
          }`}
        >
          <span>{pruneNotice.text}</span>
          <button
            type="button"
            onClick={() => setPruneNotice(null)}
            aria-label="Dismiss cleanup notice"
            className="rounded p-1 hover:bg-slate-900/50"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Horizontal Scrollable Channel Tab Bar */}
      <div
        role="tablist"
        aria-label="Discovery channels"
        className="flex items-center gap-1.5 overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 p-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={channelFilter === ""}
          onClick={() => handleSelectChannel("")}
          className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
            channelFilter === ""
              ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-300"
              : "border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:text-slate-100"
          }`}
        >
          <span>All</span>
          <span
            className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
              channelFilter === ""
                ? "bg-emerald-500/25 text-emerald-200"
                : "bg-slate-800 text-slate-400"
            }`}
          >
            {allChannelsTotal}
          </span>
        </button>

        {channelTabs.map((tab) => {
          const isActive = channelFilter === tab.slug;
          return (
            <button
              key={tab.slug}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => handleSelectChannel(tab.slug)}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                isActive
                  ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-300"
                  : tab.count === 0
                    ? "border-slate-800/70 bg-slate-950/40 text-slate-500 hover:border-slate-700 hover:text-slate-300"
                    : "border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:text-slate-100"
              }`}
            >
              <span>{tab.label}</span>
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                  isActive
                    ? "bg-emerald-500/25 text-emerald-200"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                {tab.count}
              </span>
            </button>
          );
        })}
      </div>

      {/* Filters Row */}
      <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 md:grid-cols-6">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search company or domain..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div className="relative">
          <Building2 className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            list="feed-company-options"
            aria-label="Filter by company"
            value={companyFilter}
            onChange={(e) => handleCompanyChange(e.target.value)}
            placeholder="Company filter (e.g. Google)..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          <datalist id="feed-company-options">
            {knownCompanyNames.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        </div>

        <select
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value as PriorityTier | "")}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        >
          {TIER_OPTIONS.map((opt) => (
            <option key={opt.label} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value as OpportunityState | "")}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        >
          {STATE_OPTIONS.map((st) => (
            <option key={st || "all-states"} value={st}>
              {st || "All States"}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as OpportunityStatus | "")}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        >
          {STATUS_OPTIONS.map((st) => (
            <option key={st || "all-statuses"} value={st}>
              {st || "All Statuses"}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by day"
          value={dayFilter}
          onChange={(e) => setDayFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        >
          <option value="">All Days</option>
          <option value="today">Today</option>
          <option value="yesterday">Yesterday</option>
          <option value="last_7_days">Last 7 Days</option>
          {availableDates.length > 0 && (
            <optgroup label="Recent Dates">
              {availableDates.map((ymd) => (
                <option key={ymd} value={ymd}>
                  {formatYmdLabel(ymd)}
                </option>
              ))}
            </optgroup>
          )}
        </select>
      </div>

      {feedError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {feedError}
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3">Company &amp; Domain</th>
                <th className="px-4 py-3">Tier</th>
                <th className="px-4 py-3">Score &amp; Breakdown</th>
                <th className="px-4 py-3">Signals</th>
                <th className="px-4 py-3">Demo Module</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center font-mono text-slate-500">
                    Loading opportunity feed...
                  </td>
                </tr>
              ) : dayGroups.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    No opportunities match your active filters.
                  </td>
                </tr>
              ) : (
                dayGroups.map((group) => (
                  <Fragment key={group.dateKey}>
                    <tr className="sticky top-0 z-10 border-y border-slate-800 bg-slate-950/95 backdrop-blur-xs">
                      <td colSpan={7} className="px-4 py-2">
                        <div className="flex items-center gap-2 font-mono text-[11px] font-semibold text-emerald-300">
                          <CalendarDays className="h-3.5 w-3.5 text-emerald-400" />
                          <span>{group.heading}</span>
                        </div>
                      </td>
                    </tr>
                    {group.items.map((opp) => {
                      const discoveredDate = new Date(
                        opp.discovered_at || opp.created_at,
                      );
                      const discoveredTime = Number.isNaN(discoveredDate.getTime())
                        ? null
                        : TIME_DISPLAY_FMT.format(discoveredDate);

                      const isGithubHighIntent =
                        opp.channel === "github" &&
                        Boolean(
                          opp.signal_reason &&
                            /pain|hardening|bounty|hiring|security gap/i.test(opp.signal_reason),
                        );

                      return (
                        <tr
                          key={opp.id}
                          className={`transition-colors hover:bg-slate-900/90 ${
                            isGithubHighIntent ? "bg-cyan-950/15" : ""
                          }`}
                        >
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-2 font-semibold text-slate-100">
                              <span>{opp.company.name}</span>
                              {isGithubHighIntent && (
                                <span className="rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-cyan-300">
                                  High-Intent Lead
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {opp.company.canonical_domain}
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                              <TrackBadge track={opp.opportunity_type} />
                              <ChannelBadge
                                channel={opp.channel}
                                label={opp.channel_label}
                              />
                              <SignalReasonBadge
                                reason={opp.signal_reason}
                                isGithubHighIntent={isGithubHighIntent}
                              />
                              <StateBadge state={opp.state} />
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <TierBadge tier={opp.priority_tier} />
                          </td>
                          <td className="px-4 py-3">
                            <div className="mb-1 font-mono text-sm font-bold text-slate-100">
                              {opp.total_score !== null
                                ? opp.total_score.toFixed(2)
                                : "—"}
                            </div>
                            <ScoreBreakdownBar opportunity={opp} />
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-300">
                            <div>{opp.signals.length} signal(s)</div>
                            <div className="text-[11px] text-slate-500">
                              {opp.evidence_count} evidence
                              {discoveredTime ? ` · ${discoveredTime}` : ""}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <code className="rounded bg-slate-950 px-2 py-1 font-mono text-[11px] text-cyan-300">
                              {opp.recommended_demo_module ?? "—"}
                            </code>
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge status={opp.status} />
                          </td>
                          <td className="px-4 py-3 text-right">
                            <button
                              type="button"
                              onClick={() => setSelectedId(opp.id)}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-medium text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              View Evidence
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </Fragment>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedId && (
        <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/75 backdrop-blur-xs">
          <div className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-950 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {detail ? detail.company.name : "Evidence & Findings Inspector"}
                </h2>
                {detail && (
                  <p className="font-mono text-xs text-slate-400">
                    {detail.company.canonical_domain} · Score{" "}
                    {detail.total_score?.toFixed(2) ?? "—"}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => setSelectedId(null)}
                className="rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:bg-slate-900 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-6 overflow-y-auto p-6">
              {detailLoading ? (
                <div className="py-12 text-center font-mono text-xs text-slate-500">
                  Loading immutable provenance...
                </div>
              ) : detail ? (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <TrackBadge track={detail.opportunity_type} />
                    <ChannelBadge
                      channel={detail.channel}
                      label={detail.channel_label}
                    />
                    <SignalReasonBadge
                      reason={detail.signal_reason}
                      isGithubHighIntent={detail.channel === "github"}
                    />
                    <TierBadge tier={detail.priority_tier} />
                    <StateBadge state={detail.state} />
                    <StatusBadge status={detail.status} />
                    {detail.company.is_disqualified && (
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                        SUPPRESSED: {detail.company.disqualification_reason}
                      </span>
                    )}
                  </div>

                  {drawerNotice && (
                    <div
                      className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                        drawerNotice.type === "ok"
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                          : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span>{drawerNotice.text}</span>
                        {drawerNotice.type === "ok" && (
                          <Link
                            href="/outreach"
                            className="shrink-0 font-semibold text-emerald-300 underline"
                          >
                            Review in Workspace →
                          </Link>
                        )}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={() => void handleGenerateOutreach()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      Generate 3 Outreach Angles
                    </button>

                    <button
                      type="button"
                      disabled={actionBusy || detail.company.is_disqualified}
                      onClick={() => void handleSuppress()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      <Ban className="h-3.5 w-3.5" />
                      Suppress / Do Not Contact
                    </button>
                  </div>

                  <section className="space-y-3">
                    <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
                      <FileCode2 className="h-3.5 w-3.5 text-rose-400" />
                      Technical Findings ({detail.technical_findings.length})
                    </h3>
                    {detail.technical_findings.length === 0 ? (
                      <p className="text-xs text-slate-500">
                        No automated workflow/IaC findings attached.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {detail.technical_findings.map((finding) => (
                          <div
                            key={finding.id}
                            className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-slate-100">
                                {finding.finding_type}
                              </span>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            {(finding.repo_name || finding.file_path) && (
                              <div className="mt-1 font-mono text-[11px] text-cyan-300">
                                {finding.repo_name} · {finding.file_path}
                              </div>
                            )}
                            {finding.remediation_summary && (
                              <p className="mt-1.5 text-slate-300">
                                {finding.remediation_summary}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </section>

                  <section className="space-y-3">
                    <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Immutable Evidence Provenance ({detail.evidence.length})
                    </h3>
                    {detail.evidence.length === 0 ? (
                      <p className="text-xs text-slate-500">No evidence rows found.</p>
                    ) : (
                      <div className="space-y-2.5">
                        {detail.evidence.map((ev) => (
                          <div
                            key={ev.id}
                            className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                                {ev.evidence_scope}
                              </span>
                              <span className="font-mono text-[10px] text-slate-500">
                                sha256:{ev.content_hash.slice(0, 12)}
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
                            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
                              {ev.raw_excerpt}
                            </pre>
                          </div>
                        ))}
                      </div>
                    )}
                  </section>

                  <section className="space-y-3">
                    <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
                      <UserCheck className="h-3.5 w-3.5 text-emerald-400" />
                      Decision Makers &amp; Contacts ({detail.people.length})
                    </h3>
                    {detail.people.length === 0 ? (
                      <p className="text-xs text-slate-500">
                        No decision-maker contacts discovered yet.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {detail.people.map((person) => {
                          const personContacts = detail.contacts.filter(
                            (c) => c.person_id === person.id,
                          );
                          return (
                            <div
                              key={person.id}
                              className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs"
                            >
                              <div className="font-semibold text-slate-100">
                                {person.full_name}{" "}
                                <span className="font-mono text-[11px] text-slate-400">
                                  ({person.role_title ?? person.persona_type ?? "Lead"})
                                </span>
                              </div>
                              <div className="mt-1.5 space-y-1">
                                {personContacts.map((c) => (
                                  <div
                                    key={c.id}
                                    className="flex items-center justify-between font-mono text-[11px] text-slate-300"
                                  >
                                    <span>
                                      [{c.channel}] {c.contact_value}
                                    </span>
                                    <span className="text-emerald-400">
                                      {c.verification_status}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function OpportunityFeedPage() {
  return (
    <Suspense
      fallback={
        <div className="p-8 font-mono text-xs text-slate-500">
          Loading Opportunity Feed...
        </div>
      }
    >
      <OpportunityFeedContent />
    </Suspense>
  );
}
