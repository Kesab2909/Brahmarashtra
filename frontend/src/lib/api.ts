import type {
  AnalyticsOverview,
  DiscoveryCallItem,
  FollowUpItem,
  OpportunityDetail,
  OpportunityListResponse,
  OpportunityState,
  OpportunityStatus,
  OpportunityTrack,
  OutreachMessageItem,
  OutreachQueueItem,
  OutreachSowResponse,
  PackageTier,
  PartnershipItem,
  PipelineOverview,
  PriorityTier,
  ProposalItem,
  PruneNoiseResponse,
  SendFollowUpResponse,
  SendOutreachResponse,
  SuppressCompanyResponse,
} from "./types";

const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000/api/v1"
).replace(/\/+$/, "");

const TOKEN_STORAGE_KEY = "brahmastra_operator_token";

let inMemoryToken: string | null = null;
const unauthorizedListeners = new Set<() => void>();

export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

export function getOperatorToken(): string | null {
  if (inMemoryToken) {
    return inMemoryToken;
  }
  if (typeof window !== "undefined") {
    try {
      const stored = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
      if (stored) {
        inMemoryToken = stored;
        return stored;
      }
    } catch {
      // sessionStorage unavailable
    }
  }
  return null;
}

export function setOperatorToken(token: string | null): void {
  inMemoryToken = token ? token.trim() : null;
  if (typeof window !== "undefined") {
    try {
      if (inMemoryToken) {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, inMemoryToken);
      } else {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // sessionStorage unavailable
    }
  }
}

function formatErrorMessage(status: number, detail: unknown): string {
  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }
  if (detail && typeof detail === "object") {
    const obj = detail as { message?: unknown; reasons?: unknown };
    const msg = typeof obj.message === "string" ? obj.message : `HTTP ${status}`;
    if (Array.isArray(obj.reasons) && obj.reasons.length > 0) {
      return `${msg}: ${obj.reasons.map(String).join(", ")}`;
    }
    return msg;
  }
  return `Request failed with HTTP ${status}`;
}

async function apiFetch<T>(
  path: string,
  init: RequestInit & { timeoutMs?: number } = {},
): Promise<T> {
  const { timeoutMs = 30_000, signal: externalSignal, ...fetchInit } = init;
  const headers = new Headers(fetchInit.headers);
  if (!headers.has("Content-Type") && fetchInit.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  const token = getOperatorToken();
  if (token) {
    headers.set("X-Operator-Token", token);
  }

  const controller = new AbortController();
  let timedOut = false;
  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : null;

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...fetchInit,
      headers,
      credentials: "include",
      cache: "no-store",
      signal: controller.signal,
    });
  } catch (err) {
    if (timedOut) {
      throw new ApiError(
        408,
        `Request timed out after ${Math.round(timeoutMs / 1000)}s. Please try again.`,
      );
    }
    throw err;
  } finally {
    if (timer !== null) clearTimeout(timer);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }

  if (response.status === 401) {
    unauthorizedListeners.forEach((listener) => listener());
  }

  let parsedBody: unknown = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    parsedBody = await response.json().catch(() => null);
  } else {
    parsedBody = await response.text().catch(() => null);
  }

  if (!response.ok) {
    const detail =
      parsedBody && typeof parsedBody === "object" && "detail" in parsedBody
        ? (parsedBody as { detail: unknown }).detail
        : parsedBody;
    throw new ApiError(
      response.status,
      formatErrorMessage(response.status, detail),
      detail,
    );
  }

  return parsedBody as T;
}

export async function loginOperator(secret: string): Promise<void> {
  const trimmed = secret.trim();
  await apiFetch<{ status: string }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ token: trimmed }),
  });
  setOperatorToken(trimmed);
}

export async function logoutOperator(): Promise<void> {
  try {
    await apiFetch<{ status: string }>("/auth/logout", { method: "POST" });
  } finally {
    setOperatorToken(null);
  }
}

export interface OpportunityQueryParams {
  priority_tier?: PriorityTier | "";
  state?: OpportunityState | "";
  status?: OpportunityStatus | "";
  opportunity_type?: OpportunityTrack | "";
  channel?: string;
  company?: string;
  date_from?: string;
  date_to?: string;
  tz_offset_minutes?: number;
  search?: string;
  limit?: number;
  offset?: number;
}

export async function fetchOpportunities(
  params: OpportunityQueryParams = {},
): Promise<OpportunityListResponse> {
  const qs = new URLSearchParams();
  if (params.priority_tier) qs.set("priority_tier", params.priority_tier);
  if (params.state) qs.set("state", params.state);
  if (params.status) qs.set("status", params.status);
  if (params.opportunity_type) qs.set("opportunity_type", params.opportunity_type);
  if (params.channel) qs.set("channel", params.channel);
  if (params.company?.trim()) qs.set("company", params.company.trim());
  if (params.date_from) qs.set("date_from", params.date_from);
  if (params.date_to) qs.set("date_to", params.date_to);
  if (params.tz_offset_minutes !== undefined) {
    qs.set("tz_offset_minutes", String(params.tz_offset_minutes));
  }
  if (params.search?.trim()) qs.set("search", params.search.trim());
  if (params.limit !== undefined) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const queryStr = qs.toString();
  return apiFetch<OpportunityListResponse>(
    `/opportunities${queryStr ? `?${queryStr}` : ""}`,
  );
}

export async function fetchOpportunityDetail(id: string): Promise<OpportunityDetail> {
  return apiFetch<OpportunityDetail>(`/opportunities/${id}`);
}

export async function generateOutreach(id: string): Promise<OutreachMessageItem[]> {
  return apiFetch<OutreachMessageItem[]>(`/opportunities/${id}/generate-outreach`, {
    method: "POST",
  });
}

export async function updateOpportunityStatus(
  id: string,
  status: OpportunityStatus,
): Promise<{ id: string; previous_status: string; status: OpportunityStatus }> {
  return apiFetch(`/opportunities/${id}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
}

export async function suppressCompany(
  companyId: string,
): Promise<SuppressCompanyResponse> {
  return apiFetch<SuppressCompanyResponse>(`/companies/${companyId}/suppress`, {
    method: "POST",
  });
}

export async function pruneOpportunityNoise(): Promise<PruneNoiseResponse> {
  return apiFetch<PruneNoiseResponse>("/opportunities/prune-noise", {
    method: "POST",
    timeoutMs: 30_000,
  });
}

export async function runDiscoverySweep(): Promise<{ status: string; message: string }> {
  return apiFetch<{ status: string; message: string }>("/opportunities/run-discovery", {
    method: "POST",
    timeoutMs: 30_000,
  });
}

export async function fetchOutreachQueue(): Promise<OutreachQueueItem[]> {
  return apiFetch<OutreachQueueItem[]>("/outreach/queue");
}

export async function editOutreachDraft(
  id: string,
  payload: { subject_line?: string; body_text?: string },
): Promise<OutreachMessageItem> {
  return apiFetch<OutreachMessageItem>(`/outreach/${id}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function approveOutreachDraft(id: string): Promise<OutreachMessageItem> {
  return apiFetch<OutreachMessageItem>(`/outreach/${id}/approve`, {
    method: "POST",
  });
}

export async function rejectOutreachDraft(id: string): Promise<OutreachMessageItem> {
  return apiFetch<OutreachMessageItem>(`/outreach/${id}/reject`, {
    method: "POST",
  });
}

export async function sendOutreachDraft(id: string): Promise<SendOutreachResponse> {
  return apiFetch<SendOutreachResponse>(`/outreach/${id}/send`, {
    method: "POST",
  });
}

export async function generateOutreachSow(
  opportunityId: string,
  packageTier?: PackageTier,
): Promise<OutreachSowResponse> {
  return apiFetch<OutreachSowResponse>("/outreach/sow", {
    method: "POST",
    body: JSON.stringify({
      opportunity_id: opportunityId,
      package_tier: packageTier ?? null,
    }),
  });
}

export function countWords(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return trimmed.split(/\s+/).length;
}

export async function fetchFollowUps(): Promise<FollowUpItem[]> {
  return apiFetch<FollowUpItem[]>("/follow-ups");
}

export async function approveFollowUp(id: string): Promise<FollowUpItem> {
  return apiFetch<FollowUpItem>(`/follow-ups/${id}/approve`, { method: "POST" });
}

export async function sendFollowUp(id: string): Promise<SendFollowUpResponse> {
  return apiFetch<SendFollowUpResponse>(`/follow-ups/${id}/send`, {
    method: "POST",
  });
}

export async function fetchPartnerships(): Promise<PartnershipItem[]> {
  return apiFetch<PartnershipItem[]>("/partnerships");
}

export async function createPartnership(payload: {
  company_name: string;
  canonical_domain: string;
  partner_type: string;
  wholesale_rate_usd: number;
  nda_signed: boolean;
}): Promise<PartnershipItem> {
  return apiFetch<PartnershipItem>("/partnerships", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updatePartnership(
  id: string,
  payload: {
    partner_type?: string;
    wholesale_rate_usd?: number;
    nda_signed?: boolean;
    status?: string;
    referrals_count?: number;
  },
): Promise<PartnershipItem> {
  return apiFetch<PartnershipItem>(`/partnerships/${id}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function fetchPipelineOverview(): Promise<PipelineOverview> {
  return apiFetch<PipelineOverview>("/pipeline");
}

export async function bookDiscoveryCall(
  opportunityId: string,
  payload: { package_tier?: PackageTier; call_notes?: string } = {},
): Promise<DiscoveryCallItem> {
  return apiFetch<DiscoveryCallItem>(
    `/opportunities/${opportunityId}/discovery-call`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );
}

export async function createProposal(
  opportunityId: string,
  payload: { package_tier: PackageTier },
): Promise<ProposalItem> {
  return apiFetch<ProposalItem>(`/opportunities/${opportunityId}/proposal`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function closeWonOpportunity(
  opportunityId: string,
  payload: {
    revenue_usd: number;
    hours_spent: number;
    target_repo?: string;
    pr_url?: string;
    verification_passed: boolean;
  },
): Promise<unknown> {
  return apiFetch(`/opportunities/${opportunityId}/close-won`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function fetchAnalyticsOverview(): Promise<AnalyticsOverview> {
  return apiFetch<AnalyticsOverview>("/analytics/overview");
}
