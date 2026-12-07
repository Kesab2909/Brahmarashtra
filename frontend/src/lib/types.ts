export type PriorityTier = "A" | "B" | "C" | "REJECTED";

export type OpportunityTrack = "freelance" | "job" | "internship";

export interface TrackCounts {
  all: number;
  freelance: number;
  job: number;
  internship: number;
}

export type OpportunityState =
  | "ICP_MATCH"
  | "POTENTIAL_SIGNAL"
  | "VERIFIED_TECH_GAP"
  | "COMMERCIAL_TRIGGER"
  | "ACTIVE_SEEKER"
  | "REACHABLE_DECISION_MAKER"
  | "QUALIFIED_OPPORTUNITY";

export type OpportunityStatus =
  | "NEW"
  | "ENRICHING"
  | "SCORED"
  | "APPROVED"
  | "OUTREACH_QUEUED"
  | "OUTREACH_SENT"
  | "CONTACTED"
  | "REPLIED"
  | "CALL_BOOKED"
  | "MEETING_BOOKED"
  | "PROPOSAL_SENT"
  | "WON"
  | "LOST"
  | "DISQUALIFIED"
  | "ARCHIVED";

export type ApprovalStatus = "PENDING_APPROVAL" | "APPROVED" | "REJECTED" | "SENT";

export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface CompanySummary {
  id: string;
  canonical_domain: string;
  name: string;
  github_org: string | null;
  linkedin_slug: string | null;
  employee_count_est: number | null;
  funding_stage: string | null;
  country_code: string | null;
  tech_stack: Record<string, unknown>;
  is_disqualified: boolean;
  disqualification_reason: string | null;
}

export interface SignalSummary {
  id: string;
  signal_type: string;
  signal_category: string;
  weight: number | null;
  detected_at: string;
}

export interface PersonItem {
  id: string;
  full_name: string;
  role_title: string | null;
  persona_type: string | null;
  linkedin_url: string | null;
  github_username: string | null;
}

export interface ContactItem {
  id: string;
  person_id: string;
  channel: string;
  contact_value: string;
  confidence_score: number | null;
  verification_status: string;
}

export interface EvidenceItem {
  id: string;
  signal_id: string | null;
  source_url: string;
  evidence_scope: string;
  raw_excerpt: string;
  structured_data: Record<string, unknown>;
  content_hash: string;
  captured_at: string;
}

export interface TechnicalFindingItem {
  id: string;
  evidence_id: string;
  repo_name: string | null;
  file_path: string | null;
  finding_type: string;
  severity: FindingSeverity;
  remediation_summary: string | null;
}

export interface ScoringHistoryItem {
  id: string;
  previous_score: number | null;
  new_score: number;
  reason: string | null;
  scored_at: string;
}

export interface OutreachMessageItem {
  id: string;
  opportunity_id: string;
  person_id: string | null;
  contact_id: string | null;
  workflow_type: string;
  subject_line: string | null;
  body_text: string;
  candidate_rank: number;
  selection_rationale: string | null;
  grounded_evidence_ids: string[];
  grounding_verified: boolean;
  approval_status: ApprovalStatus;
  approved_by_human_at: string | null;
  sent_at: string | null;
  created_at: string;
}

export interface OpportunityListItem {
  id: string;
  company: CompanySummary;
  channel_code: string | null;
  channel: string;
  channel_label: string;
  discovered_at: string;
  state: OpportunityState;
  priority_tier: PriorityTier | null;
  fit_score: number | null;
  tech_score: number | null;
  intent_score: number | null;
  urgency_score: number | null;
  contact_score: number | null;
  total_score: number | null;
  score_explanation: string | null;
  recommended_demo_module: string | null;
  status: OpportunityStatus;
  opportunity_type: OpportunityTrack;
  signal_reason: string | null;
  signals: SignalSummary[];
  evidence_count: number;
  pending_outreach_count: number;
  created_at: string;
  updated_at: string;
}

export interface OpportunityListResponse {
  items: OpportunityListItem[];
  total: number;
  limit: number;
  offset: number;
  channel_counts: Record<string, number>;
  channel_labels: Record<string, string>;
  track_counts: TrackCounts;
  available_dates: string[];
}

export interface PruneNoiseResponse {
  scanned: number;
  deleted_noise: number;
  updated_tracks: number;
  remaining: number;
  track_counts: TrackCounts;
  deleted_reasons: Record<string, number>;
}

export interface OpportunityDetail extends OpportunityListItem {
  people: PersonItem[];
  contacts: ContactItem[];
  evidence: EvidenceItem[];
  technical_findings: TechnicalFindingItem[];
  scoring_history: ScoringHistoryItem[];
  outreach_messages: OutreachMessageItem[];
}

export interface OutreachQueueItem {
  message: OutreachMessageItem;
  opportunity_id: string;
  opportunity_total_score: number | null;
  opportunity_priority_tier: PriorityTier | null;
  company: CompanySummary;
  evidence: EvidenceItem[];
}

export interface SendOutreachResponse {
  id: string;
  approval_status: ApprovalStatus;
  sent_at: string;
  opportunity_status: OpportunityStatus;
  dispatch_mode: string;
  recipient: string | null;
}

export interface SuppressCompanyResponse {
  company_id: string;
  is_disqualified: boolean;
  disqualification_reason: string;
  rejected_outreach_count: number;
}

export type PackageTier = "founding" | "partner_wholesale" | "standard";

export interface OutreachSowResponse {
  opportunity_id: string;
  company_id: string;
  company_name: string;
  canonical_domain: string | null;
  is_partner: boolean;
  package_tier: PackageTier;
  amount_usd: number;
  proof_module: string;
  sow_markdown: string;
}

export interface FollowUpItem {
  id: string;
  outreach_message_id: string;
  opportunity_id: string;
  company_name: string;
  canonical_domain: string;
  opportunity_status: OpportunityStatus;
  step_number: number;
  scheduled_for: string;
  body_text: string;
  approval_status: ApprovalStatus;
  approved_by_human_at: string | null;
  sent_at: string | null;
  created_at: string;
}

export interface SendFollowUpResponse {
  id: string;
  approval_status: ApprovalStatus;
  sent_at: string;
  dispatch_mode: string;
  recipient: string | null;
}

export interface PartnershipItem {
  id: string;
  company_id: string;
  company_name: string;
  canonical_domain: string;
  partner_type: string;
  wholesale_rate_usd: number;
  nda_signed: boolean;
  status: string;
  referrals_count: number;
}

export interface DiscoveryCallItem {
  id: string;
  opportunity_id: string;
  person_id: string | null;
  company_name: string;
  canonical_domain: string;
  scheduled_at: string;
  pre_call_brief_md: string;
  call_notes: string | null;
  outcome: string | null;
}

export interface ProposalItem {
  id: string;
  opportunity_id: string;
  company_name: string;
  canonical_domain: string;
  package_tier: string;
  amount_usd: number;
  sow_markdown: string;
  sent_at: string | null;
  status: string;
}

export interface ClientItem {
  id: string;
  company_id: string;
  company_name: string;
  canonical_domain: string;
  partnership_id: string | null;
  acquired_via_channel_id: string | null;
  total_paid_usd: number;
  testimonial_status: string;
}

export interface ProjectItem {
  id: string;
  client_id: string;
  proposal_id: string | null;
  company_name: string;
  target_repo: string | null;
  pr_url: string | null;
  verification_passed: boolean;
  status: string;
}

export interface OutcomeItem {
  id: string;
  opportunity_id: string;
  company_name: string;
  result: string;
  loss_reason: string | null;
  revenue_usd: number;
  hours_spent: number;
  recorded_at: string;
}

export interface PipelineOverview {
  discovery_calls: DiscoveryCallItem[];
  proposals: ProposalItem[];
  projects: ProjectItem[];
  clients: ClientItem[];
  outcomes: OutcomeItem[];
}

export interface FunnelStageCount {
  stage: string;
  count: number;
}

export interface ChannelRoiItem {
  channel_code: string;
  channel_name: string;
  tier: number;
  opportunities_count: number;
  qualified_count: number;
  won_count: number;
  precision_rate: number;
  conversion_rate: number;
  revenue_usd: number;
}

export interface AnalyticsOverview {
  total_opportunities: number;
  funnel: FunnelStageCount[];
  funnel_counts: Record<string, number>;
  channels: ChannelRoiItem[];
  total_revenue_usd: number;
  total_hours_spent: number;
  effective_hourly_rate: number;
  won_deals_count: number;
}
