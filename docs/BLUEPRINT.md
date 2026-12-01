# Project Brahmāstra: Engine A — Master Engineering & Operational Blueprint
International B2B Client Acquisition Intelligence System for AWS + GitHub Actions Security Hardening.

> Single source of truth across development phases. Updated upon completion of each phase.

---

## PART 1 — BUSINESS CONTEXT & OPERATIONAL CONSTRAINTS

### 1.1 Fixed Service Definition
Engine A is architected exclusively to acquire international B2B clients for one locked, productized engineering service: **AWS + GitHub Actions Security Hardening**.

Every technical discovery rule, qualification score, outreach template, and proof asset in this system maps directly to the twelve concrete deliverables of the service:

1. **GitHub Actions -> AWS OIDC Federation:** Implementing `token.actions.githubusercontent.com` identity providers and IAM trust policies, including support for GitHub's July 15, 2026 Immutable Subject Claims format (`repo:org@org_id/repo@repo_id:ref:...`).
2. **Elimination of Long-Lived AWS Credentials:** Auditing and removing static `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` repository/organization secrets.
3. **Least-Privilege AWS IAM Policies:** Scoping deployment roles down from `AdministratorAccess` or wildcard (`*`) actions to exact resource ARNs and conditional contexts.
4. **Secure OIDC Trust Relationships:** Locking `sts:AssumeRoleWithWebIdentity` conditions to specific repository IDs, protected branches (`refs/heads/main`), and GitHub deployment environments (`environment:production`), blocking fork/PR spoofing.
5. **GitHub Actions Workflow Hardening:** Mitigating `pull_request_target` injection vectors, disabling credential persistence (`persist-credentials: false` on `actions/checkout`), and isolating build caches against poisoning.
6. **Immutable SHA-Pinning of Third-Party Actions:** Replacing mutable version tags (`@v3`, `@v4`, `@main`) with immutable 40-character commit SHAs across all workflow steps.
7. **Workflow Permission Restrictions:** Enforcing top-level `permissions: read-all` or `permissions: {}` with minimal job-level write grants (`id-token: write`, `contents: read`).
8. **Terraform Security Remediation:** Resolving high/critical IaC misconfigurations (unencrypted S3/RDS, permissive security groups, overly broad IAM assume-role policies).
9. **Checkov Integration:** Embedding static IaC policy scanning into pull-request CI checks with SARIF reporting.
10. **Trivy Integration:** Embedding container image, filesystem, and IaC misconfiguration scanning into CI pipelines.
11. **Positive and Negative Security Verification:** Executing automated verification tests proving (a) legitimate production branch deployments succeed, and (b) unauthorized branches, pull requests, and forks receive explicit `AccessDenied` rejections.
12. **Technical Documentation and Remediation Evidence:** Delivering clean GitHub Pull Requests, architecture diagrams, rollback runbooks, and compliance-ready remediation logs.

### 1.2 Target Customer Segments & Commercial Parameters
* **Direct ICP (Seed–Series A B2B SaaS):** 8–100 employees; headquartered in the US, UK, Canada, EU, or Australia; running AWS + GitHub Actions + Terraform; small engineering teams (3–25 developers) without a dedicated DevSecOps or Cloud Security engineer; facing SOC 2 Type I/II audits, enterprise vendor security questionnaires, or post-incident supply-chain remediation (such as the October 2026 GhostAction campaign that compromised 1,900 GitHub accounts and 30,000+ repos).
* **Channel Partner ICP (B2B2B Force Multipliers):** Boutique vCISO consultancies (1–15 staff), Vanta/Drata/Sprinto implementation partners, boutique penetration-testing firms, small AWS Select-tier consultancies, and SaaS MVP development agencies that own client trust but lack CI/CD + Terraform security remediation capacity.
* **Commercial Pricing & Guardrails:**
  * **Founding Client Offer:** $500 USD flat for the first 3 direct clients (1 primary repository, up to 4 workflows, 1 AWS deployment IAM role, up to 10 high/critical Terraform Checkov findings).
  * **Partner Wholesale Rate:** $350–$400 USD flat under NDA (partner resells at $1,000–$1,800).
  * **Post-Credibility Standard Rate:** $699–$999 USD per sprint.
  * **Hard Operational Boundaries:** Zero fabricated case studies or metrics; zero guarantees of passing SOC 2 audits; zero unauthorized scanning or probing of private infrastructure; zero mass unsolicited spam; mandatory human approval prior to sending any external message.

---

## PART 2 — CENTRAL PHILOSOPHY & STATE TAXONOMY

Engine A rejects volume-based lead scraping. Its core architectural doctrine is **Evidence-Backed Intent Interception**: identify organizations experiencing an active commercial trigger, hiring bottleneck, or observable public technical gap, correlate multiple independent signals into a single unified entity record, and initiate a personalized, zero-trust technical conversation.

### 2.1 The Seven-Stage Opportunity State Taxonomy
| State Level | Classification | Definition & Verification Requirement | Allowed System Action |
| :--- | :--- | :--- | :--- |
| **State 0** | `ICP_MATCH` | Company fits size (8–100), region, and stack (AWS + GitHub), but shows no active trigger or technical flaw. | Store and passively monitor; do not outreach. |
| **State 1** | `POTENTIAL_SIGNAL` | One weak/indirect signal observed (e.g., general Seed funding or generic DevOps hiring). | Enrich across secondary connectors for corroboration. |
| **State 2** | `VERIFIED_TECH_GAP` | Passive public artifact confirms a specific security gap (e.g., unpinned actions or static AWS key pattern in a public repo workflow). | Score technical severity; match to flagship demo module. |
| **State 3** | `COMMERCIAL_TRIGGER` | Verified business event creating urgency (e.g., newly provisioned `trust.*` cert, SOC 2 badge, enterprise launch, or >21-day open DevOps req). | Elevate priority; initiate decision-maker discovery. |
| **State 4** | `ACTIVE_SEEKER` | Buyer is explicitly asking for help or budget is live (e.g., Upwork/Contra job post, Slack/HN/GitHub issue request, or vCISO partner inquiry). | Immediate Priority A alert; fast-track outreach draft. |
| **State 5** | `REACHABLE_DECISION_MAKER` | Verified CTO, VP Eng, Founder, or Partner Principal identified with lawful, verified business contact details. | Generate evidence-grounded outreach candidates. |
| **State 6** | `QUALIFIED_OPPORTUNITY` | Score >= 65/100, evidence provenance verified, zero exclusion flags, and outreach brief queued for human approval. | Present in Operator Dashboard for human send/edit. |

---

## PART 3 — COMPLETE ACQUISITION CHANNEL UNIVERSE

### 3.1 Channel Priority & Economics Matrix
| Channel | Priority Tier | Expected Usefulness | Primary Limitations | Direct Cost | Impl. Difficulty | Likely Buying Intent |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Existing-Demand Marketplaces (Upwork / Contra)** | Tier 1 (Immediate Cash) | Buyers already have approved budgets and active deadlines; Escrow eliminates payment friction. | High proposal noise (respond within 60 mins with Loom); Upwork Connects cost. | ~$15–$25/mo | Medium (Strict API/ToS) | Very High |
| **B. GitHub Technical Intelligence** | Tier 1 (Asymmetric Proof) | Public `.github/workflows` and `.tf` files reveal exact security gaps before outreach. | Public repos do not always mirror private prod pipelines; GitHub API rate limits (5,000 req/hr, 10/min Code Search). | $0 | Medium-High | Medium–High |
| **C. Boutique Partnership Intelligence (vCISO / Pentest / AWS)** | Tier 1 (Repeat Multiplier) | One partner yields 3–10 client sprints/yr without cold sales cycles. | Partners protect client trust fiercely; require clean sample PR proof first. | $0 | Medium | High |
| **D. Live Problem Interception (HN / Slack / Discord / Issues)** | Tier 1 (Zero-Trust Wedge) | Engineers actively asking for OIDC/Checkov/SOC 2 help convert rapidly when answered well. | Episodic volume; requires genuine technical helpfulness, not sales links. | $0 | Low-Medium | Very High |
| **E. Hiring Intelligence (ATS Boards / Wellfound / HN)** | Tier 2 (Bridge Sprint) | Open DevOps/Security reqs (>21 days) prove budget and internal skill gaps. | HR teams filter out generic agency pitches unless routed to CTO/VP Eng. | $0–$10/mo | Medium | Medium–High |
| **F. Compliance & Enterprise-Readiness (`crt.sh` / Trust Centers)** | Tier 2 (Timing Advantage) | Newly issued `trust.*` SSL certs catch startups in Week 1 of SOC 2 onboarding. | Does not guarantee they lack internal DevSecOps; requires stack verification. | $0 | Low-Medium | Medium–High |
| **G. Funding & Startup Intelligence (SEC Form D / YC / Activate)** | Tier 3 (Context Enricher) | Confirms budget capacity; works best as a multiplier combined with Channels B, E, or F. | Cold pitches citing funding alone get ignored due to heavy spam volume. | $0 | Low | Low–Medium |

### 3.2 Channel Implementation Specifications & Compliance Rules
* **A. Existing-Demand Marketplaces (Upwork & Contra):**
  * Compliant Ingestion Mechanism: Parse official Upwork/Contra saved-search email notifications via IMAP into Engine A within 60 seconds of arrival alongside authorized API endpoints where granted—zero headless browser scraping or ToS violations.
  * Keywords: `("GitHub Actions" OR "OIDC" OR "Checkov" OR "Trivy" OR "AWS IAM") AND ("AWS" OR "Terraform" OR "SOC 2")`.
* **B. GitHub Technical Intelligence:**
  * Passive Code Search Queries:
    * `path:.github/workflows "aws-actions/configure-aws-credentials" "aws-access-key-id"`
    * `path:.github/workflows "pull_request_target" "actions/checkout"`
    * `path:.github/workflows "permissions: write-all"`
    * `path:.github/workflows "terraform apply" NOT "checkov" NOT "trivy"`
  * False-Positive Filtering Rules: Exclude repositories archived > 180 days, tutorial/boilerplate forks (`fork: true`), personal student repos (org must resolve to an active commercial domain with >= 5 employees), and documentation-only workflows that never touch cloud credentials.
  * Architectural Honesty Rule: Every finding extracted from a public repository is tagged `scope: PUBLIC_REPO_INDICATOR`—never asserted as proof of private production compromise.
* **C. Boutique Partnership Intelligence:**
  * Targets: `vanta.com/partners`, `drata.com/partners`, `sprinto.com/partners`, `partners.amazonaws.com` (Select Tier, 1–25 staff), and Clutch (`clutch.co/it-services/cybersecurity` filtered to 2–20 employees). Exclude large GRC/audit firms (> 30 staff).
* **D. Live Problem Interception:**
  * Sources: GitHub Issues/Discussions on `bridgecrewio/checkov`, `aquasecurity/trivy`, `aws-actions/configure-aws-credentials`, `woodruffw/zizmor`; Hacker News Algolia API (`hn.algolia.com/api/v1/search_by_date`); Reddit JSON feeds (`r/devops`, `r/aws`, `r/cybersecurity`).
* **E. Hiring Intelligence:**
  * Sources: Public ATS JSON endpoints (`api.ashbyhq.com/posting-api/job-board/{slug}`, `boards-api.greenhouse.io/v1/boards/{slug}/jobs`, `api.lever.co/v0/postings/{slug}`), YC `workatastartup.com`, and HN "Who is Hiring?" threads. Trigger: First DevOps/Platform/Security role or open > 21 days.
* **F & G. Compliance & Funding Intelligence:**
  * Sources: Certificate Transparency logs (`https://crt.sh/?q=trust.%25&output=json`), SEC EDGAR Form D RSS feeds, YC Company Directory, and AWS Activate Startup Showcase.

### 3.3 Fifteen Additional Asymmetric Acquisition Mechanisms
1. **July 2026 GitHub OIDC Immutable Subject Claim Migration Gap:** Mixed-era orgs spanning pre- and post-July 15, 2026 using AWS OIDC (`id-token: write`).
2. **GhostAction / Supply-Chain CVE Rapid-Response Arbitrage:** Query public workflows referencing newly GHSA-listed actions or unpinned steps within 24 hrs of disclosure.
3. **Boutique Pentest "Retest Closer" Partnership:** $350 wholesale remediation sprint for boutique pentest firms whose clients have a 30-day free retest window.
4. **Micro-PE & Acquire.com Technical Diligence Pre-Close Fixer:** 72-hour pre-close CI/CD & IAM remediation fixer ($699) for M&A diligence advisors.
5. **Post-PaaS-to-AWS Migration Cleanup Interception:** Startups migrating off Heroku, Render, or Vercel onto AWS leaving static IAM user keys in GitHub Secrets.
6. **AWS Marketplace Vendor Listing Security Trigger:** Newly listed B2B SaaS sellers (<100 staff) undergoing mandatory security review.
7. **WorkOS / Descope / Enterprise SSO Launch Signal:** Startups launching SAML/SSO facing incoming enterprise vendor questionnaires.
8. **Renovate / Dependabot Stale SHA-Pin Rescue:** Repos pinned in 2024–2025 lacking `.github/renovate.json` or `.github/dependabot.yml`.
9. **Checkov / Trivy / Zizmor Issue-Author Rescue:** Commercial SaaS developers opening issues on Checkov/Trivy/Zizmor—solve publicly first, then offer $500 rollout.
10. **Terraform AWS Provider Major-Upgrade IAM/OIDC Refactor:** Teams upgrading legacy Terraform AWS modules (`< v4` to `v5+`).
11. **SOC 2 "Type I Completed -> Type II Observation Window" Transition:** Trust centers showing Type I complete / Type II in progress.
12. **Boutique SaaS MVP Agency "Pre-Seed Due Diligence" Add-On:** $350 white-label Pre-Handoff Security Hardening Pack for dev agencies (10–49 staff).
13. **Fractional CFO / Startup Tax & Audit Firm Referral Loop:** Boutique startup accounting/CPA firms advising Seed/Series A SaaS firms.
14. **Open-Source Security PR "Trojan Horse" Maintainer Halo:** Merged SHA-pinning & `permissions:` hardening PRs in high-star dev tools cited in outreach.
15. **Client-Side GitHub Actions Blast-Radius Scorer (Reverse Acquisition):** Zero-backend static HTML/JS workflow scorer on GitHub Pages capturing inbound leads.

---

## PART 4 — OPPORTUNITY DISCOVERY ENGINE ARCHITECTURE

### 4.1 Discovery Pipeline & Entity Resolution Flow
[Source Connectors] (Upwork IMAP, GitHub API, crt.sh, HN Algolia, ATS JSON, Partner Directories)
       │
       ▼
[Raw Event Ingestion] ──► Stores immutable raw payload in `evidence` (`content_hash` deduplicated)
       │
       ▼
[Signal Classifier & Evidence Extractor] ──► Extracts concrete `signals` + `evidence` snippets
       │
       ▼
[Deterministic Entity Resolver]
  ├─ Primary Key 1: Normalized Root Domain (`acmesaas.com`)
  ├─ Primary Key 2: GitHub Organization Login (`github.com/acmesaas`)
  ├─ Primary Key 3: LinkedIn Company Slug (`linkedin.com/company/acmesaas`)
  └─ Fuzzy Fallback: pg_trgm Name Match (>0.92) + Country Match
       │
       ├──► Match Found ──► Merge new `Signal` & `Evidence` onto existing `Company` + `Opportunity`
       └──► No Match   ──► Create new `Company` (`State 0/1`) + `Opportunity`
       │
       ▼
[Multi-Dimensional Scoring Engine] ──► Computes 6 sub-scores + Priority Tier (A/B/C/Rejected)

### 4.2 Entity Resolution & Provenance Preservation Rules
1. **Canonical Domain Normalization:** Strip protocols, `www.`, `trust.`, `security.`, `jobs.`, and `api.` prefixes (`trust.acme.io` -> `acme.io`).
2. **Cross-Channel Merging Without Data Loss:** Never overwrite prior `Evidence` rows. Both raw payloads remain immutable in `evidence` rows with `source_id`, `source_url`, `captured_at`, and `raw_excerpt`, attached as distinct rows in `signals` pointing to the same `company_id` and active `opportunity_id`, triggering the `+10` Signal Stacking Bonus (`B_stack`).
3. **Source Reliability Tracking:** Each source maintains rolling `precision_rate` and `conversion_rate`.

---

## PART 5 — INTELLIGENT PROSPECT QUALIFICATION & SCORING MODEL

### 5.1 Sub-Score Definitions & Formulas
1. **Ideal Customer Fit ($S_{\text{fit}}$, 0–100):** Headcount 8–100 (`+35`), HQ in US/UK/CA/EU/AU (`+25`), B2B SaaS / Cloud Software model (`+20`), AWS + GitHub + Terraform stack confirmed (`+20`). **Hard Disqualifier:** `employee_count_est > 250` or confirmed internal AppSec team >= 3 people -> sets $S_{\text{fit}} = 0$ (`REJECTED`).
2. **Technical Problem Evidence ($S_{\text{tech}}$, 0–100):** Static AWS credentials in public workflow (`+45`), `pull_request_target` with checkout/cache exposure (`+35`), `permissions: write-all` (`+25`), unpinned `@v*`/`@main` third-party actions (`+20`), public Terraform missing Checkov/Trivy/encryption (`+20`). Capped at 100. Multiplied by `0.75` if observed only in a non-core/docs repo (`PUBLIC_REPO_INDICATOR`).
3. **Buying Intent ($S_{\text{intent}}$, 0–100):** Active marketplace job post (Upwork/Contra) or live Slack/issue request (`+60`), vCISO/agency partner with queued client (`+55`), open DevOps/Security req (`+35`), active SOC 2 trust center (`+30`).
4. **Urgency ($S_{\text{urgency}}$, 0–100):** Marketplace post < 24 hrs old (`+50`), job req open > 21 days (`+35`), newly issued `trust.*` cert < 30 days old (`+35`), newly disclosed CVE affecting their public workflow (`+45`).
5. **Contact Accessibility ($S_{\text{contact}}$, 0–100):** Direct marketplace reply channel (`+50`), verified work email of CTO/Founder/VP Eng (`+40`), active LinkedIn/Slack DM handle (`+25`), unverified pattern email only (`+10`).
6. **Overall Opportunity Priority ($S_{\text{total}}$, 0–100):**
   $$S_{\text{total}} = (0.20 \cdot S_{\text{fit}}) + (0.25 \cdot S_{\text{tech}}) + (0.25 \cdot S_{\text{intent}}) + (0.15 \cdot S_{\text{urgency}}) + (0.15 \cdot S_{\text{contact}}) + B_{\text{stack}}$$
   *(where $B_{\text{stack}} = +10$ if >= 2 independent signal categories corroborate the same company, capped at 100).*

### 5.2 Qualification Tiers
* **Priority A (>= 72):** Immediate human review & outreach today (custom Loom + bespoke draft).
* **Priority B (52 – 71):** Queue for outreach after Priority A batch or enrich missing contact/tech signal.
* **Priority C (30 – 51):** Watchlist—monitor passively for a second corroborating trigger.
* **Rejected (< 30 or Disqualified):** Archive with explicit rejection reason code.

### 5.3 Reference Validation Cases
* **VeloceLedger Inc.:** $S_{\text{fit}}=90$, $S_{\text{tech}}=75$, $S_{\text{intent}}=65$, $S_{\text{urgency}}=70$, $S_{\text{contact}}=85$, $B_{\text{stack}}=+10 \implies S_{\text{total}} = \mathbf{86.25 \rightarrow \text{Priority A}}$.
* **CloudForge MegaCorp:** `employees = 420 > 250` and 6-person Security Engineering team -> $S_{\text{fit}} = 0 \implies \mathbf{\text{REJECTED}}$ (`EXCEEDS_HEADCOUNT_AND_HAS_INTERNAL_APPSEC`).

---

## PART 6 — DECISION-MAKER & CONTACT INTELLIGENCE

* **Persona Routing:** 8–25 employees -> `CTO` or `FOUNDER`; 26–100 employees -> `VP_ENG` or `INFRA_LEAD`; Consultancies -> `PARTNER` or `VCISO`.
* **Lawful Discovery Only:** Parse `/about`, `/team`, `/security`, `/.well-known/security.txt`, public GitHub org members/commit headers, and legitimate B2B enrichment APIs + DNS MX checks. Never scrape private social graphs or purchase breached data. If `confidence_score < 0.70`, route to LinkedIn DM, GitHub Issue/Discussion, or Upwork/Contra direct proposal.

---

## PART 7 — PERSONALIZED OUTREACH INTELLIGENCE & GROUNDING

* **Deterministic Grounding Gate:** Every factual claim (repo name, workflow file, job title, trust domain, advisory ID) must map to an `evidence_id` stored in PostgreSQL. Unbacked claims are automatically stripped/rejected.
* **Multi-Candidate Generation:** For every Priority A/B prospect (`total_score >= 52`), generate 3 message angles (`Angle 1: Direct Technical Observation`, `Angle 2: Zero-Friction PR / Time-Saved`, `Angle 3: Compliance / Enterprise Readiness`), score against deterministic rubric (`word_count <= 95`, zero banned hype words, 100% claim-to-evidence traceability, low-friction CTA), and persist in `PENDING_APPROVAL`.

---

## PART 8 — TECHNICAL PROOF & REUSABLE SALES ASSETS

* **Flagship Proof Mapping:**
  * Static `AWS_ACCESS_KEY_ID` -> `modules/aws-oidc-federation/`
  * Unpinned `@v3`/`@main` or `pull_request_target` -> `.github/workflows/hardened-deploy.yml`
  * Unscanned Terraform / S3 / IAM misconfigs -> `modules/terraform-security-gates/`
  * vCISO / Pentest / SOC 2 Readiness Lead -> `docs/remediation-evidence-pack/`
* **1-Page SOW Terms:** $500 USD Founding Rate (50% / $250 upfront on kickoff; 50% / $250 upon PR delivery and passing CI checks), 5 business days, delivered strictly via GitHub PRs on a feature branch. Explicit exclusions: SOC 2 CPA audit fees, legal/HR policies, multi-account AWS Organizations refactoring, guaranteed audit certification.

---

## PART 9 — ACQUISITION DASHBOARD SPECIFICATION

Single-operator Next.js 15 + TypeScript + Tailwind + shadcn/ui command center:
* **Phase 10 Core Views:** Executive Overview (`/`), Opportunity Feed (`/feed`), Outreach Approval Workspace (`/outreach` with 3-pane Evidence / 3-Angle Draft Editor / Approve & Queue Send gate).
* **Phase 11 Lifecycle Views:** Partnership Pipeline (`/partners`), Discovery Call / Proposal / Client Delivery Tracker (`/pipeline`), Acquisition Analytics & Source Health (`/analytics`).

---

## PART 10 — DATABASE & DATA ARCHITECTURE (POSTGRESQL 16)

1. `sources` (`id`, `name`, `channel_type`, `config_json`, `is_active`, `precision_rate`, `last_run_at`)
2. `acquisition_channels` (`id`, `code`, `name`, `tier`, `daily_cap`)
3. `companies` (`id`, `canonical_domain`, `name`, `github_org`, `linkedin_slug`, `employee_count_est`, `funding_stage`, `country_code`, `tech_stack`, `is_disqualified`, `disqualification_reason`, `created_at`, `updated_at`)
4. `people` (`id`, `company_id`, `full_name`, `role_title`, `persona_type`, `linkedin_url`, `github_username`, `created_at`)
5. `contacts` (`id`, `person_id`, `channel`, `contact_value`, `confidence_score`, `verification_status`, `source_id`)
6. `opportunities` (`id`, `company_id`, `channel_id`, `state`, `priority_tier`, `fit_score`, `tech_score`, `intent_score`, `urgency_score`, `contact_score`, `total_score`, `score_explanation`, `recommended_demo_module`, `status`, `dedup_key`, `created_at`, `updated_at`)
7. `signals` (`id`, `opportunity_id`, `company_id`, `source_id`, `signal_type`, `signal_category`, `weight`, `detected_at`)
8. `evidence` (`id`, `signal_id`, `company_id`, `source_id`, `source_url`, `evidence_scope`, `raw_excerpt`, `structured_data`, `content_hash`, `captured_at`)
9. `technical_findings` (`id`, `evidence_id`, `company_id`, `repo_name`, `file_path`, `finding_type`, `severity`, `remediation_summary`)
10. `scoring_history` (`id`, `opportunity_id`, `previous_score`, `new_score`, `reason`, `scored_at`)
11. `outreach_messages` (`id`, `opportunity_id`, `person_id`, `contact_id`, `workflow_type`, `subject_line`, `body_text`, `candidate_rank`, `selection_rationale`, `grounded_evidence_ids`, `grounding_verified`, `approval_status`, `approved_by_human_at`, `sent_at`)
12. `follow_ups` (`id`, `outreach_message_id`, `opportunity_id`, `step_number`, `scheduled_for`, `body_text`, `approval_status`, `sent_at`)
13. `conversations` (`id`, `opportunity_id`, `person_id`, `channel`, `last_message_at`, `sentiment`, `summary`)
14. `discovery_calls` (`id`, `opportunity_id`, `person_id`, `scheduled_at`, `pre_call_brief_md`, `call_notes`, `outcome`)
15. `proposals` (`id`, `opportunity_id`, `package_tier`, `amount_usd`, `sow_markdown`, `sent_at`, `status`)
16. `partnerships` (`id`, `company_id`, `partner_type`, `wholesale_rate_usd`, `nda_signed`, `status`, `referrals_count`)
17. `clients` (`id`, `company_id`, `partnership_id`, `acquired_via_channel_id`, `total_paid_usd`, `testimonial_status`)
18. `projects` (`id`, `client_id`, `proposal_id`, `target_repo`, `pr_url`, `verification_passed`, `status`)
19. `outcomes` (`id`, `opportunity_id`, `result`, `loss_reason`, `revenue_usd`, `hours_spent`, `recorded_at`)
20. `activity_logs` (`id`, `entity_type`, `entity_id`, `actor`, `action`, `metadata_json`, `created_at`)
*(Plus `job_queue` added in Phase 7 for PostgreSQL `FOR UPDATE SKIP LOCKED` worker scheduling).*

---

## PART 11–19 — AI ARCHITECTURE, SECURITY, STACK & OPERATIONAL GUARDRAILS
* **Prompt-Injection Isolation:** Wrap all untrusted external text inside `<external_untrusted_data>` delimiters; enforce `unknown_fields` in structured outputs.
* **Mandatory Human-in-the-Loop Gate:** `POST /api/v1/outreach/{id}/send` enforces `WHERE approval_status = 'APPROVED' AND approved_by_human_at IS NOT NULL`.
* **Stack:** Python 3.12 + FastAPI + SQLAlchemy 2.0 + Pydantic v2 + PostgreSQL 16 + APScheduler (`SKIP LOCKED`) + Next.js 15 + Gemini 2.5 Flash / Claude 3.7 Sonnet + Hetzner CX22 + Tailscale / Cloudflare Zero Trust.

---

## Phase Completion Log

| Phase | Name | Status | Verification Gate | Notes |
| ----- | ---- | ------ | ----------------- | ----- |
| 1 | Repository Skeleton, Docker, Database & Configuration | Completed | `GET /api/v1/health` returns HTTP 200 `{"status": "ok", "db": "connected", "pg_trgm": true}` | Monorepo layout, Postgres 16 (`uuid-ossp`, `pg_trgm`), async SQLAlchemy, Pydantic settings |
| 2 | Core Acquisition Database Schema & Alembic Migrations (10 Tables) | Completed | `alembic upgrade head` + `test_db_schema.py` passes | Incremental 10 core tables + GIN trigram index |
| 3 | Connector Contracts, Canonical DTOs & Source Registry | Completed | `python -m app.db.seed` idempotent + `test_contracts.py` passes | `RawSignalPayload`, `BaseConnector`, 7 channels & initial sources |
| 4 | Data Normalization, Entity Resolution, Deduplication & Evidence Provenance | Completed | `test_resolver.py` passes cross-channel merge & hash dedup | Deterministic domain/org normalization + `pg_trgm` cascade |
| 5 | Deterministic GitHub Actions Security Analysis & 6-Dimension Scoring | Completed | `test_yaml_analyzer.py` & `test_scorer.py` pass | PyYAML AST rule engine + VeloceLedger/CloudForge score fixtures |
| 6 | Initial Acquisition Connectors (GitHub, `crt.sh`, Hiring ATS & Partners) | Completed | `test_connectors.py` + live CLI dry-run persists records | Unlocks daily manual Loom outreach on Priority A leads |
| 7 | Scheduler, Marketplace IMAP Ingestion, Retries & Rate Limiting | Completed | `test_scheduler_and_imap.py` passes `SKIP LOCKED` & backoff | Upwork/Contra IMAP alerts + token-bucket rate limiter |
| 8 | AI Research Agents, Evidence Classification & Grounded Outreach Generation | Completed | `test_grounding.py` & `test_prompt_injection.py` pass | Gated (`score >= 52`), 3-angle drafts, deterministic grounding check |
| 9 | FastAPI REST Layer, Operator Authentication & Mandatory Human Approval Gate | Completed | `test_api_approval_gate.py` enforces 401/403 gate | Operator auth + hard DB lock on `/send` |
| 10 | Next.js Operator Dashboard (Core Acquisition Command Center) | Completed | `npm run lint` & `npm run build` pass | Overview, Opportunity Feed, 3-pane Outreach Approval Workspace |
| 11 | Lifecycle CRM, Follow-Up Manager, Proposal Tracker & Acquisition Analytics | Completed | `test_lifecycle_and_analytics.py` & `npm run build` pass | Remaining 8 tables + Day-3/7/11 follow-ups + ROI analytics |
| 12 | Production Deployment, Monitoring, Backups & Security Hardening | Completed | External port scan closed + encrypted `pg_dump` restore verified | Hetzner VPS + Tailscale/Cloudflare Access + Sentry + B2/S3 backups |