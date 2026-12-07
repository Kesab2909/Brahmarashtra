"""SQLAlchemy 2.0 ORM models and PostgreSQL enums for core acquisition tables."""

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CHAR, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class ChannelType(enum.StrEnum):
    """Acquisition source channel classifications (Blueprint Part 3)."""

    MARKETPLACE = "MARKETPLACE"
    GITHUB_TECH = "GITHUB_TECH"
    PARTNERSHIP = "PARTNERSHIP"
    LIVE_INTERCEPTION = "LIVE_INTERCEPTION"
    HIRING_INTEL = "HIRING_INTEL"
    COMPLIANCE_CERT = "COMPLIANCE_CERT"
    FUNDING_INTEL = "FUNDING_INTEL"


class PersonaType(enum.StrEnum):
    """Decision-maker persona classifications (Blueprint Part 6)."""

    CTO = "CTO"
    FOUNDER = "FOUNDER"
    VP_ENG = "VP_ENG"
    INFRA_LEAD = "INFRA_LEAD"
    PARTNER = "PARTNER"
    VCISO = "VCISO"
    OTHER = "OTHER"


class ContactChannel(enum.StrEnum):
    """Outbound and inbound contact channels."""

    EMAIL = "EMAIL"
    LINKEDIN_DM = "LINKEDIN_DM"
    SLACK_DM = "SLACK_DM"
    GITHUB = "GITHUB"
    MARKETPLACE = "MARKETPLACE"
    OTHER = "OTHER"


class VerificationStatus(enum.StrEnum):
    """Verification state for discovered contact records."""

    UNVERIFIED = "UNVERIFIED"
    PATTERN_MATCH = "PATTERN_MATCH"
    MX_VERIFIED = "MX_VERIFIED"
    VERIFIED = "VERIFIED"
    BOUNCED = "BOUNCED"
    INVALID = "INVALID"


class OpportunityState(enum.StrEnum):
    """Seven-stage opportunity state taxonomy (Blueprint Part 2.1)."""

    ICP_MATCH = "ICP_MATCH"
    POTENTIAL_SIGNAL = "POTENTIAL_SIGNAL"
    VERIFIED_TECH_GAP = "VERIFIED_TECH_GAP"
    COMMERCIAL_TRIGGER = "COMMERCIAL_TRIGGER"
    ACTIVE_SEEKER = "ACTIVE_SEEKER"
    REACHABLE_DECISION_MAKER = "REACHABLE_DECISION_MAKER"
    QUALIFIED_OPPORTUNITY = "QUALIFIED_OPPORTUNITY"


class PriorityTier(enum.StrEnum):
    """Qualification tier derived from opportunity scoring (Blueprint Part 5.2)."""

    A = "A"
    B = "B"
    C = "C"
    REJECTED = "REJECTED"


class OpportunityStatus(enum.StrEnum):
    """Operational lifecycle status of an opportunity."""

    NEW = "NEW"
    ENRICHING = "ENRICHING"
    SCORED = "SCORED"
    APPROVED = "APPROVED"
    OUTREACH_QUEUED = "OUTREACH_QUEUED"
    OUTREACH_SENT = "OUTREACH_SENT"
    CONTACTED = "CONTACTED"
    REPLIED = "REPLIED"
    CALL_BOOKED = "CALL_BOOKED"
    MEETING_BOOKED = "MEETING_BOOKED"
    PROPOSAL_SENT = "PROPOSAL_SENT"
    WON = "WON"
    LOST = "LOST"
    DISQUALIFIED = "DISQUALIFIED"
    ARCHIVED = "ARCHIVED"


class SignalCategory(enum.StrEnum):
    """Independent signal categories for multi-signal stacking (Blueprint Part 4.2)."""

    TECH_GAP = "TECH_GAP"
    COMMERCIAL_TRIGGER = "COMMERCIAL_TRIGGER"
    HIRING = "HIRING"
    ACTIVE_DEMAND = "ACTIVE_DEMAND"
    ACTIVE_SEEKER = "ACTIVE_DEMAND"
    FUNDING = "FUNDING"
    COMPLIANCE = "COMPLIANCE"
    PARTNERSHIP = "PARTNERSHIP"
    PARTNER_FIT = "PARTNERSHIP"


class EvidenceScope(enum.StrEnum):
    """Provenance boundary classification for captured evidence (Blueprint Part 3.2)."""

    PUBLIC_REPO_INDICATOR = "PUBLIC_REPO_INDICATOR"
    PUBLIC_TRUST_CENTER = "PUBLIC_TRUST_CENTER"
    PUBLIC_CT_LOG = "PUBLIC_CT_LOG"
    PUBLIC_JOB_BOARD = "PUBLIC_JOB_BOARD"
    PUBLIC_FORUM_POST = "PUBLIC_FORUM_POST"
    MARKETPLACE_LISTING = "MARKETPLACE_LISTING"
    MARKETPLACE_POST = "MARKETPLACE_LISTING"
    PARTNER_DIRECTORY = "PARTNER_DIRECTORY"
    WEBSITE_DISCOVERY = "WEBSITE_DISCOVERY"
    TRUST_CERT = "PUBLIC_CT_LOG"
    JOB_POST = "PUBLIC_JOB_BOARD"
    ADVISORY = "PUBLIC_REPO_INDICATOR"


class FindingType(enum.StrEnum):
    """Deterministic security finding classifications (Blueprint Part 1.1 & 5.1)."""

    STATIC_AWS_CREDENTIALS = "STATIC_AWS_CREDENTIALS"
    PULL_REQUEST_TARGET_EXPOSURE = "PULL_REQUEST_TARGET_EXPOSURE"
    PERMISSIONS_WRITE_ALL = "PERMISSIONS_WRITE_ALL"
    UNPINNED_ACTION = "UNPINNED_ACTION"
    OIDC_MISCONFIGURATION = "OIDC_MISCONFIGURATION"
    MISSING_IAC_SCANNER = "MISSING_IAC_SCANNER"
    TERRAFORM_MISCONFIGURATION = "TERRAFORM_MISCONFIGURATION"
    CREDENTIAL_PERSISTENCE = "CREDENTIAL_PERSISTENCE"
    OTHER = "OTHER"


class FindingSeverity(enum.StrEnum):
    """Severity rating for technical security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ActivityActor(enum.StrEnum):
    """Actor categories recorded in audit activity logs."""

    SYSTEM = "SYSTEM"
    CONNECTOR = "CONNECTOR"
    PIPELINE = "PIPELINE"
    SCORER = "SCORER"
    AI_AGENT = "AI_AGENT"
    OPERATOR = "OPERATOR"
    HUMAN_OPERATOR = "OPERATOR"


ActorType = ActivityActor


class JobStatus(enum.StrEnum):
    """Execution states for PostgreSQL SKIP LOCKED background jobs."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    DEAD_LETTER = "DEAD_LETTER"


class ApprovalStatus(enum.StrEnum):
    """Mandatory human-in-the-loop outreach approval states."""

    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SENT = "SENT"


class Source(Base):
    """Configured intelligence ingestion source and reliability metrics."""

    __tablename__ = "sources"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    channel_type: Mapped[ChannelType] = mapped_column(
        Enum(ChannelType, name="channel_type_enum"),
        nullable=False,
    )
    config_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    precision_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    contacts: Mapped[list["Contact"]] = relationship(back_populates="source")
    signals: Mapped[list["Signal"]] = relationship(back_populates="source")
    evidence_items: Mapped[list["Evidence"]] = relationship(back_populates="source")


class AcquisitionChannel(Base):
    """Acquisition channel taxonomy and daily operational caps."""

    __tablename__ = "acquisition_channels"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tier: Mapped[int] = mapped_column(Integer, nullable=False)
    daily_cap: Mapped[int | None] = mapped_column(Integer, nullable=True)

    opportunities: Mapped[list["Opportunity"]] = relationship(back_populates="channel")


class Company(Base):
    """Resolved target organization or channel partner entity."""

    __tablename__ = "companies"
    __table_args__ = (
        Index(
            "ix_companies_name_trgm",
            "name",
            postgresql_using="gin",
            postgresql_ops={"name": "gin_trgm_ops"},
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    canonical_domain: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    github_org: Mapped[str | None] = mapped_column(
        String(255),
        unique=True,
        nullable=True,
    )
    linkedin_slug: Mapped[str | None] = mapped_column(
        String(255),
        unique=True,
        nullable=True,
    )
    employee_count_est: Mapped[int | None] = mapped_column(Integer, nullable=True)
    funding_stage: Mapped[str | None] = mapped_column(String(64), nullable=True)
    country_code: Mapped[str | None] = mapped_column(CHAR(2), nullable=True)
    tech_stack: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    is_disqualified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    disqualification_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    people: Mapped[list["Person"]] = relationship(
        back_populates="company",
        cascade="all, delete-orphan",
    )
    opportunities: Mapped[list["Opportunity"]] = relationship(
        back_populates="company",
        cascade="all, delete-orphan",
    )
    signals: Mapped[list["Signal"]] = relationship(
        back_populates="company",
        cascade="all, delete-orphan",
    )
    evidence_items: Mapped[list["Evidence"]] = relationship(
        back_populates="company",
        cascade="all, delete-orphan",
    )
    technical_findings: Mapped[list["TechnicalFinding"]] = relationship(
        back_populates="company",
        cascade="all, delete-orphan",
    )


class Person(Base):
    """Decision-maker or technical stakeholder associated with a company."""

    __tablename__ = "people"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    role_title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    persona_type: Mapped[PersonaType | None] = mapped_column(
        Enum(PersonaType, name="persona_type_enum"),
        nullable=True,
    )
    linkedin_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    github_username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    company: Mapped["Company"] = relationship(back_populates="people")
    contacts: Mapped[list["Contact"]] = relationship(
        back_populates="person",
        cascade="all, delete-orphan",
    )


class Contact(Base):
    """Reachable communication endpoint for a decision-maker."""

    __tablename__ = "contacts"
    __table_args__ = (
        UniqueConstraint("channel", "contact_value", name="uq_contacts_channel_value"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    person_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("people.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    channel: Mapped[ContactChannel] = mapped_column(
        Enum(ContactChannel, name="contact_channel_enum"),
        nullable=False,
    )
    contact_value: Mapped[str] = mapped_column(String(512), nullable=False)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    verification_status: Mapped[VerificationStatus] = mapped_column(
        Enum(VerificationStatus, name="verification_status_enum"),
        nullable=False,
        default=VerificationStatus.UNVERIFIED,
        server_default=text("'UNVERIFIED'"),
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    person: Mapped["Person"] = relationship(back_populates="contacts")
    source: Mapped["Source | None"] = relationship(back_populates="contacts")


class Opportunity(Base):
    """Scored commercial acquisition opportunity tied to a company."""

    __tablename__ = "opportunities"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    channel_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("acquisition_channels.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    state: Mapped[OpportunityState] = mapped_column(
        Enum(OpportunityState, name="opportunity_state_enum"),
        nullable=False,
        default=OpportunityState.ICP_MATCH,
        server_default=text("'ICP_MATCH'"),
    )
    priority_tier: Mapped[PriorityTier | None] = mapped_column(
        Enum(PriorityTier, name="priority_tier_enum"),
        nullable=True,
    )
    fit_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    tech_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    intent_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    urgency_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    contact_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    score_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_demo_module: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )
    status: Mapped[OpportunityStatus] = mapped_column(
        Enum(OpportunityStatus, name="opportunity_status_enum"),
        nullable=False,
        default=OpportunityStatus.NEW,
        server_default=text("'NEW'"),
    )
    opportunity_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="job",
        server_default=text("'job'"),
        index=True,
    )
    signal_reason: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )
    dedup_key: Mapped[str | None] = mapped_column(
        String(255),
        unique=True,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    company: Mapped["Company"] = relationship(back_populates="opportunities")
    channel: Mapped["AcquisitionChannel | None"] = relationship(
        back_populates="opportunities"
    )
    signals: Mapped[list["Signal"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    scoring_history: Mapped[list["ScoringHistory"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    outreach_messages: Mapped[list["OutreachMessage"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    follow_ups: Mapped[list["FollowUp"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    conversations: Mapped[list["Conversation"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    discovery_calls: Mapped[list["DiscoveryCall"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    proposals: Mapped[list["Proposal"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )
    outcomes: Mapped[list["Outcome"]] = relationship(
        back_populates="opportunity",
        cascade="all, delete-orphan",
    )


class Signal(Base):
    """Classified commercial, hiring, or technical intent signal."""

    __tablename__ = "signals"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    company_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    signal_type: Mapped[str] = mapped_column(String(128), nullable=False)
    signal_category: Mapped[SignalCategory] = mapped_column(
        Enum(SignalCategory, name="signal_category_enum"),
        nullable=False,
    )
    weight: Mapped[float | None] = mapped_column(Float, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    opportunity: Mapped["Opportunity | None"] = relationship(back_populates="signals")
    company: Mapped["Company | None"] = relationship(back_populates="signals")
    source: Mapped["Source | None"] = relationship(back_populates="signals")
    evidence_items: Mapped[list["Evidence"]] = relationship(
        back_populates="signal",
        cascade="all, delete-orphan",
    )


class Evidence(Base):
    """Immutable provenance record deduplicated by SHA-256 content hash."""

    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    signal_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("signals.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    company_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    source_url: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_scope: Mapped[EvidenceScope] = mapped_column(
        Enum(EvidenceScope, name="evidence_scope_enum"),
        nullable=False,
    )
    raw_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    structured_data: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    content_hash: Mapped[str] = mapped_column(CHAR(64), unique=True, nullable=False)
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    signal: Mapped["Signal | None"] = relationship(back_populates="evidence_items")
    company: Mapped["Company | None"] = relationship(back_populates="evidence_items")
    source: Mapped["Source | None"] = relationship(back_populates="evidence_items")
    technical_findings: Mapped[list["TechnicalFinding"]] = relationship(
        back_populates="evidence",
        cascade="all, delete-orphan",
    )


class TechnicalFinding(Base):
    """Concrete public CI/CD or IaC vulnerability finding linked to evidence."""

    __tablename__ = "technical_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    repo_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    finding_type: Mapped[FindingType] = mapped_column(
        Enum(FindingType, name="finding_type_enum"),
        nullable=False,
    )
    severity: Mapped[FindingSeverity] = mapped_column(
        Enum(FindingSeverity, name="finding_severity_enum"),
        nullable=False,
    )
    remediation_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    evidence: Mapped["Evidence"] = relationship(back_populates="technical_findings")
    company: Mapped["Company"] = relationship(back_populates="technical_findings")


class ActivityLog(Base):
    """Immutable audit log of system, agent, and operator actions."""

    __tablename__ = "activity_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
        index=True,
    )
    actor: Mapped[ActivityActor] = mapped_column(
        Enum(ActivityActor, name="activity_actor_enum"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )


class JobQueue(Base):
    """PostgreSQL-backed background job queue using FOR UPDATE SKIP LOCKED."""

    __tablename__ = "job_queue"
    __table_args__ = (
        Index("ix_job_queue_status_run_after", "status", "run_after"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    job_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="job_status_enum"),
        nullable=False,
        default=JobStatus.PENDING,
        server_default=text("'PENDING'"),
        index=True,
    )
    attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    max_attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=3,
        server_default=text("3"),
    )
    run_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )
    locked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class ScoringHistory(Base):
    """Audit trail of opportunity total_score changes over time."""

    __tablename__ = "scoring_history"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    previous_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    new_score: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )

    opportunity: Mapped["Opportunity"] = relationship(back_populates="scoring_history")


class OutreachMessage(Base):
    """Grounded multi-angle outreach candidate gated behind human approval."""

    __tablename__ = "outreach_messages"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    person_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("people.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    contact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("contacts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    workflow_type: Mapped[str] = mapped_column(String(128), nullable=False)
    subject_line: Mapped[str | None] = mapped_column(String(512), nullable=True)
    body_text: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_rank: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    selection_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    grounded_evidence_ids: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    grounding_verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    approval_status: Mapped[ApprovalStatus] = mapped_column(
        Enum(ApprovalStatus, name="approval_status_enum"),
        nullable=False,
        default=ApprovalStatus.PENDING_APPROVAL,
        server_default=text("'PENDING_APPROVAL'"),
        index=True,
    )
    approved_by_human_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    opportunity: Mapped["Opportunity"] = relationship(back_populates="outreach_messages")
    follow_ups: Mapped[list["FollowUp"]] = relationship(
        back_populates="outreach_message",
        cascade="all, delete-orphan",
    )


class FollowUp(Base):
    """Human-gated Day-3/7/11 follow-up outreach schedule."""

    __tablename__ = "follow_ups"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    outreach_message_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("outreach_messages.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    step_number: Mapped[int] = mapped_column(Integer, nullable=False)
    scheduled_for: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    body_text: Mapped[str] = mapped_column(Text, nullable=False)
    approval_status: Mapped[ApprovalStatus] = mapped_column(
        Enum(ApprovalStatus, name="approval_status_enum", create_type=False),
        nullable=False,
        default=ApprovalStatus.PENDING_APPROVAL,
        server_default=text("'PENDING_APPROVAL'"),
        index=True,
    )
    approved_by_human_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    outreach_message: Mapped["OutreachMessage"] = relationship(back_populates="follow_ups")
    opportunity: Mapped["Opportunity"] = relationship(back_populates="follow_ups")


class Conversation(Base):
    """Tracked prospect reply thread and sentiment summary."""

    __tablename__ = "conversations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    person_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("people.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    last_message_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    sentiment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    opportunity: Mapped["Opportunity"] = relationship(back_populates="conversations")


class DiscoveryCall(Base):
    """Scheduled discovery call with auto-generated 1-page technical brief."""

    __tablename__ = "discovery_calls"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    person_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("people.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    scheduled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    pre_call_brief_md: Mapped[str] = mapped_column(Text, nullable=False)
    call_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)

    opportunity: Mapped["Opportunity"] = relationship(back_populates="discovery_calls")


class Proposal(Base):
    """Commercial SOW proposal with locked pricing tiers."""

    __tablename__ = "proposals"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    package_tier: Mapped[str] = mapped_column(String(64), nullable=False)
    amount_usd: Mapped[float] = mapped_column(Float, nullable=False)
    sow_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="DRAFT",
        server_default=text("'DRAFT'"),
    )

    opportunity: Mapped["Opportunity"] = relationship(back_populates="proposals")
    projects: Mapped[list["Project"]] = relationship(back_populates="proposal")


class Partnership(Base):
    """Boutique vCISO, pentest, or AWS partner force-multiplier relationship."""

    __tablename__ = "partnerships"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    partner_type: Mapped[str] = mapped_column(String(128), nullable=False)
    wholesale_rate_usd: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=350.0,
        server_default=text("350.0"),
    )
    nda_signed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    status: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="PROSPECT",
        server_default=text("'PROSPECT'"),
    )
    referrals_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    clients: Mapped[list["Client"]] = relationship(back_populates="partnership")


class Client(Base):
    """Closed-won direct or partner-sourced engineering client."""

    __tablename__ = "clients"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    partnership_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("partnerships.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    acquired_via_channel_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("acquisition_channels.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    total_paid_usd: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.0,
        server_default=text("0.0"),
    )
    testimonial_status: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="PENDING",
        server_default=text("'PENDING'"),
    )

    partnership: Mapped["Partnership | None"] = relationship(back_populates="clients")
    projects: Mapped[list["Project"]] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
    )


class Project(Base):
    """Hardening sprint PR delivery and verification tracker."""

    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    proposal_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("proposals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    target_repo: Mapped[str | None] = mapped_column(String(255), nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    verification_passed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    status: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="KICKOFF",
        server_default=text("'KICKOFF'"),
    )

    client: Mapped["Client"] = relationship(back_populates="projects")
    proposal: Mapped["Proposal | None"] = relationship(back_populates="projects")


class Outcome(Base):
    """Commercial outcome and effective hourly rate attribution record."""

    __tablename__ = "outcomes"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("uuid_generate_v4()"),
    )
    opportunity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("opportunities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    result: Mapped[str] = mapped_column(String(64), nullable=False)
    loss_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    revenue_usd: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.0,
        server_default=text("0.0"),
    )
    hours_spent: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.0,
        server_default=text("0.0"),
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    opportunity: Mapped["Opportunity"] = relationship(back_populates="outcomes")
