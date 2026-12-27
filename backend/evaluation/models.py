"""Evaluation Lab — Pydantic models for experiments, configurations, and metrics.

These models are self-contained and do not alter any existing production schema.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class ConfigurationID(str, Enum):
    RULE_BASED_ONLY = "rule_based_only"
    LLM_ONLY = "llm_only"
    LLM_RAG = "llm_rag"
    LLM_RULE_BASED = "llm_rule_based"
    FULL_FRAMEWORK = "full_framework"


class ExperimentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"  # some configs succeeded, some failed


class CaseOutcome(str, Enum):
    TRUE_POSITIVE = "TP"
    FALSE_POSITIVE = "FP"
    TRUE_NEGATIVE = "TN"
    FALSE_NEGATIVE = "FN"
    UNKNOWN = "unknown"  # no ground truth label available


# ---------------------------------------------------------------------------
# Ground Truth
# ---------------------------------------------------------------------------


class GroundTruthLabel(BaseModel):
    """A single labelled event for evaluation."""

    event_id: str
    """The normalized event ID (fingerprint or sequential ID)."""

    label: str
    """'malicious', 'benign', or 'suspicious' — the expected classification."""

    expected_rule_ids: list[str] = Field(default_factory=list)
    """Optional: the rule IDs that should fire for this event."""

    expected_risk_level: str | None = None
    """Optional: expected risk level ('low'|'medium'|'high'|'critical')."""

    notes: str = ""
    """Human-readable annotation for synthetic/test cases."""

    is_synthetic: bool = False
    """True when this label was manufactured for smoke testing."""


class GroundTruthDataset(BaseModel):
    """A labelled dataset for evaluation."""

    dataset_id: str
    name: str
    description: str = ""
    labels: list[GroundTruthLabel] = Field(default_factory=list)
    created_at: str = Field(
        default_factory=lambda: datetime.utcnow().isoformat() + "Z"
    )
    is_synthetic: bool = False

    def label_map(self) -> dict[str, GroundTruthLabel]:
        return {lbl.event_id: lbl for lbl in self.labels}


# ---------------------------------------------------------------------------
# Configuration descriptors
# ---------------------------------------------------------------------------


class ConfigurationSpec(BaseModel):
    """Static descriptor for one evaluation configuration."""

    config_id: ConfigurationID
    name: str
    description: str
    components: dict[str, bool]
    """e.g. {'rules': True, 'llm': False, 'rag': False, 'judge': False, 'xai': False}"""
    notes: str = ""


CONFIGURATION_REGISTRY: dict[ConfigurationID, ConfigurationSpec] = {
    ConfigurationID.RULE_BASED_ONLY: ConfigurationSpec(
        config_id=ConfigurationID.RULE_BASED_ONLY,
        name="Rule-Based Only",
        description=(
            "Deterministic detection using the existing rule engine and risk scorer. "
            "No LLM calls, no RAG retrieval."
        ),
        components={
            "l1_normalization": True,
            "l2_enrichment": True,
            "rules": True,
            "risk_scoring": True,
            "rag": False,
            "llm": False,
            "judge": False,
            "xai": True,
            "sigma": True,
        },
        notes="Risk score is authoritative deterministic output. Sigma evidence is attached separately; Sigma never alters rules or risk.",
    ),
    ConfigurationID.LLM_ONLY: ConfigurationSpec(
        config_id=ConfigurationID.LLM_ONLY,
        name="LLM Only",
        description=(
            "LLM analysis of the normalized and enriched event directly, "
            "without deterministic rule findings or RAG evidence. "
            "Risk score is an LLM estimate, not the authoritative deterministic score."
        ),
        components={
            "l1_normalization": True,
            "l2_enrichment": True,
            "rules": False,
            "risk_scoring": False,
            "rag": False,
            "llm": True,
            "judge": False,
            "xai": True,
            "sigma": False,
        },
        notes=(
            "LLM-derived risk estimate is clearly labelled. "
            "The authoritative deterministic score is NOT available in this configuration."
        ),
    ),
    ConfigurationID.LLM_RAG: ConfigurationSpec(
        config_id=ConfigurationID.LLM_RAG,
        name="LLM + RAG",
        description=(
            "LLM analysis augmented with semantically retrieved evidence from the "
            "Qdrant vector knowledge store (BGE-M3 embeddings). "
            "No deterministic rule findings are supplied to the LLM."
        ),
        components={
            "l1_normalization": True,
            "l2_enrichment": True,
            "rules": False,
            "risk_scoring": False,
            "rag": True,
            "llm": True,
            "judge": False,
            "xai": True,
            "sigma": False,
        },
        notes="RAG evidence is included in the LLM prompt. Rule findings are withheld.",
    ),
    ConfigurationID.LLM_RULE_BASED: ConfigurationSpec(
        config_id=ConfigurationID.LLM_RULE_BASED,
        name="LLM + Rule-Based",
        description=(
            "Deterministic rule findings are supplied to the LLM for interpretation. "
            "RAG is disabled. Risk score from the deterministic engine is included. "
            "LLM conclusions are clearly distinguished from rule-derived findings."
        ),
        components={
            "l1_normalization": True,
            "l2_enrichment": True,
            "rules": True,
            "risk_scoring": True,
            "rag": False,
            "llm": True,
            "judge": False,
            "xai": True,
            "sigma": True,
        },
        notes=(
            "Risk score is the authoritative deterministic score. "
            "LLM interprets rule findings but cannot alter the score."
        ),
    ),
    ConfigurationID.FULL_FRAMEWORK: ConfigurationSpec(
        config_id=ConfigurationID.FULL_FRAMEWORK,
        name="E5 — Full Proposed Framework",
        description=(
            "Coverage-aware selective architecture: L1 normalization → "
            "L2 enrichment → deterministic rules + risk scoring → "
            "coverage assessment → adaptive router → selective RAG/LLM → "
            "XAI → Judge validation (matched-rule policy). "
            "Unmatched events are never silently discarded."
        ),
        components={
            "l1_normalization": True,
            "l2_enrichment": True,
            "rules": True,
            "risk_scoring": True,
            "rag": True,
            "llm": True,
            "judge": True,
            "xai": True,
            "sigma": True,
        },
        notes="Deterministic risk score is immutable through all downstream stages.",
    ),
}


# ---------------------------------------------------------------------------
# Per-case result for a single configuration
# ---------------------------------------------------------------------------


class RetrievedEvidence(BaseModel):
    """A single RAG retrieval hit."""

    doc_id: str = ""
    title: str = ""
    source: str = ""
    score: float = 0.0
    technique_id: str = ""
    snippet: str = ""


class CaseConfigResult(BaseModel):
    """Output of running ONE configuration against ONE normalized event."""

    config_id: ConfigurationID
    event_id: str
    status: str = "completed"
    """'completed' | 'failed' | 'skipped'"""

    # --- detection ---
    alert_fired: bool = False
    rule_ids_fired: list[str] = Field(default_factory=list)
    rule_names_fired: list[str] = Field(default_factory=list)

    # --- risk ---
    risk_score: float | None = None
    risk_level: str | None = None
    risk_score_source: str = "none"
    """'deterministic' | 'llm_estimate' | 'none'"""

    # --- RAG ---
    retrieved_evidence: list[RetrievedEvidence] = Field(default_factory=list)
    rag_available: bool = False

    # --- LLM ---
    llm_summary: str | None = None
    llm_reasoning: str | None = None
    llm_status: str = "not_run"
    """'available' | 'unavailable' | 'partial' | 'not_run'"""
    llm_model: str | None = None
    llm_recommendation: list[str] = Field(default_factory=list)

    # --- Judge ---
    judge_status: str | None = None
    judge_issues: list[str] = Field(default_factory=list)
    judge_checks_passed: int | None = None
    judge_checks_total: int | None = None
    evidence_coverage: float | None = None

    # --- XAI ---
    xai_why_alerted: str | None = None
    xai_why_risk: str | None = None
    xai_uncertainty: str | None = None

    # --- MITRE ---
    mitre_technique_id: str | None = None
    mitre_technique_name: str | None = None

    # --- classification vs ground truth ---
    ground_truth_label: str | None = None
    outcome: CaseOutcome = CaseOutcome.UNKNOWN

    # --- performance ---
    latency_ms: float | None = None
    error: str | None = None

    # --- Sigma detection evidence (additive; E1/E4/E5 only) ---
    sigma_detections: list[dict[str, Any]] = Field(default_factory=list)
    """Sigma matches attached to this event's assessment, kept separate
    from deterministic rule IDs and LLM output.  Empty for E2/E3 and
    whenever no Sigma rule matched."""

    # --- LLM routing observability (additive) ---
    llm_invoked: bool | None = None
    """Routing decision outcome: True = LLM invocation attempted for this
    case, False = explicitly skipped by routing policy, None = no routing
    decision applies (e.g. E1).  Distinct from provider request counts
    (Section C C3) and from llm_status success/failure."""
    llm_routing_category: str = ""
    llm_routing_reason: str = ""
    """Machine-readable routing category/reason (see l3/routing.py)."""

    # --- coverage-aware routing (E5; empty for other configs) ---
    coverage_status: str = ""
    """covered | partially_covered | uncovered_suspicious | unclassified"""
    escalation_reason: str = ""
    """Why the event was/wasn't escalated to LLM under E5 coverage policy."""

    # --- raw output (for inspection) ---
    raw_output: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Benchmark Section C — Operational Performance (additive)
# ---------------------------------------------------------------------------


class OperationalPerformance(BaseModel):
    """Section C operational metrics for one configuration run.

    Purely additive: every field defaults to ``None`` (reported as N/A
    in the UI) unless the measurement was actually taken, so experiment
    records written before Section C existed load unchanged.  No
    existing metric or formula is affected by this block.
    """

    section: str = "C — Operational Performance"

    # C1 / C2 — processing time.  The average denominator is always the
    # number of ATTEMPTED scenarios (cases_total), documented here and
    # in the frontend, regardless of scenario outcome.
    total_processing_time_ms: float | None = None
    average_processing_time_ms: float | None = None
    average_denominator: str = "attempted_scenarios"
    total_time_source: str = ""
    """'measured_wall_clock' | 'sum_of_case_latencies' | '' (unknown)."""

    # C3 / C4 / C5 — LLM operational counts.  ``None`` means the value
    # was not available from the provider/run (reported as N/A); token
    # counts are never estimated.  Configurations without an LLM
    # report an actual 0 request count.
    llm_request_count: int | None = None
    llm_input_tokens: int | None = None
    llm_output_tokens: int | None = None
    token_usage_note: str = ""

    # C6 — external intelligence requests by source and kind.
    # Background synchronisation, live in-processing requests, and
    # local cache lookups are counted separately; cache lookups are
    # never counted as external API requests.  ``None`` values mean
    # "not instrumented on this path".
    external_api_requests: dict[str, int | None] = Field(
        default_factory=lambda: {
            "mitre_background": None,
            "mitre_live": None,
            "nvd_background": None,
            "nvd_live": None,
            "cisa_background": None,
            "cisa_live": None,
        }
    )
    cache_lookups: int | None = None
    cache_hits: int | None = None

    # C7 — measured lookup/sync times (milliseconds).
    local_cache_lookup_time_ms: float | None = None
    live_api_lookup_time_ms: float | None = None
    background_sync_time_ms: float | None = None

    # C8 — completion / failure visibility (failed scenarios retained).
    scenarios_attempted: int = 0
    scenarios_completed: int = 0
    scenarios_failed: int = 0
    api_related_failures: int | None = None
    llm_related_failures: int = 0

    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Detection-content metrics (additive; separate from Sections A/B and C)
# ---------------------------------------------------------------------------


class DetectionContentMetrics(BaseModel):
    """Sigma/intelligence content metrics for one configuration run.

    Additive only — pre-existing metrics and formulas are unchanged, and
    historical experiment records load with all-``None`` defaults.  Sigma
    detections are split by provenance (``rule_source``): project-local
    rules vs activated external (SigmaHQ) rules.  E2/E3 never execute
    Sigma, so their counts remain zero.
    """

    local_sigma_detections: int = 0
    external_sigma_detections: int = 0
    external_unique_events: int = 0
    """Cases with at least one external Sigma detection."""
    overlap_existing_external: int = 0
    """Cases where a deterministic rule fired (alert_fired) AND an
    external Sigma rule also matched — counted per case."""
    additional_evidence_items: int = 0
    """Total matched-evidence items from external Sigma detections."""
    unsupported_rule_count: int | None = None
    """Sigma engine unsupported-rule count at measurement time."""
    intelligence_cache_hits: int | None = None
    intelligence_cache_lookups: int | None = None
    external_api_requests: int | None = None
    """Live+background external requests during this configuration
    (intel counter delta; cache lookups excluded)."""
    sync_failures: int | None = None
    retrieval_hits_per_alerted_case: float | None = None
    """Mean RAG retrieved_evidence count on alerted cases — a retrieval
    volume proxy, NOT a measured relevance/accuracy score."""
    sigma_evaluation_time_ms: int | float | None = None
    """Measured Sigma rule-evaluation time during this configuration."""
    processing_overhead_ms: float | None = None
    """Config wall-clock minus summed per-case latencies (unattributed
    overhead proxy; semantics vary by configuration — see Section C C1
    total_time_source).  Negative values are reported as measured."""

    # LLM orchestration observability (additive).  Provider-available,
    # invoked, succeeded and included-in-final are distinct states:
    # llm_invoked counts routing decisions to invoke; Section C C3
    # counts actual provider requests; *_success counts available results.
    unique_sigma_matched_events: int = 0
    """Cases with at least one Sigma detection (local or external)."""
    llm_eligible_events: int = 0
    """Cases that reached a routing decision (invoked or skipped)."""
    llm_invoked_events: int = 0
    llm_skipped_events: int = 0
    llm_skip_reasons: dict[str, int] = Field(default_factory=dict)
    llm_success_count: int = 0
    """Cases with llm_status == 'available' (analysis completed)."""
    llm_failure_count: int = 0
    """Cases with llm_status in unavailable/partial/failed."""
    rag_retrievals: int = 0
    """Cases where RAG retrieval produced evidence (rag_available)."""
    rag_documents_passed_to_llm: int = 0
    """Retrieved-evidence items on cases whose LLM analysis completed."""
    judge_passed_count: int = 0
    judge_failed_count: int = 0
    judge_review_count: int = 0
    judge_skipped_count: int = 0
    ai_only_findings: int = 0
    """Cases with no deterministic alert but a completed LLM analysis."""


# ---------------------------------------------------------------------------
# Aggregate metrics for a configuration
# ---------------------------------------------------------------------------


class ConfigMetrics(BaseModel):
    """Aggregate evaluation metrics for one configuration over all cases."""

    config_id: ConfigurationID
    cases_total: int = 0
    cases_completed: int = 0
    cases_failed: int = 0

    # Classification counts (require ground truth)
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    # Derived metrics — None when ground truth is unavailable
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None

    # Risk consistency
    risk_score_available_count: int = 0
    risk_score_mean: float | None = None
    risk_score_std: float | None = None

    # Latency (milliseconds)
    latency_mean_ms: float | None = None
    latency_p95_ms: float | None = None
    latency_min_ms: float | None = None
    latency_max_ms: float | None = None

    # LLM / RAG quality
    llm_available_count: int = 0
    llm_unavailable_count: int = 0
    rag_retrieved_count: int = 0
    evidence_grounding_rate: float | None = None

    # Judge outcomes (only for configurations that run the Judge)
    judge_ran_count: int | None = None
    """Total cases where the Judge actually executed (passed + review + failed)."""
    judge_passed_count: int | None = None
    judge_failed_count: int | None = None
    judge_review_count: int | None = None
    """Cases where the Judge ran and flagged soft issues (not outright failed)."""
    judge_pass_rate: float | None = None

    # Availability note
    metrics_note: str = ""
    """Explanation when a metric cannot be calculated."""

    # Benchmark Section C — Operational Performance (additive block,
    # appended last so all pre-existing fields keep their name/order).
    section_c: OperationalPerformance = Field(default_factory=OperationalPerformance)

    # Detection-content metrics (additive; appended after Section C).
    detection_content: DetectionContentMetrics = Field(
        default_factory=DetectionContentMetrics
    )


# ---------------------------------------------------------------------------
# Full experiment record
# ---------------------------------------------------------------------------


class DatasetInfo(BaseModel):
    """Metadata about the dataset used in an experiment."""

    dataset_id: str = ""
    name: str = ""
    input_format: str = ""
    raw_event_count: int = 0
    normalized_event_count: int = 0
    deduplicated_event_count: int = 0
    duplicates_removed: int = 0
    labelled_case_count: int = 0
    ground_truth_available: bool = False
    normalization_status: str = "ok"
    normalization_errors: int = 0
    fingerprint: str = ""
    """SHA-256 of the normalized event JSON for reproducibility."""

    def compute_fingerprint(self, events: list[dict[str, Any]]) -> str:
        canon = json.dumps(events, sort_keys=True, ensure_ascii=False)
        self.fingerprint = hashlib.sha256(canon.encode()).hexdigest()
        return self.fingerprint


class ExperimentConfig(BaseModel):
    """Settings used to run an experiment — recorded for reproducibility."""

    selected_configurations: list[ConfigurationID]
    batch_size: int = 10
    max_llm_alerts: int = 20
    model_id: str = ""
    rag_collection: str = ""
    embedding_model: str = ""
    rule_set_fingerprint: str = ""
    repeated_runs: int = 1
    ground_truth_dataset_id: str = ""
    notes: str = ""


class Experiment(BaseModel):
    """Complete experiment record — persisted to disk as JSON."""

    experiment_id: str
    created_at: str = Field(
        default_factory=lambda: datetime.utcnow().isoformat() + "Z"
    )
    completed_at: str | None = None

    status: ExperimentStatus = ExperimentStatus.PENDING

    dataset: DatasetInfo = Field(default_factory=DatasetInfo)
    config: ExperimentConfig

    # Per-case results keyed by config_id
    case_results: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    """config_id -> list of CaseConfigResult dicts"""

    # Aggregate metrics keyed by config_id
    metrics: dict[str, dict[str, Any]] = Field(default_factory=dict)
    """config_id -> ConfigMetrics dict"""

    # Execution log
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    # Software / reproducibility metadata
    schema_version: str = "1.0"
    software_version: str = "1.0.0"

    # Append-only performance reporting (PERFORMANCE AND EXECUTION TIME
    # REPORT per configuration run).  Keyed by config_id; added at the END
    # of the experiment record so existing fields keep their order.
    performance_reports: dict[str, dict[str, Any]] = Field(default_factory=dict)
