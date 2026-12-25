# Hybrid Orchestration & LLM Routing

## Audit findings (root causes of reduced/missing LLM requests)

Traced end-to-end (ingestion → L1 → L2 → Part 2 rules → Sigma attach →
L3 routing/batching → RAG → prompt → OpenRouter → Judge → fusion):

1. **Zero-alert gate (primary).** `pipeline/orchestrator.run_pipeline`
   ran L3 only `if run_llm and assessments`. With no Part 2 alerts, L3
   never ran at all — Sigma-only and unmatched-suspicious events were
   structurally invisible to the LLM. E5's inline path had the same gate.
2. **Assessments-only units.** `analyze_assessments` (and E5's inline
   mirror) only ever built L3 units from Part 2 assessments, capped at
   `max_alerts`. Sigma attaches only to alerted events, so Sigma-only
   matches had no unit to analyse.
3. **No centralized routing.** The invocation decision was implicit
   (being in the capped assessments list); skips had no recorded reason,
   and single/batch/eval paths duplicated the logic.
4. **Legitimate reductions (not defects):** batching (1 request per ≤3
   correlated alerts, pre-dating SigmaHQ), the `max_alerts` caps (20 in
   the pipeline; the Eval Lab UI default is 5), sticky connection
   fail-fast (0 requests, explicitly logged), and free-tier/provider
   429s. No code path used `sigma_detections` to skip LLM analysis —
   that condition did not exist; the structural gates above are the cause.
5. **Measurement conflation:** with no API key or a sticky connection
   failure, `complete()` raises before incrementing `request_count`, so
   Section C reported 0 requests for attempts that never reached the
   provider; `llm_status=unavailable` conflated never-attempted,
   policy-skipped, and provider-failed. Routing fields now separate
   *invoked* (decision) from provider requests (Section C C3) and from
   success (`llm_status`).

Verified non-causes: RAG empty/failure does not skip LLM (keyword-CTI
fallback in the integration adapter); empty Sigma sections are omitted
from prompts; Sigma attach exceptions are contained and preserve
assessments; Judge outcomes never gate invocation (they run after).

## Routing policy (`backend/l3/routing.py`, the single decision point)

| Category | Condition | LLM? |
|---|---|---|
| `deterministic_only` | Existing rule **and** Sigma match, evidence ≥ `AI_ROUTE_SKIP_MIN_EVIDENCE` (5), deterministic risk ≤ `AI_ROUTE_SKIP_MAX_RISK_SCORE` (25) and level `low`, no technique conflict, no external-intel correlation need | No — reason `deterministic_coverage_sufficient` recorded |
| `ai_contextual` | Any alerted unit not meeting all skip criteria (reasons: `evidence_conflict`, `external_intelligence_correlation`, `high_impact_event`, `sigma_match_requires_context`, `existing_rule_match`), plus Sigma-only matches (`sigma_only_match`) | Yes |
| `unmatched_suspicious` | No rule/Sigma match but suspicious indicators ≥ `AI_ROUTE_UNMATCHED_MIN_INDICATORS` (2): external intel present, IOC/threat-family, high/critical event severity, suspicious event type | Yes (`UNMATCHED-` unit, AI-only finding) |
| `novel_uncertain` | No match, ≥1 indicator and ≥2 missing context fields | Yes (provisional, Judge-reviewed) |
| not eligible | Unmatched with neither threshold met | No unit created |

All thresholds are environment-configurable (`AI_ROUTING_ENABLED`,
`AI_ROUTE_*` in `l3/config.py` / `.env.example`); defaults are
conservative — with typical evidence counts (1–2 items/alert) the
deterministic-only skip almost never fires, restoring per-alert LLM
analysis while still allowing justified skips. LLM-invoked units are
capped by the existing `max_alerts` budget in both pipelines; extras
(Sigma-only/unmatched) fill remaining budget after existing alerts.
Every final payload carries `llm_routing` {analyze, category, reason,
details}; policy skips are labelled `llm_status="skipped"` /
`final_status="deterministic_only"` (Judge: skipped, never passed).

## Evidence fusion

Final assessments keep deterministic rule findings, local Sigma
(`sigma_local:`), external Sigma (`sigma_external:`), external intel,
RAG CTI, and LLM output as separately labelled sections. Sigma-only and
unmatched units carry triggering rule `SIGMA_ONLY` /
`UNMATCHED_SUSPICIOUS`, risk `0 / unknown` (explicitly *no* deterministic
score — risk calculation untouched), and are retained in E1/E4/E5 case
results with `alert_fired` still False. Conflicting technique evidence
forces AI analysis and is retained in the routing details.

## Evaluation observability

Additive `detection_content` fields (existing formulas untouched):
local/external Sigma counts, unique Sigma-matched events, overlap,
additional evidence, unsupported rules, intel cache hits/lookups,
external API requests, sync failures, retrieval hits per alerted case
(proxy), Sigma evaluation time, processing overhead, plus routing
metrics: `llm_eligible/invoked/skipped_events`, `llm_skip_reasons`,
`llm_success/failure_count`, `rag_retrievals`,
`rag_documents_passed_to_llm`, `judge_*_count`, `ai_only_findings`.
Section C C3 remains the authoritative *provider request* count.

## Performance

Sigma evaluation is indexed (product + sound event-type pre-filter),
deduplicated per event, and evaluated concurrently (bounded pool of 4)
across distinct alerted/uncovered events with deterministic attachment
order; RAG stays top-k bounded; prompts gain only bounded sections when
present; one routing decision per unit, one batch request per ≤3 units,
per-alert fallback unchanged. Circuit: no live calls per event except
the pre-existing selective NVD cache-miss path.

## Manual verification (user-performed)

1. Main app: run the pipeline on a failed-logon dataset — alert cards
   show LLM analysis (not skipped) with `llm_routing` in raw JSON.
2. Paste a Sigma-only event (e.g. Suricata C2 with no Part 2 rule
   coverage in isolation) — a `SIGMA-…` final assessment appears.
3. Paste a suspicious unmatched event (high severity + IOC intel) — an
   `UNMATCHED-…` AI-only finding appears, Judge-validated or flagged.
4. Eval Lab E5: DET rows show eligible/invoked/skipped and AI-only
   counts; E4 shows skipped routing only when every skip criterion is
   met; E2/E3 unchanged (no Sigma, no routing skips).
5. Set `AI_ROUTING_ENABLED=false` and confirm every alerted unit is
   analysed (legacy behaviour); restore `true` afterwards.
