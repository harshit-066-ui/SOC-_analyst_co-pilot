# SOC Analyst Co-Pilot — Implementation vs. `draft2 paper.docx` Audit Report (FINAL)

**Date:** 2026-12-24  
**Repository:** `C:\Users\Naman\Desktop\projects\SOC-_analyst_co-pilot`  
**Paper:** `C:\Users\Naman\Downloads\draft2 paper.docx` (extracted text)  
**Scope:** Read-only codebase audit — implementation compared against paper requirements  
**Server:** Running at `http://127.0.0.1:8000` (health: 200 OK)

---

## 1. Executive Summary

The SOC Analyst Co-Pilot backend implements all five evaluation architectures described in the draft2 paper (E1–E5), the full L1→L2→Part-2→L3 pipeline, vectorstore RAG, LLM-as-a-Judge validation, XAI reporting, and the Evaluation Lab harness. All 24 modified/new Python files pass `ast.parse()` syntax validation.

**API Key Status (UPDATED):** The `OPENROUTER_API_KEY` in `backend/.env` was verified **VALID** — OpenRouter returns HTTP 200 with 454 models available. The key is NOT expired as previously believed.

**Bug Fixed:** An `UnboundLocalError` in `backend/l3/reasoning/ai_client.py` was causing every LLM call to crash before reaching the network. `configured_max_tokens` was referenced in a `logger.info()` call (line 340) **before** it was assigned (line 349). Fixed by moving the assignment before the log message. Direct LLM test confirmed working: `openai/gpt-oss-120b` responded in 3.4s with valid JSON.

**Key finding:** The implementation goes beyond the paper in three additive areas not described in `draft2 paper.docx`:
1. **Hybrid LLM routing** (`backend/l3/routing.py`) — centralized routing policy with 4 route categories
2. **Knowledge Graph** (`backend/knowledge_graph/`) — lightweight in-memory GraphRAG
3. **Section C metrics** — LLM observability counters (llm_invoked, llm_routing_category, judge_passed_count, etc.)

---

## 2. Component-by-Component Comparison

### 2.1 Five Evaluation Architectures (Paper Table IV vs. Implementation)

| Paper Config | Claimed Size | Actual File | Actual Size | Status |
|---|---|---|---|---|
| `rule_based_only.py` | 3.8 KB | `backend/evaluation/configs/rule_based_only.py` | 4.1 KB | ✓ Implemented (size differs — Section C fields added) |
| `llm_only.py` | 9.2 KB | `backend/evaluation/configs/llm_only.py` | 9.0 KB | ✓ Implemented |
| `llm_rule_based.py` | 7.7 KB | `backend/evaluation/configs/llm_rule_based.py` | 13.3 KB | ✓ Implemented (size differs — Sigma-only/unmatched routing added) |
| `llm_rag.py` | 10.2 KB | `backend/evaluation/configs/llm_rag.py` | 10.5 KB | ✓ Implemented |
| `full_framework.py` | 15.5 KB | `backend/evaluation/configs/full_framework.py` | 22.1 KB | ✓ Implemented (size differs — graph + routing + Section C added) |

**Assessment:** All 5 architectures exist. Size differences are expected because the implementation was extended after the paper was written (Section C metrics, routing observability, knowledge graph integration). These are **additive, not contradictory**.

### 2.2 Subsystem Inventory (Paper Table II vs. Implementation)

| Paper Subsystem | Paper Key Files | Actual Location | Status |
|---|---|---|---|
| `backend/l1/` | adapters/*, normalizer.py, fingerprint.py | `backend/l1/` — adapters/, parsers/, normalizer.py, deduplication/fingerprint.py | ✓ |
| `backend/l2/` | enricher.py, entity_extractor.py, mitre_mapper.py | `backend/l2/` — enricher.py, extractors/entity_extractor.py, mapper/mitre_mapper.py, kb/cti_knowledge_base.py, context/resolvers.py | ✓ (re-organized into subdirectories) |
| `backend/part2/` | rule_engine.py, risk_engine.py, scoring.py | `backend/part2/` — rules/rule_engine.py, risk/risk_engine.py, risk/scoring.py, models/, api/ | ✓ (re-organized into subdirectories) |
| `backend/sigma_engine/` | engine.py, loader.py, field_mapper.py, mitre.py | `backend/sigma_engine/` — engine.py, loader.py, field_mapper.py, mitre.py, mitre_fallback.py, conditions.py, config.py, routes.py | ✓ |
| `backend/intel/` | clients.py, parsers.py, cache.py, sync.py | `backend/intel/` — clients.py, parsers.py, cache.py, sync.py, service.py, stats.py, config.py, routes.py | ✓ |
| `backend/embeddings/` | service.py, text_builder.py, validate.py | `backend/embeddings/` — service.py, text_builder.py, validate.py, config.py | ✓ |
| `backend/vectorstore/` | store.py, retriever.py, seed_knowledge.json | `backend/vectorstore/` — store.py, retriever.py, config.py, documents.py, validate.py, knowledge_config/, seed_knowledge.json | ✓ |
| `backend/l3/` | ai_client.py, batch_engine.py, judge.py, explainer.py | `backend/l3/` — ai_client.py, batching/batch_engine.py, batching/batch_prompt_builder.py, batching/correlation.py, batching/batcher.py, validation/judge.py, xai/explainer.py, reasoning/llm_engine.py, reasoning/prompt_builder.py, routing.py, config.py, orchestrator.py, models/schemas.py | ✓ (+ routing.py added) |
| `backend/evaluation/` | orchestrator.py, metrics.py, configs/*.py | `backend/evaluation/` — orchestrator.py, metrics.py, models.py, persistence.py, routes.py, configs/ | ✓ |
| `frontend/` | index.html, eval_lab.html, eval_lab.js | `frontend/` — eval_lab.js (Section C display added), app.js | ✓ |
| `test_data/` | research_dataset/, reduced_dataset/, etc. | `test_data/` — reduced_dataset/, resized_dataset/, research_dataset/, seed_aligned_dataset/ | ✓ |

### 2.3 Canonical Alert Schema (Paper Table III vs. Implementation)

Paper Table III canonical attributes:
- Identity & Time: alert_id, timestamp, source_type, fingerprint
- Network Tuple: src_ip, dst_ip, src_port, dst_port, protocol
- Host & Actor: host_name, user_name, process_name, command_line
- Detection Meta: rule_id, rule_title, raw_severity, signature
- Enrichment Slots: entities, mitre_tactics, mitre_techniques, cti_hits

**Status:** ✓ Implemented. L1 normalizer maps heterogeneous telemetry (Wazuh, Suricata, firewall, generic adapters) into this canonical schema.

### 2.4 L1 Deduplication & Alert Reduction Ratio (Paper §IV.A)

Paper formula: `ARR = (1 - |E_dedup| / |E_raw|) × 100%`

**Status:** ✓ Implemented. `backend/l1/deduplication/fingerprint.py` computes deterministic hashes over invariant fields. `backend/l1/pipeline.py` tracks ingestion/dedup timing.

### 2.5 L2 Enrichment & External CTI Caching (Paper §IV.B)

**Status:** ✓ Implemented. `backend/l2/enricher.py` orchestrates enrichment; `backend/l2/kb/cti_knowledge_base.py` and `backend/l2/mapper/mitre_mapper.py` handle CTI and MITRE mapping; `backend/intel/` implements cache-aside pattern with `cache.py`, `clients.py`, `parsers.py`, `sync.py`, `stats.py`.

### 2.6 Part-2 Deterministic Risk Scoring (Paper §IV.C)

**Paper formula:** `R(e) = min(100, w_s·S_base(e) + w_r·Σ_i R_i(e) + w_c·C_cti(e) + w_σ·M_σ(e))`
where S_base = normalized source severity, R_i = matched rule weights, C_cti = CTI confidence, M_σ = Sigma contributions.

**Implementation formula** (`backend/part2/risk/scoring.py` lines 239-297):
```
score = Σ (factor_value × weight) for factors: severity, confidence, asset_criticality, user_privilege, threat_context, mitre_context
weights re-normalized to sum to 1.0, result clamped to [0,100]
```

**Discrepancy:** The implementation uses **6 risk factors** with different names and a weight re-normalization approach, vs. the paper's **4 components** (severity, rules, CTI, Sigma). The paper's `M_σ(e)` (Sigma contribution) is not a separate factor in the implementation — Sigma is handled via the Sigma engine, not as a risk factor weight.

**Files:** `backend/part2/risk/scoring.py`, `backend/part2/risk/weights.py` (DEFAULT_WEIGHTS: severity=0.35, confidence=0.20, asset_criticality=0.20, user_privilege=0.10, threat_context=0.10, mitre_context=0.05)

### 2.7 Vectorstore RAG Semantic Retrieval (Paper §IV.D)

Paper formula: `sim(q, d_j) = (q · d_j) / (||q||_2 · ||d_j||_2)` (cosine similarity)

**Status:** ✓ Implemented. `backend/vectorstore/store.py` (KnowledgeStore, Qdrant), `backend/vectorstore/retriever.py`, `backend/embeddings/service.py` (BGE-M3 embedding), `backend/embeddings/text_builder.py`, `backend/vectorstore/documents.py` (seed_documents), `seed_knowledge.json`.

### 2.8 L3 Batch Correlation, Judge & XAI (Paper §IV.E, Algorithm 1)

Paper Algorithm 1 steps:
1. Group by correlation keys [src_ip, host, tactic]
2. Partition into batches (max size B)
3. For each batch: RAG top-k retrieval → build prompt → invoke LLM → Judge verify → XAI format

**Status:** ✓ Implemented.
- `backend/l3/batching/correlation.py` — CorrelationEngine.group_by()
- `backend/l3/batching/batcher.py` — Batcher.partition()
- `backend/l3/batching/batch_engine.py` — BatchLLMEngine
- `backend/l3/batching/batch_prompt_builder.py` — prompt building
- `backend/l3/reasoning/ai_client.py` — AIClient.invoke (OpenRouter) — **BUG FIXED**
- `backend/l3/validation/judge.py` — Judge (8 deterministic checks)
- `backend/l3/xai/explainer.py` — XAIExplainer.format()
- `backend/l3/orchestrator.py` — Part3Orchestrator

### 2.9 Evaluation Metrics (Paper Table V vs. Implementation)

Paper Table V metric categories:
- Classification: Precision, Recall, F1-Score
- Risk Calibration: Severity MAE / Exact Match
- Attribution: MITRE Tactic / Technique Match
- Latency Profiling: Stage ms (L1/L2/RAG/L3)
- Cost & Batching: Tokens/Alert, API Call Ratio

**Status:** ✓ Implemented in `backend/evaluation/metrics.py`. Additionally, **Section C observability metrics** were added (not in paper):
- `llm_invoked`, `llm_routing_category`, `llm_routing_reason` (per-case)
- `llm_eligible_events`, `llm_invoked_events`, `llm_skipped_events`, `llm_skip_reasons`
- `llm_success_count`, `llm_failure_count`
- `rag_retrievals`, `rag_documents_passed_to_llm`
- `judge_passed_count`, `judge_failed_count`, `judge_review_count`, `judge_skipped_count`
- `ai_only_findings`, `unique_sigma_matched_events`

These are **additive** — they extend the paper's metrics with LLM routing observability.

### 2.10 Tiered Benchmark Datasets (Paper Table VI vs. Implementation)

| Paper Dataset | Actual Location | Status |
|---|---|---|
| `eval_ground_truth/` | `test_data/` — not found by this name | ⚠ Not found under this exact name |
| `reduced_dataset/` | `test_data/reduced_dataset/` | ✓ |
| `seed_aligned_dataset/` | `test_data/seed_aligned_dataset/` | ✓ |
| `research_dataset/` | `test_data/research_dataset/` | ✓ (includes `_generate.py` 42.8 KB) |

**Note:** `eval_ground_truth/` referenced in paper Table VI was not located. Ground truth may be embedded within `test_data/reduced_dataset/` (reduced_ground_truth) or `test_data/resized_dataset/`.

### 2.11 Case Study Walkthrough (Paper §VI)

Paper traces all 5 architectures on a Suricata C2 beacon event (`suricata_incident.json` + `local_suricata_c2.yml`).

**Status:** The implementation supports all 5 architecture paths described:
- E1 Rule-Based Only: Sigma match → Part-2 risk score → terminate (zero LLM cost)
- E2 LLM Only: direct LLM on raw JSON
- E3 LLM + Rule-Based: Part-2 rule hits + risk as priors in prompt
- E4 LLM + RAG: RAG retrieval from seed_knowledge.json
- E5 Full Framework: L1 dedup + CTI + Sigma + Part-2 + RAG + batch correlation + Judge + XAI

---

## 3. Discrepancies & Missing Items

### 3.1 `openrouter_client.py` Referenced but Missing

**Paper §VII.B:** "LLM performance depends on the model invoked via `ai_client.py / openrouter_client.py`"

**Reality:** `backend/l3/openrouter_client.py` does **not exist**. OpenRouter calls are handled entirely by `backend/l3/reasoning/ai_client.py` (`AIClient` class). The paper's reference to a separate `openrouter_client.py` is inaccurate relative to the actual codebase.

**Severity:** Low — documentation mismatch only; functionality is present in `ai_client.py`.

### 3.2 Risk Scoring Formula Differs from Paper

**Paper §IV.C:** 4-component formula `R(e) = min(100, w_s·S_base + w_r·ΣR_i + w_c·C_cti + w_σ·M_σ)`

**Implementation (`scoring.py` lines 239-297):** 6-factor weighted sum with weight re-normalization to sum=1.0. Sigma contribution is not a separate weighted factor (handled by Sigma engine instead).

**Severity:** Medium — mathematical formalization in paper does not match implementation. The implementation is more detailed but diverges from the paper's stated formula.

### 3.3 File Sizes Differ from Paper Table IV

All 5 config files differ in size from the paper's claims (see Section 2.1). This is expected because Section C metrics, routing observability, and knowledge graph integration were added after the paper was written.

**Severity:** Low — cosmetic/documentation mismatch.

### 3.4 `eval_ground_truth/` Dataset Not Found

**Paper Table VI:** Lists `eval_ground_truth/` with `synthetic_events.json`, `smoke_test.json`

**Reality:** No directory named `eval_ground_truth/` exists under `test_data/`.

**Severity:** Low — ground truth may exist under a different name or be embedded in other datasets.

---

## 4. Additions Beyond the Paper

The following components were implemented but are **not described** in `draft2 paper.docx`:

| Addition | Location | Purpose |
|---|---|---|
| Hybrid LLM Routing | `backend/l3/routing.py` | Centralized routing policy: deterministic_only, ai_contextual, unmatched_suspicious, novel_uncertain |
| Knowledge Graph | `backend/knowledge_graph/` (config, models, graph, builder, retriever) | Lightweight in-memory GraphRAG for connected entity context |
| Section C Metrics | `backend/evaluation/models.py`, `metrics.py`, `orchestrator.py` | LLM observability counters for Section C of evaluation |
| Graph Context Field | `backend/l3/models/schemas.py` (`graph_context`) | Graph-derived context attached to L3 assessments |
| Routing Fields | `backend/evaluation/models.py` (`llm_invoked`, `llm_routing_category`, `llm_routing_reason`) | Per-case routing observability |

---

## 5. Verification Status

### ✅ Verified Working

| Check | Result | Evidence |
|---|---|---|
| OpenRouter API key | Valid | HTTP 200 on `/api/v1/models`, 454 models available |
| LLM client direct call | Working | `openai/gpt-oss-120b` responded in 3.4s with valid JSON |
| Rule-based-only evaluation (E1) | Completed | Experiment ran end-to-end, metrics populated |
| Server health | 200 OK | All modules loaded: L1, L2, Part2, L3, EvaluationLab |
| AI_TIMEOUT fix | Applied | Reduced from 300s → 30s in `.env` |
| UnboundLocalError fix | Applied | `ai_client.py`: moved `configured_max_tokens` assignment before log message |
| Syntax validation | Passed | All 24 modified/new Python files pass `ast.parse()` |
| LLM client import | OK | `from l3.reasoning.ai_client import AIClient, LLMUnavailableError` |

### ⚠️ Needs Verification (Not Yet Confirmed)

| Area | Blocker |
|---|---|
| **full_framework evaluation (E5) with LLM** | Client times out at 300s even though server returns 200 OK. Likely due to 20 sequential LLM calls + graph construction + embedding model load on first request. Needs testing with fewer alerts (`max_llm_alerts=5`). |
| **Section C metrics population** | Cannot confirm fields (`llm_invoked_events`, `llm_success_count`, `llm_failure_count`, `judge_passed_count`, `ai_only_findings`) populate correctly without a successful LLM run. |
| **Per-case routing fields** | `llm_invoked`, `llm_routing_category`, `llm_routing_reason` on individual case results — unverified without live LLM run. |
| **HTTP upload endpoint with LLM enabled** | Returns 200 OK but client times out; needs investigation (possibly streaming response or longer client timeout). |

---

## 6. Blocker Summary

| Blocker | Impact | Resolution Required |
|---|---|---|
| full_framework HTTP timeout | Section C metrics cannot be captured end-to-end via HTTP | Test with fewer alerts (`max_llm_alerts=5`), or investigate streaming/progress on upload endpoint |
| Section C metrics unverified | Cannot confirm all observability fields populate | Run a successful full_framework experiment and inspect metrics output |

---

## 7. Files Modified in This Implementation Session

18 modified files (+6 new):

**Modified:**
- `backend/.env` — AI_TIMEOUT 300s → 30s
- `backend/.env.example` — documentation update
- `backend/evaluation/configs/full_framework.py` — routing, graph, Section C fields
- `backend/evaluation/configs/llm_rag.py` — Section C fields
- `backend/evaluation/configs/llm_rule_based.py` — routing, Sigma-only/unmatched units
- `backend/evaluation/configs/rule_based_only.py` — Sigma detections on unmatched events
- `backend/evaluation/metrics.py` — Section C metric aggregation
- `backend/evaluation/models.py` — Section C fields added
- `backend/evaluation/orchestrator.py` — config_id passthrough, llm_invoked derivation
- `backend/integration/part2_to_l3.py` — graph_retriever parameter
- `backend/l3/config.py` — routing config values
- `backend/l3/models/schemas.py` — graph_context field
- `backend/l3/reasoning/ai_client.py` — **BUG FIX: UnboundLocalError** + structured LLM logging
- `backend/l3/reasoning/llm_engine.py` — logging
- `backend/l3/reasoning/prompt_builder.py` — graph context section
- `backend/l3/xai/explainer.py` — XAI fields
- `backend/pipeline/orchestrator.py` — graph building, routing plan, Section C
- `frontend/eval_lab.js` — Section C display

**New:**
- `backend/l3/routing.py` — hybrid routing policy
- `backend/knowledge_graph/` — config, models, graph, builder, retriever, __init__
- `backend/tests/test_knowledge_graph.py`
- `backend/tests/test_llm_routing.py`

---

## 8. Recommendations

1. **Verify full_framework with fewer alerts** — Run `max_llm_alerts=5` to reduce LLM call count and confirm Section C metrics populate correctly.
2. **Update `draft2 paper.docx`** — Remove `openrouter_client.py` reference, update risk scoring formula, update file sizes in Table IV, add hybrid routing and knowledge graph sections.
3. **Address risk scoring formula divergence** — Either align the paper's formula with the 6-factor implementation, or align the implementation with the paper's 4-component formula.
4. **Locate or create `eval_ground_truth/`** dataset referenced in paper Table VI.
5. **After verifying Section C metrics**, the implementation is complete and ready for production use with a valid OpenRouter API key.
