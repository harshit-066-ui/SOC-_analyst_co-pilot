# Threat Intelligence & Detection Content Manager

API-driven synchronisation and governed activation of external detection
content on top of the existing `intel/` and `sigma_engine/` subsystems
(no duplicate clients, caches, or parsers were introduced).

## Architecture

```
SigmaHQ archive (GitHub) ──► contentmgr.sigma_sync ──► validation pipeline
                                                            │ manifest (output/content_manager/)
                                                            │ candidates/ (staged, not loaded)
                              analyst approve + activate ──► active/ ──► sigma_engine (merged store)
MITRE STIX / CISA KEV ─────► intel.sync (background, at startup) ──► intel cache ──► L2 enrichment,
                                                                                      Sigma ATT&CK resolution,
                                                                                      RAG indexing
NVD API 2.0 ───────────────► intel.service (selective, cache-first) ──► intel cache ──► enrichment/RAG
vectorstore (Qdrant) ◄── intel_documents() (bounded) ◄── caches + content manifest
```

## Synchronisation workflow

| Source | Mechanism | Trigger |
|---|---|---|
| MITRE ATT&CK | Existing `intel.sync` daemon thread; fresh cache reused within `INTEL_SYNC_INTERVAL_SECONDS` | Automatic at startup (`INTEL_SYNC_ON_STARTUP`, default on; `false` opts out) |
| CISA KEV | Same existing background sync | Automatic at startup |
| NVD | Selective per-CVE lookup, cache-first (30-day TTL, tombstones) | Only for CVE IDs present in events; never bulk |
| SigmaHQ | Single archive download (`SIGMAHQ_ARCHIVE_URL`), zip-traversal-guarded, per-file/total size caps, bounded retries + `Retry-After` handling | Manual: Eval Lab admin button or `POST /api/content/sync/sigmahq`; optional startup via `CONTENT_SIGMAHQ_SYNC_ON_STARTUP=true` |

No source is ever queried live per security event (the pre-existing
selective NVD lookup on cache miss/stale is the only in-path network
call, and it is disableable with `INTEL_NVD_LIVE_LOOKUP_ENABLED=false`).

## Validation & approval workflow

Downloaded rules are parsed (`yaml.safe_load` — data only, never executed)
and classified: parse errors → `REJECTED`; unsupported engine features
(correlations, pipes, `near`, unsupported modifiers) → `UNSUPPORTED`;
no field resolvable by the event mapper → `UNSUPPORTED`; duplicate rule
IDs vs local rules or already-tracked external rules → `REJECTED`
(conflict flagged when content differs); otherwise `VALIDATED` and staged
under `backend/sigma_rules_external/candidates/`. The Sigma engine loads
only `backend/sigma_rules_external/active/`, populated exclusively by an
analyst **Approve → Activate** sequence (Eval Lab admin card or
`POST /api/content/rules/action?key=…&action=activate`). Changed upstream
content for a previously ACTIVE rule removes its active copy and requires
re-validation/re-activation. Local project rules are never overwritten.

## Rule engine integration

Approved external rules merge into the existing Sigma engine as a
separate provenance class (`rule_source: sigma_external:…` vs
`sigma_local:…`). Deterministic Part 2 rules, thresholds, and the risk
calculation are untouched; Sigma remains additive evidence attached at
`assess_events()` (E1/E4/E5 + main pipeline only). MITRE resolution for
Sigma tags follows cache → hardcoded fallback → unresolved.

## RAG / LLM / Judge / XAI

- **RAG:** `vectorstore.documents.intel_documents()` builds bounded,
  deduplicated documents from the MITRE cache (≤1000), KEV (≤500 most
  recent), cached NVD records (≤500), and validated Sigma descriptions
  (≤500), each with source/provenance metadata. They seed the existing
  Qdrant store chunked on first use, or on demand via
  `POST /api/content/index-rag`. Retrieval stays top-k/threshold bounded
  (existing integration limits) — the full intelligence corpus is never
  loaded into a prompt.
- **LLM:** prompts gain bounded, labelled `[SIGMA DETECTIONS]` and
  `[EXTERNAL INTELLIGENCE]` sections (omitted when empty), in both the
  single-alert and batch builders. OpenRouter/gpt-oss-120b configuration
  is unchanged.
- **Judge:** the same 8 deterministic checks run (no LLM judge calls);
  MITRE consistency now also accepts technique IDs supplied via Sigma
  detections, and unsupported-claim scanning automatically grounds
  CVE/technique claims present in supplied evidence. The Judge still
  cannot override deterministic decisions.
- **XAI:** supporting factors/context/evidence summary gain Sigma-match
  and intel-source lines when present; otherwise output is unchanged.

## Evaluation

E1–E5 definitions, formulas, datasets, scenario IDs, and historical
results are preserved. Configs gain an additive `detection_content`
block: local/external Sigma counts, unique external events, existing×
external overlap, additional evidence items, unsupported rule count,
intel cache hits/lookups, external API requests, sync failures, retrieval
hits per alerted case (a volume proxy — **not** a relevance/accuracy
score), Sigma evaluation time, and processing overhead. New runs are
post-integration results; historical records predate these fields and
display N/A. No accuracy improvement is claimed without same-dataset
plus unseen-dataset measurement.

## Performance

Syncs are background/daemon-thread only; Sigma candidates are indexed by
logsource product plus a sound single-selection event-type pre-filter;
per-event Sigma evaluations for distinct alerted events run on a bounded
thread pool (4) at the integration point with deterministic attachment
order; RAG retrieval remains top-k/threshold-bounded; latencies are
recorded separately (intel cache/live/sync counters, Sigma evaluation
time in engine stats and eval metrics, existing RAG/LLM/Judge component
timings in the pipeline performance report).

## Manual verification (user-performed)

1. Start the app; confirm `GET /api/content/status` reports SigmaHQ
   manifest counts and intel cache counts; MITRE sync starts automatically.
2. Eval Lab → *Threat Intelligence & Detection Content*: **Sync SigmaHQ
   Rules**, wait, then filter/search rules. Approve + Activate a rule.
3. Run the main pipeline on a matching event — the alert card shows the
   `Σ Sigma` section with the external rule and ATT&CK provenance.
4. Run E1/E4/E5: case details show local vs external Sigma evidence and
   DET rows under Section C. Run E2/E3: no Sigma evidence, unchanged.
5. **Index Intelligence into RAG**, then run E5/E3 and confirm retrieved
   CTI cites MITRE/KEV/NVD/Sigma sources with provenance.

## Limitations

- SigmaHQ sync uses the unauthenticated public archive (no GitHub token);
  startup sync for SigmaHQ is opt-in (manual endpoint is the default path).
- Full Sigma specification support is not claimed (see
  `docs/sigma-integration.md` for the supported subset).
- Retrieval "hits per alerted case" is a volume proxy, not relevance.
- RAG indexing of synchronized intelligence happens at first search
  (seed) or on demand via the index endpoint; a running process does not
  auto-reindex after later MITRE syncs.
- Processing overhead (wall − summed case latencies) has configuration-
  dependent semantics (per-event latencies differ by config); treat as a
  rough proxy alongside the C1 wall-clock total.
