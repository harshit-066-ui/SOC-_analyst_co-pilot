# External Cybersecurity Intelligence Integration

Minimal, cache-first integration of three official external intelligence
sources into the existing SOC Analyst Co-Pilot. The existing deterministic
pipeline, hardcoded intelligence, generic LLM configuration, and Evaluation
Lab architectures (E1–E5) are unchanged; this integration is additive only.

## Sources

| Source | Endpoint (default) | Auth | How it is used |
|---|---|---|---|
| MITRE ATT&CK (STIX 2.1 Enterprise bundle) | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` | None | Background sync only. Slim technique/tactic records (ID, name, description, tactics, platforms, detection guidance, references) stored locally; looked up by technique ID already produced by the existing keyword mapper. Never performs live lookups during event processing, and never infers new technique mappings. |
| NIST NVD (CVE API 2.0) | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Optional `apiKey` header (`NVD_API_KEY`, may be blank) | Selective, cache-first per-CVE lookup. Only CVE IDs explicitly present in an event are considered (bounded per event), and NVD is queried live only when the cached record is missing or stale. Successful responses — including valid "not found" answers — are cached. |
| CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | None | Background sync only. Local CVE membership lookup during enrichment; never queried live per event. |

## Storage and synchronisation

- Records are stored as JSON files under `backend/output/intelligence_cache/`
  (the same file-storage convention the Evaluation Lab already uses; no new
  database). Override with `INTEL_CACHE_DIR`.
- Synchronisation runs automatically on a background daemon thread at
  application startup (`INTEL_SYNC_ON_STARTUP`, default on; set it to
  `false` to opt out), independent of event processing, repeating every
  `INTEL_SYNC_INTERVAL_SECONDS` (default daily). A cache younger than the
  interval is reused instead of re-synchronising. It can also be triggered
  manually anytime with `POST /api/intel/sync`.
- `GET /api/intel/status` reports per-store record counts, last sync time,
  whether a sync is running, and process-lifetime operational counters.
- Syncs upsert changed records (added/updated/unchanged counts) and retain
  previously synced records. A failed/invalid sync never overwrites or
  deletes valid cached intelligence. Writes are atomic (temp file + rename).
- Every record carries provenance: source name, source record ID, source
  URL, source last-updated timestamp (where the source provides one), and
  the local sync/retrieval timestamp. Missing metadata is left empty —
  never fabricated.

## Lookup priority and fallback

During L2 enrichment (`backend/l2/enricher.py`), after the existing
hardcoded enrichment has run unchanged:

1. Locally cached API-backed intelligence (MITRE by already-mapped
   technique ID; KEV membership + NVD record for CVE IDs present in the
   event).
2. Existing hardcoded intelligence (keyword MITRE mappings, curated CTI
   KB, mock asset/user/threat context, deterministic rules) — always
   retained, never replaced or disabled.
3. If both provide information they coexist, deduplicated by
   source + record ID, each with its own provenance.
4. If an external API is unavailable or returns invalid data, processing
   continues with the last valid cache plus hardcoded intelligence.
   Missing information does **not** imply a threat/technique does not exist.
5. If neither source has relevant information, the result is simply
   "unavailable" for that item — nothing is invented.

Results are attached to the enriched event as the additive
`external_intelligence` field. This does not feed the deterministic rule
engine, risk scoring, RAG, Judge, or LLM prompts, and cannot change any
existing decision.

## Performance preservation

- Normal path = in-memory dict lookups against lazily loaded cache files.
- MITRE (~50 MB bundle) and CISA KEV are downloaded only by background
  sync, never per event.
- NVD live requests are selective (explicit CVE in event, cache
  miss/stale only), bounded per event (`INTEL_MAX_CVES_PER_EVENT`),
  short-timeout, rate-limit respecting (bounded `Retry-After` handling),
  and cacheable including negative results; disable entirely with
  `INTEL_NVD_LIVE_LOOKUP_ENABLED=false`.
- No new dependencies (`httpx` was already used), no embedding/vector-store
  changes, no bulk sync into Qdrant, descriptions truncated when attached
  to events (`INTEL_MAX_DESCRIPTION_CHARS`).

## Configuration

All variables are optional and documented in `backend/.env.example`
(`INTEL_*`, `NVD_API_KEY` — blank by default). The existing generic AI/LLM
configuration (`AI_API_KEY`, `AI_BASE_URL`, `AI_PRIMARY_MODEL`,
`AI_FALLBACK_MODEL`, …) is preserved exactly and is independent of this
integration. Never commit a real NVD key.

## Benchmark Section C — Operational Performance

The Evaluation Lab now also reports, per architecture (E1–E5), an additive
`section_c` block alongside — never instead of — the existing metrics:

- **C1** total processing time (measured per-configuration wall clock;
  falls back to summed per-case latencies, labelled as such)
- **C2** average processing time per scenario — denominator is always
  **attempted** scenarios
- **C3** actual LLM request count (0 for non-LLM architectures)
- **C4/C5** input/output tokens **as reported by the provider** in its
  usage metadata; when a provider does not report usage the value is
  `null` (UI: N/A) — never estimated
- **C6** external API requests by source and kind (MITRE/NVD/CISA ×
  background-sync/live), with local cache lookups/hits counted
  separately and never as API requests
- **C7** local cache lookup time, live API lookup time, and background
  sync time measured during the run
- **C8** attempted/completed/failed scenarios plus API-related and
  LLM-related failure counts (failed scenarios are retained, not excluded)

Experiments recorded before Section C existed load and display unchanged
(all Section C values N/A). No existing metric, formula, architecture
definition, dataset, or scenario ID was modified.

## Manual verification (user-performed)

1. (Optional) Set `NVD_API_KEY` in `backend/.env` for higher NVD rate limits.
2. Start the application — synchronisation begins automatically in the
   background; poll `GET /api/intel/status` until it completes (or call
   `POST /api/intel/sync` to force a sync at any time).
3. Upload/paste an event mentioning a known CVE (e.g. `CVE-2021-44228`)
   and/or a brute-force event; inspect the enriched output's
   `external_intelligence` field for provenance-tagged records.
4. Run an Evaluation Lab experiment and confirm Section C appears under
   the comparative results for every selected architecture.
5. With the network/API unavailable, confirm events still process using
   cached + hardcoded intelligence (existing behaviour preserved).

## Limitations

- The ATT&CK bundle has no delta API; each sync downloads the full
  (~50 MB) bundle in the background and upserts changed records.
- ATT&CK lookup is by technique ID only (from existing mappings/rules);
  no automatic event→technique inference is attempted.
- Cache lookup timing (Section C7) currently covers the ATT&CK index
  lookups; KEV/NVD cache reads are counted but not separately timed.
- Token counts depend on the provider returning `usage` metadata; some
  OpenAI-compatible endpoints omit it, in which case C4/C5 correctly
  report N/A.
- Intelligence counters are process-lifetime deltas used per benchmark
  configuration; they reset when the application restarts.
