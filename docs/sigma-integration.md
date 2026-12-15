# Sigma Detection Integration

A lightweight, additive Sigma layer (`backend/sigma_engine/`) operating
alongside the existing deterministic Part 2 rule engine. It is integrated
into the main pipeline and Evaluation Lab configurations **E1, E4, and E5
only** — E2 (LLM Only) and E3 (LLM + RAG) are completely unchanged and never
execute Sigma. There is no E6/E7.

## Principles

- Sigma is **additional evidence only**: it never creates alerts by itself,
  never alters existing rules, evidence lists, risk scores, LLM prompts, or
  Judge outcomes, and never introduces LLM calls or RAG retrievals.
- Attachment happens at the single existing integration point
  `assess_events()` (`backend/part2/api/assessment_routes.py`), which only
  E1/E4/E5 and the main pipeline call. Matches are evaluated once per
  alerted event, deduplicated by rule ID, and carried through Part 2 →
  L3 (`sigma_detections`, appended last) → final assessments and eval case
  results (`CaseConfigResult.sigma_detections`), always labelled `Σ Sigma`.
- If Sigma is unavailable, misconfigured, the repository is empty, or a
  rule fails: existing deterministic detection continues exactly as before.
- SigmaHQ rules are **not** downloaded. The repository ships three
  clearly-labelled **local example** rules (not official SigmaHQ rules);
  drop your own YAML files in and they load without code changes.

## Rule repository

`backend/sigma_rules/{windows,linux,network,cloud}/` — any `*.yml`/`*.yaml`
file anywhere under the repository is discovered (override the location
with `SIGMA_RULES_DIR`). Rules load **once** at startup (warmed in the
FastAPI lifespan), are cached in memory, and indexed by log-source product.
Reload on demand with `POST /api/sigma/reload`; inspect via
`GET /api/sigma/status`. Original rule IDs, titles, descriptions, authors,
references, levels, tags, and false-positive notes are preserved.

## Supported Sigma subset (honest scope)

Supported: selection mappings (AND), selection lists of mappings (OR),
bare keyword lists (matched against `message`), modifiers `contains`,
`startswith`, `endswith`, `gt/gte/lt/lte`, `re`, `exists`, `all`, the
`|`-modifier combination semantics, case-insensitive string equality with
`*`/`?` wildcards, numeric comparisons, conditions with `and/or/not`,
parentheses, `1 of <pattern>`, `all of <pattern>`, and `them`.

Explicitly **unsupported** (rule is marked unsupported, recorded with a
reason, and never treated as a match): correlations, condition pipes,
`near`, and modifiers such as `base64`, `base64offset`, `utf16le`,
`utf16be`, `wide`, `windash`, `expand`, `cased`, `re|ignorecase` variants
beyond plain `re`. This is a subset of the Sigma specification — not full
Sigma support.

## Event field mapping (`sigma_engine/field_mapper.py`)

Normalized events are flattened to dotted keys; Sigma field names match
case/underscore-insensitively through this alias table (complete list in the
module): `message`, `event_type`, `action`, `source_platform`, `severity`,
`source.ip`, `destination.ip`, `source.port`, `destination.port`,
`source.hostname` (aliases: hostname/ComputerName), `user.name`
(aliases: UserName/SubjectUserName/TargetUserName/AccountName, falling back
to the enriched user context), `process.name` (aliases: Image/ProcessName),
`process.command_line` (CommandLine), `network.protocol`, `event_id`.
Missing fields simply do not match. Log-source filtering uses
`logsource.product` aliases (windows→wazuh/windows, linux→linux/unix/wazuh,
network→suricata/firewall/network, cloud→aws/azure/gcp/cloud); rules with
no/unknown product are always evaluated, and unknown-platform events
evaluate all rules rather than skipping any.

## ATT&CK resolution: cache → hardcoded → unresolved

For every `attack.*` tag on a matched rule, metadata is resolved with
provenance `mitre_cache` → `hardcoded_fallback` → `unresolved`, reusing the
existing `intel` MITRE cache (no duplicate client/cache/parser, no live
per-event requests):

1. Synchronised ATT&CK cache (`mitre_techniques`/`mitre_tactics` stores).
2. Existing hardcoded mappings: L2 keyword mapper techniques
   (T1110/T1548/T1059…) — unchanged — for technique names/tactics.
3. Completed fallback records in `sigma_engine/mitre_fallback.py` for
   identifiers the shipped Sigma rules use that were missing:
   **T1071** (Application Layer Protocol, Command and Control) and tactic
   IDs **TA0006** Credential Access, **TA0004** Privilege Escalation,
   **TA0011** Command and Control.
4. Otherwise the raw identifier with `unresolved` provenance.

MITRE synchronisation is automatic: the existing background sync starts at
application startup by default (`INTEL_SYNC_ON_STARTUP`, default on; set
to `false` to opt out), reuses a cache younger than
`INTEL_SYNC_INTERVAL_SECONDS` instead of re-downloading, and keeps the
last valid cache on failure. Sigma detection never depends on the network.

## Configuration

`SIGMA_ENABLED=true` (default) and optional `SIGMA_RULES_DIR`; see
`backend/.env.example`. The generic `AI_*` LLM configuration is untouched.

**Dependency note:** YAML parsing uses PyYAML when importable. It is
already present in the project virtual environments as a transitive
dependency but is not listed in `requirements.txt`; nothing was installed
or changed for this integration. If PyYAML is absent, Sigma disables
itself gracefully (status endpoint reports this) and the application is
otherwise unaffected. Pinning `PyYAML` in requirements is a recommended
follow-up for fresh installs.

## Manual verification (user-performed)

1. Start the application; check `GET /api/sigma/status` (3 local example
   rules loaded, no load errors) and `GET /api/intel/status` (background
   MITRE sync running/completed).
2. Main app: paste a Wazuh failed-logon event (`authentication_failure`),
   run the full pipeline, and confirm the alert card shows a `Σ Sigma`
   section (rule `7c4e0001-...-0001`, T1110, provenance present).
3. Evaluation Lab: run E1/E4/E5 and open a case detail — Sigma evidence
   appears under `Σ Sigma Detections`; run E2/E3 and confirm no Sigma
   section and unchanged behaviour.
4. Add your own `.yml` rule under `backend/sigma_rules/`, call
   `POST /api/sigma/reload`, and re-run — no restart or code change needed.
5. Disable with `SIGMA_ENABLED=false` (or empty the directory) and confirm
   the application behaves exactly as before Sigma existed.

> Note: because E1/E4/E5 now attach Sigma evidence, their outputs differ
> from historical benchmark runs. Historical results were not modified and
> do not represent the Sigma-enabled implementation.
