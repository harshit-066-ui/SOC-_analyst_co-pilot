# Additional Cybersecurity Scenarios v1

**Dataset ID:** `additional_scenarios_v1`
**Version:** 1.0.0
**Created:** 2026-12-13
**Status:** Synthetic evaluation data — strictly additive; no existing
datasets were modified.

> **Synthetic-data disclaimer.** Every event in this dataset is
> fabricated for evaluation purposes. External IP addresses use IETF
> documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
> `203.0.113.0/24`), simulated domains use the reserved `.test` TLD,
> and internal hosts use RFC 1918 space. No real organizations, real
> users, real malicious infrastructure, or real personal information
> are represented. Labels reflect scenario evidence, not verified
> real-world incident outcomes.

## Contents

```text
test_data/additional_scenarios_v1/
├── DATASET_README.md            (this file)
├── _generate.py                 (regenerates all files + runs validation)
├── manifests/
│   └── dataset_manifest.json    (machine-readable counts & scenario index)
├── events/
│   ├── wazuh_scenarios.json     (42 events / 17 scenarios)
│   ├── suricata_scenarios.json  (31 events / 17 scenarios)
│   └── firewall_scenarios.json  (22 events / 16 scenarios)
└── ground_truth/
    ├── wazuh_ground_truth.json
    ├── suricata_ground_truth.json
    ├── firewall_ground_truth.json
    └── all_ground_truth.json    (95 labels)
```

## Dataset summary

| Metric | Value |
|---|---:|
| Total scenarios | 50 (`ADD-001` … `ADD-050`) |
| Wazuh scenarios | 17 (`ADD-001`–`ADD-017`) |
| Suricata scenarios | 17 (`ADD-018`–`ADD-034`) |
| Firewall scenarios | 16 (`ADD-035`–`ADD-050`) |
| Total raw events | 95 |
| Malicious scenarios | 25 |
| Benign scenarios | 25 |
| Malicious event labels | 63 |
| Benign event labels | 32 |
| Multi-event scenarios | 16 |
| Single-event scenarios | 34 |

## Scenario catalogue

| Scenario | Source | Title | Label | Events | Expected rules |
|---|---|---|---|---:|---|
| ADD-001 | wazuh | SSH brute-force attack (failed) | malicious | 5 | AUTH-001 |
| ADD-002 | wazuh | Sub-threshold failed SSH attempts | benign | 3 | — |
| ADD-003 | wazuh | Brute force followed by successful login | malicious | 6 | AUTH-001 |
| ADD-004 | wazuh | Password spraying across multiple accounts | malicious | 6 | AUTH-001 |
| ADD-005 | wazuh | Routine administrator login | benign | 1 | — |
| ADD-006 | wazuh | Sudo privilege escalation to root shell | malicious | 1 | PRIV-001 |
| ADD-007 | wazuh | Scheduled administrative sudo (logrotate) | benign | 1 | PRIV-001 |
| ADD-008 | wazuh | Reverse-shell style bash execution | malicious | 1 | — |
| ADD-009 | wazuh | PowerShell encoded-command execution | malicious | 1 | — |
| ADD-010 | wazuh | Certutil download cradle (LOLBin) | malicious | 1 | — |
| ADD-011 | wazuh | Malware download then execution chain | malicious | 3 | — |
| ADD-012 | wazuh | Persistence via scheduled task creation | malicious | 1 | — |
| ADD-013 | wazuh | Unauthorized account creation + privilege | malicious | 2 | — |
| ADD-014 | wazuh | Modification of /etc/passwd | malicious | 1 | — |
| ADD-015 | wazuh | Invalid-username login sweep | malicious | 6 | AUTH-001 |
| ADD-016 | wazuh | Auth failure with missing fields | benign | 1 | — |
| ADD-017 | wazuh | Odd-hour login then privilege activity | malicious | 2 | PRIV-001 |
| ADD-018 | suricata | Inbound connection from hostile host | malicious | 1 | — |
| ADD-019 | suricata | Normal outbound HTTP flow | benign | 1 | — |
| ADD-020 | suricata | Normal outbound HTTPS/TLS flow | benign | 1 | — |
| ADD-021 | suricata | Malware download detection | malicious | 1 | — |
| ADD-022 | suricata | Periodic C2 beaconing flows | malicious | 3 | — |
| ADD-023 | suricata | DNS query to suspicious-looking domain | benign | 1 | — |
| ADD-024 | suricata | Routine DNS resolution | benign | 1 | — |
| ADD-025 | suricata | External port scan of web-prod-01 | malicious | 6 | — |
| ADD-026 | suricata | SSH brute-force connection burst | malicious | 4 | — |
| ADD-027 | suricata | Self-signed TLS cert to C2 domain | malicious | 1 | — |
| ADD-028 | suricata | Web exploit attempt (SQLi) | malicious | 1 | — |
| ADD-029 | suricata | Outbound connection to uncommon port | malicious | 1 | — |
| ADD-030 | suricata | Blocked inbound malicious connection | benign | 1 | — |
| ADD-031 | suricata | Authorized vulnerability scan | benign | 2 | — |
| ADD-032 | suricata | ICMP ping sweep reconnaissance | malicious | 4 | — |
| ADD-033 | suricata | High-volume outbound flow | benign | 1 | — |
| ADD-034 | suricata | EVE alert missing optional fields | benign | 1 | — |
| ADD-035 | firewall | Blocked outbound to uncommon port | benign | 1 | — |
| ADD-036 | firewall | Normal outbound HTTPS | benign | 1 | — |
| ADD-037 | firewall | Blocked unauthorized inbound attempt | benign | 1 | — |
| ADD-038 | firewall | Allowed inbound web traffic | benign | 1 | — |
| ADD-039 | firewall | Repeated blocked inbound attempts | benign | 3 | — |
| ADD-040 | firewall | Allowed outbound to suspicious host/port | malicious | 1 | — |
| ADD-041 | firewall | Internal lateral movement (SMB) | malicious | 1 | — |
| ADD-042 | firewall | Administrative SSH via bastion | benign | 1 | — |
| ADD-043 | firewall | Port scan blocked at edge | benign | 3 | — |
| ADD-044 | firewall | DNS to unauthorized resolver denied | benign | 1 | — |
| ADD-045 | firewall | Periodic C2 beacon connections allowed | malicious | 3 | — |
| ADD-046 | firewall | Routine internal DB traffic | benign | 1 | — |
| ADD-047 | firewall | Large outbound data transfer | benign | 1 | — |
| ADD-048 | firewall | Implicit deny policy violation log | benign | 1 | — |
| ADD-049 | firewall | Firewall event missing source IP | benign | 1 | — |
| ADD-050 | firewall | Conflicting firewall action/message | benign | 1 | — |

## Labeling methodology

- Labels are **per event** (`malicious` | `benign`) and reflect the
  evidence in the event and its scenario context.
- **Blocked/dropped malicious attempts are labeled `benign`.** When a
  firewall or IDS stops a malicious connection before it reaches the
  host (ADD-030, ADD-035, ADD-037, ADD-039, ADD-043, ADD-044), there is
  no confirmed compromise. This matches the convention in
  `research_dataset` ground truth. The `notes` field explains the
  malicious intent.
- **Suspicious-but-inconclusive activity is labeled `benign`** (e.g.
  ADD-023, ADD-033, ADD-047, ADD-013-adjacent odd-hour logins without
  follow-on evidence).
- Multi-event attack sequences label **every** event in the sequence
  with the scenario outcome (e.g. all C2 beacon flows in ADD-022 are
  `malicious`).
- `expected_risk_level` is populated for every label: `high` for
  malicious scenarios, `critical` for confirmed-compromise chains
  (ADD-008, ADD-011, ADD-017, ADD-021, ADD-022, ADD-027, ADD-045),
  `low` for routine benign activity, and `null` for
  suspicious/blocked/edge cases where a deterministic risk level
  cannot be asserted.

## Event-ID / ground-truth methodology

Ground-truth `event_id` values are **not** the raw `id` strings
(`ADD-001-E01`, etc.). They are the normalized L1 event IDs produced by
`backend/l1/adapters/base_adapter.py::generate_event_id()`:

```text
event_id = sha256("{id}|{timestamp}|{@timestamp}|{line_number}")[:16]
```

`line_number` is the 1-based index of the event inside its source JSON
array file, matching `backend/l1/pipeline.py` (`enumerate(...,
start=1)` per uploaded file). Because each source file is processed
independently, indices restart at 1 per file — the same convention used
by `test_data/research_dataset/_generate.py`.

Every ground-truth label maps to exactly one normalized event; there
are no orphaned labels and no duplicate label IDs. All 95 events
normalize successfully under the real L1 adapters and survive L1
SHA-256 fingerprint deduplication (verified by `_generate.py`).

## Expected rule coverage

Only rules that genuinely exist in
`backend/part2/rules_config/rules.json` are referenced:

| Rule | Semantics | Scenarios |
|---|---|---|
| `AUTH-001` | ≥5 `authentication_failure` events per `source.ip` within 5 min | ADD-001, ADD-003, ADD-004, ADD-015 |
| `PRIV-001` | privileged `user_context.privilege_level` (admin/system/root…) | ADD-006, ADD-007, ADD-017 |
| `ASSET-001` | `asset_context.criticality == critical` | *(not assigned — see note)* |

**Important:** `expected_rule_ids` lists the rules a scenario is
*designed to exercise*, not an exhaustive list of every rule that may
incidentally fire after L2 context enrichment. For example,
`PRIV-001` will technically fire on any event whose user resolves to a
privileged account (including routine admin logins), and `ASSET-001`
can fire on any event touching the critical `db-prod-01` asset. This
matches the labeling convention of `research_dataset`, where only
scenario-central rules are listed. Malicious scenarios with no matching
rule (e.g. ADD-008–ADD-014, all Suricata/Firewall scenarios) carry an
empty `expected_rule_ids` list deliberately — they evaluate LLM/context
reasoning rather than rule coverage.

## Edge cases included

| Scenario | Edge case |
|---|---|
| ADD-016 | Wazuh auth failure missing srcip/user fields |
| ADD-034 | Suricata EVE alert missing `severity`/`category` |
| ADD-048 | Firewall implicit-deny / policy-violation record |
| ADD-049 | Firewall event missing `src_ip`/`src_port` |
| ADD-050 | Firewall event with conflicting action vs. message |

## Limitations of synthetic evaluation

- Events are hand-authored templates, not captured telemetry; field
  variety is narrower than production logs.
- L2 enrichment uses the project's static mock asset/user/threat
  tables, so `expected_rule_ids` assumes those resolutions.
- Blocked-attack labeling (`benign`) measures *outcome*, not *intent*;
  evaluators wanting intent-based labels should treat the `notes`
  field as authoritative.
- Deduplication is fingerprint-based on normalized fields; all events
  here were verified to produce unique fingerprints, so dedup count
  should be 0 for this dataset.

## Loading the dataset manually

Upload each file under `events/` to the L1 ingestion endpoint (one file
per request preserves the per-file line numbering used for event IDs):

```bash
curl -s -X POST localhost:8000/api/l1/upload \
  -F "files=@test_data/additional_scenarios_v1/events/wazuh_scenarios.json"
curl -s -X POST localhost:8000/api/l1/upload \
  -F "files=@test_data/additional_scenarios_v1/events/suricata_scenarios.json"
curl -s -X POST localhost:8000/api/l1/upload \
  -F "files=@test_data/additional_scenarios_v1/events/firewall_scenarios.json"
```

Ground truth for the evaluation lab:

```text
test_data/additional_scenarios_v1/ground_truth/all_ground_truth.json
test_data/additional_scenarios_v1/ground_truth/wazuh_ground_truth.json
test_data/additional_scenarios_v1/ground_truth/suricata_ground_truth.json
test_data/additional_scenarios_v1/ground_truth/firewall_ground_truth.json
```

Each file follows the `GroundTruthDataset` schema used by
`backend/evaluation/models.py` (`dataset_id`, `name`, `description`,
`is_synthetic`, `labels[]` with `event_id`, `label`,
`expected_rule_ids`, `expected_risk_level`, `notes`, `is_synthetic`).

## Regenerating / re-validating

```bash
python3 test_data/additional_scenarios_v1/_generate.py
```

The script rewrites all dataset files deterministically and runs a
static validation pass (scenario IDs, distribution, JSON parsing,
ground-truth↔normalized-event mapping using the real L1 adapters,
dedup simulation, label/rule sanity, timestamp ordering, synthetic-IP
checks). It does not start servers or call external services.
