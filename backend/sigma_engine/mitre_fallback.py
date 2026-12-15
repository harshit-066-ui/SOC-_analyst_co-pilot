"""Hardcoded MITRE ATT&CK fallback records for the integrated Sigma rules.

Only identifiers actually used by the Sigma rules shipped in
``backend/sigma_rules/`` are recorded here, and only where the existing
hardcoded intelligence does not already cover them:

- Technique ``T1071`` (name/tactic linkage) — absent from the L2 keyword
  mapper; its name is also already present in the Part 2 ``NET-C2-001``
  rule definition.
- Tactic IDs for ``credential_access`` (TA0006), ``privilege_escalation``
  (TA0004), and ``command_and_control`` (TA0011) — tactic *names* exist in
  the L2 mapper, but no tactic IDs exist anywhere in the codebase.

Technique names/tactics for T1110, T1548, and T1059 are **not**
duplicated here: they already exist in ``l2.mapper.mitre_mapper.MAPPINGS``
and are reused by ``sigma_engine.mitre`` as the hardcoded fallback.
No descriptions are invented; fallback records deliberately omit them.
"""

from __future__ import annotations

# Tactic slug (as used in Sigma ``attack.<slug>`` tags) -> tactic record.
FALLBACK_TACTICS_BY_SLUG: dict[str, dict] = {
    "credential_access": {"tactic_id": "TA0006", "name": "Credential Access"},
    "privilege_escalation": {"tactic_id": "TA0004", "name": "Privilege Escalation"},
    "command_and_control": {"tactic_id": "TA0011", "name": "Command and Control"},
}

# Technique ID -> record, for techniques not covered by existing mappings.
FALLBACK_TECHNIQUES: dict[str, dict] = {
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic_name": "Command and Control",
    },
}
