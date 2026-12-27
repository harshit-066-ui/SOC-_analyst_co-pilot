import json
from pathlib import Path
from collections import Counter

rules_path = Path('backend/part2/rules_config/rules.json')
with open(rules_path) as f:
    rules = json.load(f)

print(f"Loaded {len(rules)} rules")

# 1. Fix MITRE mappings for rules missing them
mitre_fixes = {
    "PRIV-001": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion"
    },
    "NET-003": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control"
    },
    "FIREWALL-002": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control"
    },
    "USER-003": {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence"
    }
}

rules_without_mitre_fixed = 0
for rule in rules:
    rid = rule["rule_id"]
    ma = rule.get("mitre_attack", {})
    
    # Fix missing MITRE mappings
    if rid in mitre_fixes and not ma.get("technique_id"):
        ma.update(mitre_fixes[rid])
        rules_without_mitre_fixed += 1
    
    # Add provenance metadata
    if not ma.get("provenance"):
        ma["provenance"] = "mitre_informed"
    
    rule["mitre_attack"] = ma

print(f"Fixed MITRE mappings for {rules_without_mitre_fixed} rules")

# 2. Add new Sigma-derived rules for detection gaps
# Use next available IDs per category
new_rules = [
    {
        "rule_id": "DEFENSE-004",
        "rule_name": "Obfuscated PowerShell Command",
        "description": "Detect obfuscated PowerShell commands using base64 encoding.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "equals",
                "value": "powershell.exe"
            },
            {
                "field": "event.command_line",
                "operator": "contains",
                "value": "-EncodedCommand"
            }
        ],
        "severity": "high",
        "confidence": 0.85,
        "mitre_attack": {
            "technique_id": "T1027",
            "technique_name": "Obfuscated Files or Information",
            "tactic": "Defense Evasion",
            "provenance": "sigma_derived",
            "sigma_rule_id": "local-obfuscated-powershell-001",
            "sigma_source": "local_sigma_rules"
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "PRIV-004",
        "rule_name": "Masquerading as Legitimate Process",
        "description": "Detect processes masquerading as legitimate system processes from temp directories.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "in",
                "value": ["svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "explorer.exe"]
            },
            {
                "field": "event.process.command_line",
                "operator": "contains",
                "value": "\\temp\\"
            }
        ],
        "severity": "high",
        "confidence": 0.80,
        "mitre_attack": {
            "technique_id": "T1036",
            "technique_name": "Masquerading",
            "tactic": "Defense Evasion",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "LATERAL-012",
        "rule_name": "External Remote Services RDP",
        "description": "Detect RDP connections from external source IPs.",
        "conditions": [
            {
                "field": "event.destination_port",
                "operator": "equals",
                "value": "3389"
            }
        ],
        "severity": "high",
        "confidence": 0.85,
        "mitre_attack": {
            "technique_id": "T1133",
            "technique_name": "External Remote Services",
            "tactic": "Lateral Movement",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "PROCESS-013",
        "rule_name": "User Execution of Suspicious Script",
        "description": "Detect user execution of suspicious scripts via script interpreters.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "in",
                "value": ["wscript.exe", "cscript.exe", "mshta.exe"]
            },
            {
                "field": "event.command_line",
                "operator": "contains",
                "value": ".vbs"
            }
        ],
        "severity": "high",
        "confidence": 0.80,
        "mitre_attack": {
            "technique_id": "T1204",
            "technique_name": "User Execution",
            "tactic": "Execution",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "CRED-010",
        "rule_name": "NTDS.dit Access Attempt",
        "description": "Detect attempts to access or copy the NTDS.dit database file.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "in",
                "value": ["ntdsutil.exe", "vssadmin.exe"]
            },
            {
                "field": "event.command_line",
                "operator": "contains",
                "value": "ntds.dit"
            }
        ],
        "severity": "critical",
        "confidence": 0.90,
        "mitre_attack": {
            "technique_id": "T1003",
            "technique_name": "OS Credential Dumping",
            "tactic": "Credential Access",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "DISCOVERY-013",
        "rule_name": "Password File Access",
        "description": "Detect access to password files on Linux systems.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "equals",
                "value": "cat"
            },
            {
                "field": "event.command_line",
                "operator": "contains",
                "value": "/etc/passwd"
            }
        ],
        "severity": "medium",
        "confidence": 0.70,
        "mitre_attack": {
            "technique_id": "T1003",
            "technique_name": "OS Credential Dumping",
            "tactic": "Credential Access",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "WEB-020",
        "rule_name": "Web Shell via Suspicious Extension",
        "description": "Detect web shell uploads with suspicious script extensions.",
        "conditions": [
            {
                "field": "event.message",
                "operator": "contains",
                "value": ".jsp"
            },
            {
                "field": "event.action",
                "operator": "equals",
                "value": "POST"
            }
        ],
        "severity": "high",
        "confidence": 0.80,
        "mitre_attack": {
            "technique_id": "T1505",
            "technique_name": "Web Shell",
            "tactic": "Impact",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "IMPACT-011",
        "rule_name": "Shadow Copy Deletion via PowerShell",
        "description": "Detect deletion of shadow copies via PowerShell commands.",
        "conditions": [
            {
                "field": "event.process_name",
                "operator": "equals",
                "value": "powershell.exe"
            },
            {
                "field": "event.command_line",
                "operator": "contains",
                "value": "DeleteShadowCopies"
            }
        ],
        "severity": "critical",
        "confidence": 0.90,
        "mitre_attack": {
            "technique_id": "T1490",
            "technique_name": "Inhibit System Recovery",
            "tactic": "Impact",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "EXFIL-012",
        "rule_name": "DNS Tunneling via Large Queries",
        "description": "Detect potential DNS tunneling through abnormally large DNS queries.",
        "conditions": [
            {
                "field": "event.source_port",
                "operator": "equals",
                "value": "53"
            },
            {
                "field": "event.message",
                "operator": "contains",
                "value": "DNS tunnel"
            },
            {
                "field": "event.message",
                "operator": "contains",
                "value": "large"
            }
        ],
        "severity": "high",
        "confidence": 0.75,
        "mitre_attack": {
            "technique_id": "T1071.004",
            "technique_name": "Application Layer Protocol: DNS",
            "tactic": "Command and Control",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    },
    {
        "rule_id": "PHISH-011",
        "rule_name": "Suspicious ZIP Attachment",
        "description": "Detect suspicious ZIP file attachments in email.",
        "conditions": [
            {
                "field": "event.message",
                "operator": "contains",
                "value": ".zip"
            },
            {
                "field": "event.source_platform",
                "operator": "equals",
                "value": "wazuh"
            }
        ],
        "severity": "medium",
        "confidence": 0.60,
        "mitre_attack": {
            "technique_id": "T1566",
            "technique_name": "Phishing",
            "tactic": "Initial Access",
            "provenance": "mitre_informed",
            "sigma_rule_id": None,
            "sigma_source": None
        },
        "enabled": True,
        "action": "generate_alert"
    }
]

rules.extend(new_rules)
print(f"Added {len(new_rules)} new Sigma-derived/MITRE-informed rules")

# 3. Validate
rule_ids = [r["rule_id"] for r in rules]
assert len(rule_ids) == len(set(rule_ids)), "Duplicate rule IDs found!"
print(f"Total rules: {len(rules)}")
print(f"Unique IDs: {len(set(rule_ids))}")

# Check all rules have MITRE mappings
no_mitre = [r["rule_id"] for r in rules if not r.get("mitre_attack", {}).get("technique_id")]
print(f"Rules without MITRE: {len(no_mitre)}")
if no_mitre:
    print(no_mitre)

# Check all rules have provenance
no_prov = [r["rule_id"] for r in rules if not r.get("mitre_attack", {}).get("provenance")]
print(f"Rules without provenance: {len(no_prov)}")

# Count provenance values
prov_counts = Counter(r.get("mitre_attack", {}).get("provenance", "unknown") for r in rules)
print(f"Provenance distribution: {dict(prov_counts)}")

# Count MITRE techniques
mitre_techniques = set()
for r in rules:
    ma = r.get("mitre_attack", {})
    if ma.get("technique_id"):
        mitre_techniques.add(ma["technique_id"])
print(f"MITRE techniques covered: {len(mitre_techniques)}")
print(sorted(mitre_techniques))

# Count Sigma-derived rules
sigma_derived = [r["rule_id"] for r in rules if r.get("mitre_attack", {}).get("provenance") == "sigma_derived"]
print(f"Sigma-derived rules: {len(sigma_derived)}")
print(sigma_derived)

# Category distribution
categories = Counter(r["rule_id"].split("-")[0] for r in rules)
print(f"Category distribution: {dict(sorted(categories.items()))}")

# Write back
with open(rules_path, 'w') as f:
    json.dump(rules, f, indent=2)

print("\nRules.json updated successfully!")
