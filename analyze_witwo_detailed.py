import json
from pathlib import Path

print("=" * 80)
print("WITFOO PRECINCT6 - RAW DATA ANALYSIS")
print("=" * 80)

base = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/witfoo_precinct6/events')

# Check Wazuh
print("\n========== WAZUH EVENTS ========")
with open(base / 'witfoo_wazuh_scenarios.json') as f:
    wazuh_events = json.load(f)
print(f"Total Wazuh events: {len(wazuh_events)}")
print(f"\nFirst 3 Wazuh events (raw):")
for i, ev in enumerate(wazuh_events[:3]):
    print(f"\n  Event {i}:")
    print(f"    Keys: {list(e.keys())}")
    print(f"    Full event: {json.dumps(e, indent=2)[:500]}")

# Check Suricata
print("\n\n========== SURICATA EVENTS ========")
with open(base / 'witfoo_suricata_scenarios.json') as f:
    suricata_events = json.load(f)
print(f"Total Suricata events: {len(suricata_events)}")
print(f"\nFirst 3 Suricata events (raw):")
for i, e in enumerate(suricata_events[:3]):
    print(f"\n  Event {i}:")
    print(f"    Keys: {list(e.keys())}")
    print(f"    Full event: {json.dumps(e, indent=2)[:500]}")

# Check Firewall
print("\n\n========== FIREWALL EVENTS ========")
with open(base / 'witfoo_firewall_scenarios.json') as f:
    firewall_events = json.load(f)
print(f"Total Firewall events: {len(firewall_events)}")
print(f"\nFirst 3 Firewall events (raw):")
for i, e in enumerate(firewall_events[:3]):
    print(f"\n  Event {i}:")
    print(f"    Keys: {list(e.keys())}")
    print(f"    Full event: {json.dumps(e, indent=2)[:500]}")
