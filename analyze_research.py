import json
from pathlib import Path

base = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/research_dataset')

# Load all event files
for name in ['wazuh', 'suricata', 'firewall', 'generic']:
    path = base / 'events' / f'{name}_scenarios.json'
    if path.exists():
        with open(path) as f:
            events = json.load(f)
        print(f"\n=== {name}_scenarios.json ({len(events)} events) ===")
        for i, ev in enumerate(events[:5]):  # Show first 5
            print(f"  Event {i}: type={ev.get('event_type', 'N/A')}, rule_id={ev.get('rule_id', 'N/A')}, alert={ev.get('alert', 'N/A')}, src_ip={ev.get('src_ip', 'N/A')}, dst_ip={ev.get('dst_ip', 'N/A')}, protocol={ev.get('protocol', 'N/A')}, action={ev.get('action', 'N/A')}")
        if len(events) > 5:
            print(f"  ... and {len(events)-5} more")
