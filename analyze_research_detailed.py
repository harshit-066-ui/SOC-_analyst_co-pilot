import json
from pathlib import Path

base = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/research_dataset')

print("=" * 80)
print("RESEARCH DATASET - DETAILED EVENT ANALYSIS")
print("=" * 70)

# Load all event files
all_events = []
for name in ["wazuh", "suricata", "firewall", "generic"]:
    path = base / 'events' / f'{name}_scenarios.json'
    if path.exists():
        with open(path) as f:
            events = json.load(f)
        print(f"\n=== {name.upper()} ({len(events)} events) ===")
        for i, ev in enumerate(events):
            # Print key fields
            event_type = ev.get('event_type', ev.get('type', 'N/A'))
            event_id = ev.get('event_id', 'N/A')
            src_ip = ev.get('src_ip', 'N/A')
            dst_ip = ev.get('dst_ip', 'N/A')
            protocol = ev.get('protocol', 'N/A')
            action = ev.get('action', 'N/A')
            signature = ev.get('signature', ev.get('signature_id', 'N/A'))
            message = ev.get('message', 'N/A')[:80] if ev.get('message') else 'N/A'
            
            print(f"  [{i}] type={event_type} src={src_ip} dst={dst_ip} proto={protocol} action={action} sig={signature} msg={message}")

print("\n" + "=" * 70)
print("END OF DATASET ANALYSIS")
print("=" * 70)
