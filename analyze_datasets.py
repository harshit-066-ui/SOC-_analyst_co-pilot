import json
from pathlib import Path

print("=" * 80)
print("DETAILED DATASET ANALYSIS")
print("=" * 80)

# Analyze witfoo_precinct6
print("\n========== WITFOO_PRECINCT6 DATASET ========")
witfoo_dir = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/witfoo_precinct6/events')
all_witfoo = []
for jf in sorted(witfoo_dir.glob('*.json')):
    with open(jf) as f:
        data = json.load(f)
    if isinstance(data, list):
        all_events = data
    else:
        all_events = [data]
    print(f"\nFile: {jf.name} ({len(all_events)} events)")
    for i, ev in enumerate(all_events[:10]):
        eid = ev.get('event_id', 'N/A')
        etype = ev.get('event_type', 'N/A')
        src_ip = ev.get('src_ip', 'N/A')
        dst_ip = ev.get('dst_ip', 'N/A')
        action = ev.get('action', 'N/A')
        message = ev.get('message', 'N/A')[:60]
        print(f"  [{i}] id={eid} type={etype} src={src_ip} dst={dst_ip} action={action} msg={message}")

# Analyze research_dataset
print("\n========== RESEARCH_DATASET ========")
research_dir = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/research_dataset/events')
all_research = []
for jf in sorted(research_dir.glob('*.json')):
    with open(jf) as f:
        data = json.load(f)
    if isinstance(data, list):
        all_events = data
    else:
        all_events = [data]
    print(f"\nFile: {jf.name} ({len(all_events)} events)")
    for i, ev in enumerate(all_events[:10]):
        eid = ev.get('event_id', 'N/A')
        etype = ev.get('event_type', 'N/A')
        src_ip = ev.get('src_ip', 'N/A')
        dst_ip = ev.get('dst_ip', 'N/A')
        action = ev.get('action', 'N/A')
        message = ev.get('message', 'N/A')[:60]
        print(f"  [{i}] id={eid} type={etype} src={src_ip} dst={dst_ip} action={action} msg={message}")
