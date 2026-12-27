import json
from pathlib import Path

def analyze_dataset(name, dataset_path):
    """Analyze a dataset: list all events and their types."""
    print(f"\n{'='*80}")
    print(f"DATASET: {name}")
    print(f"{'='*80}")
    
    all_events = []
    events_dir = Path(dataset_path) / 'events'
    if events_dir.exists():
        for json_file in sorted(events_dir.glob('*.json')):
            with open(json_file) as f:
                data = json.load(f)
            if isinstance(data, list):
                all_events.extend(data)
            else:
                all_events.append(data)
    
    print(f"  Total raw events: {len(all_events)}")
    
    # Show event types
    event_types = {}
    for e in all_events:
        et = e.get('event_type', 'N/A')
        event_types[et] = event_types.get(et, 0) + 1
    
    print(f"  Event types:")
    for et, count in sorted(event_types.items(), key=lambda x: -x[1]):
        print(f"    {et}: {count}")
    
    # Show some sample events
    print(f"\n  Sample events (first 5):")
    for i, e in enumerate(all_events[:5]):
        print(f"    [{i}] type={e.get('event_type', 'N/A')} src_ip={e.get('src_ip', 'N/A')} dst_ip={e.get('dst_ip', 'N/A')} action={e.get('action', 'N/A')} message={e.get('message', 'N/A')[:50]}")
    
    return all_events

print("=" * 80)
print("DATASET ANALYSIS")
print("=" * 80)

witfoo_events = analyze_dataset("witfoo_precinct6", "C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/witfoo_precinct6")
research_events = analyze_dataset("research_dataset", "C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/research_dataset")
