import json
from pathlib import Path

def inspect_json(path, label):
    print(f"\n{'='*60}")
    print(f"{label}: {path}")
    print(f"{'='*60}")
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict):
        print(f"  Type: dict with keys: {list(data.keys())[:20]}")
        if "labels" in data:
            print(f"  Labels count: {len(data['labels'])}")
            print(f"  First label keys: {list(data['labels'][0].keys()) if data['labels'] else 'none'}")
    elif isinstance(data, list):
        print(f"  Type: list with {len(data)} items")
        if data:
            print(f"  First item keys: {list(data[0].keys())}")
    print()

# Check reduced_dataset
base = Path("test_data/reduced_dataset")
for ef in sorted(base.rglob("*.json")):
    inspect_json(ef, f"REDUCED: {ef.relative_to(base)}")

# Check research_dataset
base = Path("test_data/research_dataset")
for ef in sorted(base.rglob("*.json")):
    inspect_json(ef, f"RESEARCH: {ef.relative_to(base)}")

# Check seed_aligned_dataset
base = Path("test_data/seed_aligned_dataset")
for ef in sorted(base.rglob("*.json")):
    inspect_json(ef, f"SEED: {ef.relative_to(base)}")
