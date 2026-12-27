import json
from pathlib import Path

path = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/backend/part2/rules_config/rules.json')
with open(path) as f:
    data = json.load(f)
print(f'Total rules in rules.json: {len(data)}')
rule_ids = [r['rule_id'] for r in data]
print(f'Unique rule IDs: {len(set(rule_ids))}')
if len(rule_ids) != len(set(rule_ids)):
    from collections import Counter
    dupes = [k for k, v in Counter(rule_ids).items() if v > 1]
    print(f'Duplicate rule IDs: {dupes}')
else:
    print('All rule IDs are unique')
