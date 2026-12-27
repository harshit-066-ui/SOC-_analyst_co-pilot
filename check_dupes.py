import json
from collections import Counter

with open('backend/part2/rules_config/rules.json') as f:
    rules = json.load(f)

ids = [r['rule_id'] for r in rules]
dupes = [k for k,v in Counter(ids).items() if v > 1]
print(f'Duplicate IDs: {dupes}')
for d in dupes:
    print(f'  {d}: {ids.count(d)} occurrences')
    for r in rules:
        if r['rule_id'] == d:
            ma = r.get('mitre_attack', {})
            print(f'    - {r["rule_name"]} (mitre: {ma.get("technique_id", "N/A")})')
