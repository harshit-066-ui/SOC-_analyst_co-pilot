import ast
from pathlib import Path

fp = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/backend/evaluation/configs/rule_based_only.py')
try:
    ast.parse(fp.read_text())
    print('rule_based_only.py: Syntax OK')
except SyntaxError as e:
    print(f'rule_based_only.py: Syntax ERROR: {e}')

# Check rules.json count
import json
with open(base / 'part2/rules_config/rules.json') as f:
    data = json.load(f)
print(f'Total rules in rules.json: {len(data)}')
rule_ids = [r['rule_id'] for r in data]
print(f'Unique rule IDs: {len(set(rule_ids))}')

with open(base / 'part2/rules_config/rules_baseline.json') as f:
    baseline = json.load(f)
print(f'Total rules in rules_baseline.json: {len(baseline)}')
print(f'Baseline rule IDs: {[r["rule_id"] for r in baseline]}')
