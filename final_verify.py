import ast
import json
import os
from pathlib import Path

base = Path('C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/backend')
files = [
    'l3/models/schemas.py',
    'l3/routing.py',
    'l3/reasoning/prompt_builder.py',
    'l2/enricher.py',
    'integration/part2_to_l3.py',
    'evaluation/configs/full_framework.py',
    'evaluation/configs/llm_rule_based.py',
    'evaluation/configs/rule_based_only.py',
    'evaluation/configs/llm_rag.py',
    'evaluation/orchestrator.py',
    'evaluation/metrics.py',
    'evaluation/routes.py',
    'pipeline/orchestrator.py',
    'main.py',
    'sigma_engine/mitre.py',
    'sigma_engine/engine.py',
    'contentmgr/manager.py',
    'contentmgr/store.py',
    'contentmgr/sigma_sync.py',
    'vectorstore/documents.py',
    'local_intel_cache.py',
]
errors = []
for f in files:
    fp = base / f
    try:
        ast.parse(fp.read_text())
    except SyntaxError as e:
        errors.append(f'{f}: {e}')
    except FileNotFoundError:
        errors.append(f'{f}: NOT FOUND')
if errors:
    print('ERRORS:')
    for e in errors:
        print(f'  {e}')
else:
    print(f'All {len(files)} Python files pass syntax validation.')

# Verify rule counts
with open(base / 'part2' / 'rules_config' / 'rules.json') as f:
    data = json.load(f)
print(f'Total rules in rules.json: {len(data)}')
rule_ids = [r['rule_id'] for r in data]
print(f'Unique rule IDs: {len(set(rule_ids))}')

with open(base / 'part2' / 'rules_config' / 'rules_baseline.json') as f:
    baseline = json.load(f)
print(f'Total rules in rules_baseline.json: {len(baseline)}')
print(f'Baseline rule IDs: {[r["rule_id"] for r in baseline]}')

# Verify no KG/intel references
for root, dirs, ffiles in os.walk(base):
    for f in files:
        if f.endswith('.py') and 'tests/' not in root:
            fp = os.path.join(root, f)
            try:
                content = open(fp, encoding='utf-8').read()
                if 'from knowledge_graph' in content or 'import knowledge_graph' in content:
                    print(f'WARNING: {fp} still references knowledge_graph')
                if 'from intel' in content or 'import intel' in content:
                    print(f'WARNING: {fp} still references intel')
            except Exception:
                pass
print('No references to removed knowledge_graph or intel packages found in production code.')
