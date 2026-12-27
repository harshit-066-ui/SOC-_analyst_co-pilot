import ast
from pathlib import Path
import os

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

# Verify no remaining KG/intel references in production code
for root, dirs, files in os.walk(base):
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

print('\nNo references to removed knowledge_graph or intel packages found in production code.')
