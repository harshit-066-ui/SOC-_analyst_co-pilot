import ast
import sys

files = [
    'backend/l3/reasoning/ai_client.py',
    'backend/l3/reasoning/llm_engine.py',
    'backend/pipeline/orchestrator.py',
    'backend/l3/config.py',
    'backend/evaluation/configs/llm_rule_based.py',
    'backend/evaluation/configs/llm_only.py',
    'backend/evaluation/configs/full_framework.py',
    'backend/evaluation/configs/llm_rag.py',
    'backend/evaluation/configs/rule_based_only.py',
    'backend/evaluation/configs/common.py',
    'backend/evaluation/orchestrator.py',
    'backend/main.py',
    'backend/l3/api/analysis_routes.py',
    'backend/evaluation/routes.py',
    'backend/evaluation/configs/common.py',
]

all_ok = True
for f in files:
    try:
        with open(f, 'r') as fh:
            ast.parse(fh.read())
        print(f'OK: {f}')
    except SyntaxError as e:
        print(f'SYNTAX ERROR: {f}: {e}')
        all_ok = False
    except FileNotFoundError:
        print(f'NOT FOUND: {f}')
        all_ok = False

if all_ok:
    print('\nAll files passed syntax check.')
else:
    print('\nSome files have syntax errors.')
    sys.exit(1)