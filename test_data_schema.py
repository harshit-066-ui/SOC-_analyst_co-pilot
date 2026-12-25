import json
from pathlib import Path

root = Path('test_data')

def get_keys(obj, prefix=''):
    keys = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(prefix + k)
            if isinstance(v, (dict, list)) and len(keys) < 50:
                keys.extend(get_keys(v, prefix + k + '.'))
    elif isinstance(obj, list) and len(obj) > 0:
        keys.append(prefix + '[0]')
        keys.extend(get_keys(obj[0], prefix + '[0].'))
    return keys

def analyze_json_file(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, list):
            return f'list[{len(data)}]', get_keys(data[0] if data else {})
        elif isinstance(data, dict):
            return f'dict{{{list(data.keys())}}}', get_keys(data)
        else:
            return type(data).__name__, []
    except Exception as e:
        return f'ERROR: {e}', []

print('JSON SCHEMA ANALYSIS - Top-level keys per file')
print('='*80)

for entry in sorted(root.iterdir()):
    if not entry.is_dir() or entry.name == 'test_data':
        continue
    print(f'\n{"="*80}')
    print(f'FOLDER: {entry.name}')
    print(f'{"="*80}')
    for item in sorted(entry.rglob('*.json')):
        typ, keys = analyze_json_file(item)
        print(f'  {item.relative_to(root)}: {typ}')
        if keys:
            for k in keys[:15]:
                print(f'      - {k}')
            if len(keys) > 15:
                print(f'      ... ({len(keys)-15} more keys)')
