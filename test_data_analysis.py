import os, json
from pathlib import Path

root = Path('test_data')

def summarize_folder(folder):
    print(f'\n{"="*70}')
    print(f'FOLDER: {folder.name}')
    print(f'{"="*70}')

    subdirs = {}
    for item in folder.rglob('*'):
        rel = item.relative_to(folder)
        parts = rel.parts
        top = parts[0] if len(parts) > 1 else '.'
        if top not in subdirs:
            subdirs[top] = {'files': []}
        if item.is_file():
            if len(parts) > 1:
                subdirs[top]['files'].append(str(rel.relative_to(top)))
            else:
                subdirs[top]['files'].append(str(rel))

    print(f'\nSubdirectories & files:')
    for sd, info in sorted(subdirs.items()):
        print(f'  {sd}/: {len(info["files"])} files')
        for f in sorted(info['files']):
            fp = folder / sd / f if sd != '.' else folder / f
            size = fp.stat().st_size if fp.exists() else 0
            print(f'    - {f} ({size:,} bytes)')

# Only analyze top-level folders (skip nested test_data/test_data)
for entry in sorted(root.iterdir()):
    if entry.is_dir() and entry.name != 'test_data':
        summarize_folder(entry)
