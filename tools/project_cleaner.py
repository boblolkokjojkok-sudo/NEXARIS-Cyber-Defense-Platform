"""NEXARIS Project Cleaner.

Safe by default: removes only generated caches/temporary Python artifacts.
Use --deep only when you explicitly want disposable build environments removed.
Never targets source, tests, rules, databases, PCAP captures, or .git.
"""
from __future__ import annotations
import argparse, json, shutil
from pathlib import Path

SAFE_DIRS={"__pycache__",".pytest_cache",".mypy_cache",".ruff_cache",".hypothesis",".tox"}
SAFE_FILES={".coverage","coverage.xml"}
SAFE_SUFFIXES={".pyc",".pyo"}
DEEP_DIRS={".venv","venv","build","dist"}
SKIP_DIRS={".git"}


def should_skip_dir(p: Path)->bool:
    return any(part in SKIP_DIRS for part in p.parts)


def collect(root: Path, deep: bool):
    candidates=[]
    dirs=set(SAFE_DIRS)| (DEEP_DIRS if deep else set())
    for p in root.rglob("*"):
        if should_skip_dir(p): continue
        if p.is_dir() and p.name in dirs:
            candidates.append(p)
        elif p.is_file() and (p.name in SAFE_FILES or p.suffix.lower() in SAFE_SUFFIXES):
            candidates.append(p)
    # Remove nested candidates so a parent directory is counted once.
    result=[]
    for p in sorted(candidates, key=lambda x: len(x.parts)):
        if not any(p != q and q in p.parents for q in result): result.append(p)
    return result


def size_of(p: Path)->int:
    if p.is_file(): return p.stat().st_size
    return sum(f.stat().st_size for f in p.rglob('*') if f.is_file())


def write_manifest(root: Path, deep: bool, items, total: int, dry_run: bool):
    mode = 'DEEP' if deep else 'SAFE'
    manifest = {
        'mode': mode,
        'root': str(root),
        'dry_run': dry_run,
        'candidates': [str(p.relative_to(root)) for p in items],
        'bytes': total,
    }
    (root / 'cleanup_manifest.json').write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8'
    )
    return manifest


def main()->int:
    ap=argparse.ArgumentParser(description="Clean disposable NEXARIS project artifacts safely.")
    ap.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
    ap.add_argument('--deep',action='store_true',help='Also remove .venv/venv/build/dist.')
    ap.add_argument('--apply',action='store_true',help='Actually delete candidates. Without this, dry-run only.')
    args=ap.parse_args(); root=args.root.resolve()
    items=collect(root,args.deep)
    total=sum(size_of(p) for p in items)
    mode='DEEP' if args.deep else 'SAFE'
    print(f'NEXARIS Project Cleaner [{mode}]')
    print(f'Root: {root}')
    print(f'Candidates: {len(items)} | Size: {total/1024/1024:.2f} MB')
    if not items: print('Nothing to clean.'); return 0
    for p in items: print(f'  {p.relative_to(root)}')
    write_manifest(root, args.deep, items, total, dry_run=not args.apply)
    if not args.apply:
        print('\nDRY-RUN: nothing deleted. Add --apply to perform cleanup.')
        return 0
    removed=0
    for p in items:
        try:
            if p.is_dir(): shutil.rmtree(p)
            else: p.unlink()
            removed+=1
        except Exception as exc: print(f'  ERROR {p}: {exc}')
    print(f'\nRemoved: {removed}/{len(items)}')
    return 0 if removed==len(items) else 1

if __name__=='__main__': raise SystemExit(main())
