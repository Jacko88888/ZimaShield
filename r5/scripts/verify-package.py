#!/usr/bin/env python3
from pathlib import Path
import hashlib, re, sys
root=Path(__file__).resolve().parents[1]
manifest=root/'SHA256SUMS'
expected={}
for line in manifest.read_text(encoding='utf-8').splitlines():
    digest, name=line.split('  ',1)
    rel=Path(name)
    if rel.is_absolute() or '..' in rel.parts or name in expected or not re.fullmatch('[0-9a-f]{64}',digest):
        raise SystemExit('Unsafe or invalid checksum manifest entry')
    expected[name]=digest
actual={f.relative_to(root).as_posix():f for f in root.rglob('*') if f.is_file() and f != manifest}
if set(actual)!=set(expected):raise SystemExit('Missing or unexpected package files')
for name,f in actual.items():
    if f.is_symlink() or hashlib.sha256(f.read_bytes()).hexdigest()!=expected[name]:
        raise SystemExit('Checksum mismatch: '+name)
print(f'PASS: {len(actual)} files match SHA256SUMS')
