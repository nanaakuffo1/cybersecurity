#!/usr/bin/env bash
# verify-immutability.sh - Hash an evidence bundle and verify it.
#
# Usage:
#   bash verify-immutability.sh <evidence-dir>
#
# If no manifest exists, generates a SHA-256 manifest (manifest.json)
# listing every file in the bundle with its hash. Then re-hashes every file
# and verifies it matches the manifest. Exits non-zero if any file is
# missing or its hash does not match.
# The manifest is the tamper-evidence record: any change to a file after
# collection changes its hash and fails verification. A manifest that
# already exists is never regenerated, so re-running this script against a
# stored bundle detects tampering instead of hiding it.
#
# Requires python3.
set -euo pipefail

DIR="${1:?Usage: verify-immutability.sh <evidence-dir>}"
MANIFEST="$DIR/manifest.json"

if [ ! -f "$MANIFEST" ]; then
  python3 - "$DIR" "$MANIFEST" <<'PY'
import hashlib, json, os, sys
d, manifest_path = sys.argv[1], sys.argv[2]
entries = []
for name in sorted(os.listdir(d)):
    path = os.path.join(d, name)
    if not os.path.isfile(path) or name == 'manifest.json':
        continue
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    entries.append({'file': name, 'sha256': h.hexdigest()})
with open(manifest_path, 'w') as f:
    json.dump({'files': entries}, f, indent=2)
print(f"Wrote {manifest_path} with {len(entries)} entries")
PY
fi

python3 - "$DIR" "$MANIFEST" <<'PY'
import hashlib, json, os, sys
d, manifest_path = sys.argv[1], sys.argv[2]
with open(manifest_path) as f:
    manifest = json.load(f)
ok = True
for entry in manifest['files']:
    path = os.path.join(d, entry['file'])
    if not os.path.isfile(path):
        print(f"MISSING: {entry['file']}")
        ok = False
        continue
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    if h.hexdigest() != entry['sha256']:
        print(f"MISMATCH: {entry['file']}")
        ok = False
if ok:
    print(f"Verified {len(manifest['files'])} files, all hashes match")
else:
    sys.exit(1)
PY
