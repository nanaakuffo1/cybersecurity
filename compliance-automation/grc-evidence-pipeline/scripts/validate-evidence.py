#!/usr/bin/env python3
"""Validate a GRC evidence bundle against the control mappings.

Usage:
  python3 validate-evidence.py --controls <controls-dir> --evidence <evidence-dir>

Checks:
  1. Both mapping files parse as YAML.
  2. Every control in the mappings lists at least one evidence file.
  3. The evidence manifest exists and every file it lists is present.
  4. Every evidence file named by a control is present in the bundle.

Exits non-zero on any failure.

Requires PyYAML (pip install pyyaml). It is preinstalled on
GitHub-hosted runners.
"""
import argparse
import json
import os
import sys

try:
    import yaml
except ImportError:
    print('PyYAML is required (pip install pyyaml). It is preinstalled on GitHub-hosted runners.')
    sys.exit(1)


def load_mapping(path):
    with open(path) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict) or 'controls' not in data:
        raise ValueError(f'{path}: expected a mapping with a top-level "controls" list')
    return data['controls']


def main():
    parser = argparse.ArgumentParser(description='Validate a GRC evidence bundle against control mappings.')
    parser.add_argument('--controls', required=True, help='Directory holding the control mapping YAML files.')
    parser.add_argument('--evidence', required=True, help='Evidence bundle directory to validate.')
    args = parser.parse_args()

    errors = []
    controls = []
    for name in ('nist-800-53-mapping.yaml', 'soc2-tsc-mapping.yaml'):
        path = os.path.join(args.controls, name)
        if not os.path.isfile(path):
            errors.append(f'missing mapping file: {path}')
            continue
        try:
            controls.extend(load_mapping(path))
        except Exception as exc:
            errors.append(f'{path}: {exc}')

    manifest_path = os.path.join(args.evidence, 'manifest.json')
    if not os.path.isfile(manifest_path):
        errors.append(f'missing evidence manifest: {manifest_path}')
        if errors:
            print('Validation failed:')
            for error in errors:
                print(f'  - {error}')
        return 1

    with open(manifest_path) as f:
        manifest = json.load(f)
    present = {entry['file'] for entry in manifest.get('files', [])}
    # The manifest itself is evidence for AU-9 and CC7.2. It is present when
    # the manifest file exists, even though it is not listed inside itself.
    present.add('manifest.json')
    for entry in manifest.get('files', []):
        if not os.path.isfile(os.path.join(args.evidence, entry['file'])):
            errors.append(f"manifest lists {entry['file']} but it is not in the bundle")

    for control in controls:
        control_id = control.get('id', '<unknown>')
        evidence_files = control.get('evidence', [])
        if not evidence_files:
            errors.append(f'{control_id}: no evidence files listed in the mapping')
            continue
        for evidence_file in evidence_files:
            if evidence_file not in present:
                errors.append(f'{control_id}: evidence file {evidence_file} is not in the bundle')

    if errors:
        print('Validation failed:')
        for error in errors:
            print(f'  - {error}')
        return 1

    print(f'Validation passed: {len(controls)} controls mapped, {len(present)} evidence files present')
    return 0


if __name__ == '__main__':
    sys.exit(main())
