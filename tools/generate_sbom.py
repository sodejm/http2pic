#!/usr/bin/env python3
"""Generate or verify the source inventory in sbom.cdx.json."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
INVENTORY = "tools/sbom-inventory.json"
BOM = "sbom.cdx.json"
EXCLUDED = {
    ".github/workflows/sbom.yml",
    ".gitignore",
    "README.md",
    BOM,
    "tests/test_sbom.py",
    "tools/generate_sbom.py",
    INVENTORY,
}


def verify_files(root, files):
    result = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    tracked = set(result.decode().rstrip("\0").split("\0"))
    if EXCLUDED.intersection(files):
        raise ValueError("The inventory lists an excluded path.")
    unknown = tracked - files.keys() - EXCLUDED
    missing = files.keys() - tracked
    if unknown or missing:
        raise ValueError(f"Unclassified tracked paths: {sorted(unknown)}. "
                         f"Inventory paths absent from Git: {sorted(missing)}.")

    for path, record in files.items():
        file = root / path
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"Expected regular file: {path}")
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        if digest != record["sha256"]:
            raise ValueError(f"Review dependency evidence for {path}. "
                             f"Current SHA-256: {digest}")


def render(root):
    inventory = json.loads((root / INVENTORY).read_text(encoding="utf-8"))
    files = inventory["files"]
    verify_files(root, files)
    app = inventory["application"]
    components = inventory["components"]
    refs = {component["bom-ref"]: component for component in [app, *components]}
    if len(refs) != len(components) + 1 or any(ref.startswith("file:") for ref in refs):
        raise ValueError("Component references must be unique and must not use file:.")

    for path, record in sorted(files.items()):
        owner = refs[record["component"]]
        owner.setdefault("components", []).append({
            "type": "file",
            "bom-ref": f"file:{path}",
            "name": path,
            "hashes": [{"alg": "SHA-256", "content": record["sha256"]}],
        })

    for ref, targets in inventory["dependencies"].items():
        if ref not in refs or (set(targets) - refs.keys()):
            raise ValueError(f"Unknown component reference in dependencies for {ref}.")
        if ref in targets or len(set(targets)) != len(targets):
            raise ValueError(f"Invalid dependency list for {ref}.")

    bom = {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"lifecycles": [{"phase": "pre-build"}], "component": app},
        "components": sorted(components, key=lambda component: component["bom-ref"]),
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(targets)}
            for ref, targets in sorted(inventory["dependencies"].items())
        ],
        "compositions": [{"aggregate": "incomplete", "assemblies": [app["bom-ref"]]}],
    }
    return (json.dumps(bom, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    output = ROOT / BOM
    try:
        expected = render(ROOT)
        if not args.check:
            output.write_bytes(expected)
        elif not output.is_file() or output.read_bytes() != expected:
            raise ValueError(f"{BOM} is missing or stale. Run python3 tools/generate_sbom.py.")
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"SBOM check failed: {error}", file=sys.stderr)
        return 1
    print(f"{BOM} {'is current' if args.check else 'was regenerated'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
