"""Build a CycloneDX inventory from the repository's Perl declarations."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "ident-user-enum.pl"
INVENTORY = "repository.cdx.json"
PROJECT_REF = "app:ident-user-enum"
MODULE = r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*"
IMPORT = re.compile(rf"\s*(?:use|require)\s+({MODULE});\s*")
LOADER = re.compile(r"(?<![:\w])(?:use|no|require)\b")
VERSION = re.compile(r"^my \$VERSION = (['\"])([\w.+-]+)\1;[ \t]*$", re.MULTILINE)
PACKAGE_FILES = {"cpanfile", "cpanfile.snapshot", "META.json", "META.yml"}


def collect(root):
    for path in root.rglob("*"):
        if path == root / SOURCE:
            continue
        if path.suffix.lower() in {".pl", ".pm", ".ph"} or path.name in PACKAGE_FILES:
            raise ValueError(f"add inventory support for {path.relative_to(root)}")

    inputs = {}
    for name in (SOURCE, "INSTALL"):
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"{name} must be a regular file")
        inputs[name] = path.read_bytes()
    script = inputs[SOURCE].decode("utf-8")
    if script.splitlines()[:1] != ["#!/usr/bin/env perl"]:
        raise ValueError(f"unrecognized interpreter declaration in {SOURCE}")
    versions = VERSION.findall(script)
    if len(versions) != 1:
        raise ValueError(f"expected one literal project version in {SOURCE}")

    modules = set()
    for number, line in enumerate(script.splitlines(), 1):
        code = line.partition("#")[0]
        if LOADER.search(code):
            match = IMPORT.fullmatch(code)
            if not match:
                raise ValueError(f"unsupported Perl dependency declaration at {SOURCE}:{number}")
            modules.add(match.group(1))

    documented = set(re.findall(rf"^\* +({MODULE}) *$", inputs["INSTALL"].decode("utf-8"), re.MULTILINE))
    missing = documented - modules
    if missing:
        raise ValueError(f"INSTALL lists modules without a direct import: {', '.join(sorted(missing))}")
    return versions[0][1], sorted(modules), inputs


def render(root):
    version, modules, inputs = collect(root)
    components = [{"type": "application", "bom-ref": "runtime:perl", "name": "Perl"}]
    for name in modules:
        components.append({"type": "library", "bom-ref": f"perl-module:{name}", "name": name})

    bom = {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": PROJECT_REF,
                "name": "ident-user-enum",
                "version": version,
            },
            "properties": [
                {"name": f"repository:input:sha256:{path}", "value": hashlib.sha256(data).hexdigest()}
                for path, data in sorted(inputs.items())
            ],
        },
        "components": components,
        "dependencies": [{
            "ref": PROJECT_REF,
            "dependsOn": [component["bom-ref"] for component in components],
        }],
        "compositions": [{"aggregate": "incomplete", "assemblies": [PROJECT_REF]}],
    }
    return (json.dumps(bom, indent=2) + "\n").encode("utf-8")


def main(argv=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed inventory differs")
    args = parser.parse_args(argv)
    inventory = root / INVENTORY
    try:
        if inventory.is_symlink():
            raise ValueError(f"{INVENTORY} must be a regular file")
        expected = render(root)
        if args.check:
            if not inventory.is_file() or inventory.read_bytes() != expected:
                raise ValueError(f"{INVENTORY} is missing or stale. Run python3 tools/repository_sbom.py.")
        else:
            inventory.write_bytes(expected)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
