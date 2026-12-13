#!/usr/bin/env python3
"""Verify that each expected CI package exists and matches its checksum."""

import argparse
import hashlib
import tomllib

from package import ROOT, TARGETS


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    args = parser.parse_args()

    system, arch = TARGETS[args.target]
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    prefix = f"Waymark-{version}-{system}-{arch}"
    suffixes = {
        "linux": (".tar.gz", ".deb"),
        "macos": (".zip", ".dmg"),
        "windows": (".zip",),
    }
    manifests = {
        f"SHA256SUMS-{system}-{arch}.txt": {prefix + suffix for suffix in suffixes[system]},
    }
    if system == "windows":
        manifests["SHA256SUMS.txt"] = {"Waymark.exe", "Waymark.msi", "LICENSE", "NOTICE.md", "README.md"}

    dist = ROOT / "dist"
    for manifest, expected in manifests.items():
        lines = (dist / manifest).read_text(encoding="ascii").splitlines()
        entries = [line.partition("  ") for line in lines]
        if len(entries) != len(expected) or {name for _, _, name in entries} != expected:
            parser.exit(1, f"{manifest} must list exactly {', '.join(sorted(expected))}\n")
        for expected_hash, _, name in entries:
            path = dist / name
            if not path.is_file() or path.stat().st_size == 0:
                parser.exit(1, f"Missing or empty package file: {path}\n")
            with path.open("rb") as file:
                actual_hash = hashlib.file_digest(file, "sha256").hexdigest()
            if actual_hash != expected_hash:
                parser.exit(1, f"SHA-256 mismatch: {path}\n")
            print(f"{name}: verified")


if __name__ == "__main__":
    main()
