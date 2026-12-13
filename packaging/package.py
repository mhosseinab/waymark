#!/usr/bin/env python3
"""Package an already-built Waymark executable. Uses Python 3.11+ stdlib only."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": ("linux", "x64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64"),
    "aarch64-apple-darwin": ("macos", "arm64"),
    "x86_64-apple-darwin": ("macos", "x64"),
    "x86_64-pc-windows-msvc": ("windows", "x64"),
}

def zip_tree(destination: Path, tree: Path) -> None:
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(tree.rglob("*")):
            archive.write(path, path.relative_to(tree))

def glibc_requirement(binary: Path) -> str:
    versions = subprocess.run(
        ["readelf", "--version-info", "--wide", str(binary)],
        check=True, capture_output=True, text=True, timeout=15,
    ).stdout
    required = {tuple(map(int, match)) for match in re.findall(r"GLIBC_(\d+)\.(\d+)", versions)}
    if not required:
        raise RuntimeError("Cannot determine this executable's glibc requirement")
    return ".".join(map(str, max(required)))

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--dmg", action="store_true", help="Also build a macOS disk image using hdiutil")
    parser.add_argument("--deb", action="store_true", help="Also build a Debian package using dpkg-deb")
    args = parser.parse_args()
    system, arch = TARGETS[args.target]
    if args.dmg and system != "macos":
        parser.error("--dmg requires a macOS target")
    if args.deb and system != "linux":
        parser.error("--deb requires a Linux target")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    binary_name = "waymark.exe" if system == "windows" else "waymark"
    binary = (args.binary or ROOT / "target" / args.target / "release" / binary_name).resolve()
    if not binary.is_file():
        parser.error(f"Build first: executable not found: {binary}")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    name = f"Waymark-{version}-{system}-{arch}"
    artifacts = []
    with tempfile.TemporaryDirectory(prefix="waymark-package-") as directory:
        stage = Path(directory) / "stage"
        stage.mkdir()
        for filename in ("README.md", "LICENSE", "NOTICE.md"):
            shutil.copy2(ROOT / filename, stage / filename)
        if system == "macos":
            contents = stage / "Waymark.app" / "Contents"
            (contents / "MacOS").mkdir(parents=True)
            executable = contents / "MacOS" / "waymark"
            shutil.copy2(binary, executable)
            executable.chmod(0o755)
            info = {
                "CFBundleName": "Waymark",
                "CFBundleDisplayName": "Waymark",
                "CFBundleIdentifier": "io.waymark.monitor",
                "CFBundleExecutable": "waymark",
                "CFBundlePackageType": "APPL",
                "CFBundleIconFile": "Waymark.icns",
                "CFBundleShortVersionString": version,
                "CFBundleVersion": version,
                "LSMinimumSystemVersion": "11.0",
                "NSHighResolutionCapable": True,
                "NSPrincipalClass": "NSApplication",
            }
            with (contents / "Info.plist").open("wb") as file:
                plistlib.dump(info, file)
            resources = contents / "Resources"
            resources.mkdir()
            shutil.copy2(ROOT / "LICENSE", resources / "LICENSE")
            shutil.copy2(ROOT / "NOTICE.md", resources / "NOTICE.md")
            shutil.copy2(ROOT / "assets/waymark.icns", resources / "Waymark.icns")
            # An ad-hoc signature is local integrity metadata, not notarization.
            subprocess.run(["codesign", "--force", "--sign", "-", str(stage / "Waymark.app")], check=True)
            artifact = dist / f"{name}.zip"
            zip_tree(artifact, stage)
            artifacts.append(artifact)
            if args.dmg:
                (stage / "Applications").symlink_to("/Applications", target_is_directory=True)
                image = dist / f"{name}.dmg"
                subprocess.run([
                    "hdiutil", "create", "-volname", "Waymark", "-srcfolder", str(stage),
                    "-ov", "-format", "UDZO", str(image)
                ], check=True)
                artifacts.append(image)
        elif system == "linux":
            executable = stage / "waymark"
            shutil.copy2(binary, executable)
            executable.chmod(0o755)
            shutil.copy2(ROOT / "packaging/linux/install.sh", stage / "install.sh")
            (stage / "install.sh").chmod(0o755)
            shutil.copy2(ROOT / "packaging/linux/waymark.desktop", stage / "waymark.desktop")
            icon_name = "io.waymark.monitor.svg"
            shutil.copy2(ROOT / "assets/waymark.svg", stage / icon_name)
            artifact = dist / f"{name}.tar.gz"
            with tarfile.open(artifact, "w:gz") as archive:
                archive.add(stage, arcname=name)
            artifacts.append(artifact)
            if args.deb:
                package = Path(directory) / "deb"
                (package / "DEBIAN").mkdir(parents=True)
                (package / "usr/bin").mkdir(parents=True)
                (package / "usr/share/applications").mkdir(parents=True)
                (package / "usr/share/doc/waymark").mkdir(parents=True)
                icons_dir = package / "usr/share/icons/hicolor/scalable/apps"
                icons_dir.mkdir(parents=True)
                shutil.copy2(executable, package / "usr/bin/waymark")
                shutil.copy2(stage / "waymark.desktop", package / "usr/share/applications/io.waymark.monitor.desktop")
                shutil.copy2(stage / icon_name, icons_dir / icon_name)
                shutil.copy2(ROOT / "LICENSE", package / "usr/share/doc/waymark/LICENSE")
                shutil.copy2(ROOT / "NOTICE.md", package / "usr/share/doc/waymark/NOTICE.md")
                architecture = "amd64" if arch == "x64" else "arm64"
                glibc = glibc_requirement(binary)
                (package / "DEBIAN/control").write_text(
                    f"Package: waymark\nVersion: {version}\nArchitecture: {architecture}\n"
                    "Maintainer: Waymark maintainers\nSection: utils\nPriority: optional\n"
                    f"Depends: libc6 (>= {glibc}), libgcc-s1, libx11-6, libxcursor1, libxrandr2, libxi6, libxkbcommon0, libxkbcommon-x11-0, libgl1, libegl1, libwayland-client0\n"
                    "Recommends: xdg-desktop-portal, xdg-desktop-portal-gtk, libnotify-bin, nftables\n"
                    "Description: Local Rust desktop process, network and firewall monitor\n"
                    " Sampled process and connection activity with local history and HTTP archive inspection.\n"
                )
                deb = dist / f"{name}.deb"
                subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(package), str(deb)], check=True)
                artifacts.append(deb)
        else:
            shutil.copy2(binary, stage / "Waymark.exe")
            artifact = dist / f"{name}.zip"
            zip_tree(artifact, stage)
            artifacts.append(artifact)
    checksums = []
    for path in artifacts:
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        checksums.append(f"{digest}  {path.name}")
        print(path)
    (dist / f"SHA256SUMS-{system}-{arch}.txt").write_text("\n".join(checksums) + "\n")

if __name__ == "__main__":
    main()
