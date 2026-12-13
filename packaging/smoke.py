#!/usr/bin/env python3
"""Verify the actual native executable can list itself without a graphical display."""
import json
from pathlib import Path
import subprocess
import sys

binary = str(Path(sys.argv[1]).resolve())
subprocess.run([binary, "--version"], check=True, timeout=15)
with subprocess.Popen([binary, "--snapshot"], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
    try:
        stdout, stderr = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise SystemExit("Waymark snapshot did not complete in 30 seconds")
    if process.returncode:
        raise SystemExit(stderr.decode(errors="replace"))
    data = json.loads(stdout)
    assert data["application"] == "Waymark", "Unexpected application identity"
    assert str(process.pid) in data["processes"], "Collector did not find its own process"
    assert isinstance(data["connections"], list), "Connections are not a list"
    print(f"Snapshot passed: {len(data['processes'])} processes, {len(data['connections'])} TCP observations.")
