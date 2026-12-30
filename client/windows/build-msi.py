#!/usr/bin/env python3
"""Builds the Windows installer (MSI, WiX 5) from the Flutter release folder:
  python build-msi.py [--version X.Y.Z] [--appdir DIR] [--out DIR]

  oneq-node-windows-x64.msi     the app, oneqclient.exe (node), wintun.dll

Needs `dotnet tool install --global wix --version 5.0.2` and the folder `app/build/windows/x64/runner/Release` (flutter build windows + the release
oneqclient.exe; see package-desktop.py)."""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))


def project_version():
    m = re.search(r'^\s*version\s*=\s*"([0-9.]+)"', open(os.path.join(ROOT, "client", "core", "Cargo.toml"), encoding="utf-8").read(), re.M)
    return m.group(1) if m else "0.0.0"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=project_version())
    ap.add_argument("--appdir", default=os.path.join(HERE, "..", "app", "build", "windows", "x64", "runner", "Release"))
    ap.add_argument("--out", default=os.path.join(HERE, "..", "dist-packages"))
    a = ap.parse_args()
    appdir = os.path.abspath(a.appdir)
    out = os.path.abspath(a.out)
    for need in ("oneq_app.exe", "oneqclient.exe", "wintun.dll"):
        if not os.path.exists(os.path.join(appdir, need)):
            raise SystemExit(f"missing {need} in {appdir}")
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ, PATH=os.environ["PATH"] + os.pathsep + os.path.expanduser("~/.dotnet/tools"))
    msi = os.path.join(out, "oneq-node-windows-x64.msi")
    cmd = ["wix", "build", "-arch", "x64", os.path.join(HERE, "oneq.wxs"), "-d", f"AppDir={appdir}", "-d", "Relay=no",
           "-d", f"Version={a.version}", "-d", "ProductName=oneq node", "-pdbtype", "none", "-o", msi]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise SystemExit("wix build failed")
    print(msi, os.path.getsize(msi) // 1048576, "MB")


if __name__ == "__main__":
    sys.exit(main())
