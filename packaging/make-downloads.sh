#!/bin/bash
# Lays out the directory that /admin -> Downloads points at (relay flag -download-url): every installer under a name without a version,
# the relay and node binaries for each system, and SHA256SUMS. Run "bash build/collect.sh" first; the Debian packages are taken from
# build/debian/ (packaging/build-debs.sh), the newest of each. Then copy OUTDIR to the web server.
#   packaging/make-downloads.sh OUTDIR        (needs Go)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${1:?usage: make-downloads.sh OUTDIR}"
OUT=$(cd "$1" && pwd)
B=$ROOT/build
missing=0

put() { # SOURCE NAME
    if [ -f "$1" ]; then cp -f "$1" "$OUT/$2" && echo "ok       $2"; else echo "MISSING  $1"; missing=1; fi
}
newest() { ls $B/debian/"$1"_*_amd64.deb 2>/dev/null | sort -V | tail -1; }

put "$B/windows/oneq-node-windows-x64.msi"    oneq-client-windows-x64.msi
put "$B/android/app-release.apk"              oneq-client-android-arm64.apk
put "$B/macos/oneq-node-macos-x64.tar.gz"     oneq-client-macos-x64.tar.gz
put "$B/macos/oneq-node-macos-arm64.tar.gz"   oneq-client-macos-arm64.tar.gz
for b in chromium firefox; do
    put "$(ls $B/browser/oneq-browser-$b-*.zip 2>/dev/null | sort -V | tail -1)" oneq-browser-$b.zip
done
put "$(newest oneqclient)"  oneqclient_amd64.deb
put "$(newest oneqrelay)"   oneqrelay_amd64.deb
put "$(newest oneqnode-go)" oneqnode_amd64.deb

gobuild() { # DIR OS ARCH NAME
    (cd "$ROOT/$1" && CGO_ENABLED=0 GOOS=$2 GOARCH=$3 go build -trimpath -ldflags="-s -w" -o "$OUT/$4" .) && echo "ok       $4"
}
for arch in amd64 arm64; do
    gobuild server-go linux   $arch oneqrelay-linux-$arch
    gobuild server-go darwin  $arch oneqrelay-macos-$arch
    gobuild server-go windows $arch oneqrelay-windows-$arch.exe
    gobuild server-go/node linux $arch oneqnode-linux-$arch
done

(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS)
exit $missing
