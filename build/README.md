# build

Aici se adună pachetele construite. Nu sunt în git: se publică în directorul de descărcări și în depozitul apt.

| Director | Conținut | Construit cu |
|---|---|---|
| `windows/` | `oneq-node-windows-x64.msi` | `cargo build --release -p oneq-core` și `flutter build windows --release` în `client/`, apoi `client/windows/build-msi.py` |
| `macos/` | `oneq-node-macos-{arm64,x64}.tar.gz` | `client/macos/cross-build.sh` (rulează singur: rescrie temporar `core/Cargo.toml`) |
| `android/` | `app-release.apk` | `cargo ndk` + `flutter build apk --release` |
| `debian/` | `oneqclient`, `oneqrelay`, `oneqnode-go` | `packaging/build-debs.sh BINDIR build/debian` pe Debian 13 |
| `browser/` | extensiile Chromium și Firefox | `client/browser/build-store.py` |

Publicare:

    bash build/collect.sh                      # adună pachetele și scrie build/SHA256SUMS
    bash packaging/make-downloads.sh OUT       # toate fișierele de descărcat, cu releul și nodul compilate pentru fiecare sistem
    reprepro -b REPO includedeb trixie build/debian/PACHET.deb    # pe gazda depozitului apt

Conținutul lui `OUT` se copiază în directorul servit la adresa din `-download-url`.
