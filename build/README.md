# build

The built packages are collected here. They are not in git: they are published to the downloads directory and the apt repository.

| Directory | Contents | Built with |
|---|---|---|
| `windows/` | `oneq-node-windows-x64.msi` | `cargo build --release -p oneq-core` and `flutter build windows --release` in `client/`, then `client/windows/build-msi.py` |
| `macos/` | `oneq-node-macos-{arm64,x64}.tar.gz` | `client/macos/cross-build.sh` (run it alone: it temporarily rewrites `core/Cargo.toml`) |
| `android/` | `app-release.apk` | `cargo ndk` + `flutter build apk --release` |
| `debian/` | `oneqclient`, `oneqrelay`, `oneqnode` | `packaging/build-debs.sh BINDIR build/debian` on Debian 13 |
| `browser/` | the Chromium and Firefox extensions | `client/browser/build-store.py` |

Publishing:

    bash build/collect.sh                      # collects the packages and writes build/SHA256SUMS
    bash packaging/make-downloads.sh OUT       # all the downloadable files, with relay and node compiled for each system
    reprepro -b REPO includedeb trixie build/debian/PACKAGE.deb    # on the apt repository host

The contents of `OUT` are copied to the directory served at the `-download-url` address.
