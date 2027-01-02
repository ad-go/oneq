# The oneq clients

`core/` is the engine in Rust (protocol `tunmesh-pq/v2`), `core/src/bin/oneqclient.rs` the command line client, `app/` the Flutter interface (Windows, Android, macOS).
Installation and use: [docs/manual.md](../docs/manual.md).

The client is a **layer 3** device (Wintun / utun / VpnService): `core/src/l3.rs` puts IP packets into Ethernet frames with the MACs from the registry. Only the oneq
subnet and the accepted routed networks go through it.

## Platforms

| Platform | What runs | Interface |
|---|---|---|
| Windows x64 | the `oneq` service | the app, with a tray icon |
| macOS (Apple Silicon, Intel) | the `ro.1q.oneq` launchd daemon | menu bar icon (`oneqclient menubar`) and settings page (`oneqclient ui`), or the `oneq-ui.app` window |
| Android (arm64, armv7, x86_64) | foreground `VpnService` | the app and the notification |
| Linux | the `oneqclient` service | command line; `oneqclient ui` in the browser |

The node is always a service; the interfaces only configure, start, stop and watch it (`status.json` on desktop). Closing the window does not interrupt the
connection. **Start at boot** is off by default.

The icon: one click opens the window, right click the menu. The buttons show only the possible action: **Start** when the service is stopped, **Stop** when it runs.

The exported settings file is encrypted with the account password (Argon2id + AES-256-GCM, format `oneq-settings-enc`, the same as the download from `/admin`); it contains the password and,
optionally, the node key.

## Commands

    oneqclient up --relay URL [--relay URL2] --community C --user U --password-file F [--cafile CA] [--force-relay]
    oneqclient service install ...    # then start | stop | restart | status | uninstall
    oneqclient ui                     # the settings page, on 127.0.0.1 only, with a token in the address
    oneqclient proxy ...              # without administrator rights: a SOCKS5 proxy for the browser extension
    oneqclient exit-address [NAME]    # the exit addresses of the exit node
    oneqclient update check|download

The password is given only from a file or from `ONEQ_PASSWORD`, never as an argument.

## Routes and delegation

`--accept-routes` uses the private networks routed through a gateway (only RFC 1918 and 100.64.0.0/10, outside the oneq subnet); if several gateways announce
the same network, the one with the best priority that answers is used. The client is not itself a gateway: use `oneqnode` for that.
`--relay-offer` lets the node relay for other members, after delegation; `--no-delegates` ignores delegate nodes.

## NAT

The client measures its NAT with the relay's STUN, asks the router for a port mapping (PCP, NAT-PMP, UPnP; `--no-port-mapping`), also uses IPv6 (`--no-ipv6`) and,
when no direct path exists, goes through the relay. Details: [NAT.md](../NAT.md).

## Updates

The client periodically checks the latest version published on git.1q.ro and announces it; it installs nothing by itself. `--no-update-check` or the box in the settings turns this off.

## Secrets on disk

The password and the node key are encrypted: DPAPI on Windows, a Keystore key on Android, and on macOS/Linux a key derived from the machine identifier (a copied
file cannot be used elsewhere, but this does not protect against whoever controls the machine).

## SOCKS5 for a hotspot (Android)

With **Use routed networks** and **SOCKS5 proxy for hotspot devices** on, the devices in the hotspot reach the routed networks through `ADDRESS:1080`, with the user and password
shown, for example `curl --proxy socks5h://oneq:PASSWORD@192.168.43.1:1080 http://192.168.1.1/`.

## Building

    cargo build --release -p oneq-core
    # wintun.dll (from wintun.net) in client/vendor/wintun/bin/amd64/
    cd app && flutter build windows --release            # copy oneq_core.dll from target/release next to the executable
    python windows/build-msi.py                          # MSI (WiX 5)
    bash macos/cross-build.sh                            # from Windows/Linux (zig + cargo-zigbuild); temporarily rewrites core/Cargo.toml
    ANDROID_NDK_HOME=... cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app/android/app/src/main/jniLibs build --release -p oneq-core --lib
    cd app && flutter build apk --release                # signed with the test key

After moving the project run `flutter clean`.

## Limits

- The relay must have a valid certificate for the name used; TLS 1.3 with X25519MLKEM768 is mandatory.
- Wintun is not in the repository (licence).
