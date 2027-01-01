# Clienții oneq

`core/` este motorul în Rust (protocol `tunmesh-pq/v2`), `core/src/bin/oneqclient.rs` clientul de linie de comandă, `app/` interfața Flutter (Windows, Android, macOS).
Instalare și folosire: [docs/manual.md](../docs/manual.md).

Clientul este un dispozitiv de **nivel 3** (Wintun / utun / VpnService): `core/src/l3.rs` pune pachetele IP în cadre Ethernet cu MAC-urile din registru. Prin el trec doar
subnetul oneq și rețelele rutate acceptate.

## Platforme

| Platformă | Ce rulează | Interfață |
|---|---|---|
| Windows x64 | serviciul `oneq` | aplicația, cu pictogramă în tray |
| macOS (Apple Silicon, Intel) | daemonul launchd `ro.1q.oneq` | pictogramă în bara de meniu (`oneqclient menubar`) și pagina de setări (`oneqclient ui`) sau fereastra `oneq-ui.app` |
| Android (arm64, armv7, x86_64) | `VpnService` în prim-plan | aplicația și notificarea |
| Linux | serviciul `oneqclient` | linie de comandă; `oneqclient ui` în browser |

Nodul este mereu un serviciu; interfețele doar îl configurează, îl pornesc, îl opresc și îl urmăresc (`status.json` pe desktop). Închiderea ferestrei nu întrerupe
conexiunea. **Start at boot** este oprit implicit.

Pictograma: un clic deschide fereastra, clic dreapta meniul. Butoanele arată numai acțiunea posibilă: **Start** când serviciul e oprit, **Stop** când rulează.

Fișierul de setări exportat este criptat cu parola contului (Argon2id + AES-256-GCM, format `oneq-settings-enc`, același ca descărcarea din `/admin`); conține parola și,
opțional, cheia nodului.

## Comenzi

    oneqclient up --relay URL [--relay URL2] --community C --user U --password-file F [--cafile CA] [--force-relay]
    oneqclient service install ...    # apoi start | stop | restart | status | uninstall
    oneqclient ui                     # pagina de setări, numai pe 127.0.0.1, cu token în adresă
    oneqclient proxy ...              # fără drepturi de administrator: proxy SOCKS5 pentru extensia de browser
    oneqclient exit-address [NUME]    # adresele de ieșire ale exit node-ului
    oneqclient update check|download

Parola se dă numai din fișier sau din `ONEQ_PASSWORD`, niciodată ca argument.

## Rute și delegare

`--accept-routes` folosește rețelele private rutate printr-un gateway (numai RFC 1918 și 100.64.0.0/10, în afara subnetului oneq); dacă mai multe gateway-uri anunță
aceeași rețea, se folosește cel cu prioritatea cea mai bună care răspunde. Clientul nu este el însuși gateway: pentru asta folosește `oneqnode-go`.
`--relay-offer` permite nodului să releeze pentru alți membri, după delegare; `--no-delegates` ignoră nodurile delegate.

## NAT

Clientul își măsoară NAT-ul cu STUN-ul releului, cere routerului o redirecționare de port (PCP, NAT-PMP, UPnP; `--no-port-mapping`), folosește și IPv6 (`--no-ipv6`) și,
când nu se poate direct, trece prin releu. Detalii: [NAT.md](../NAT.md).

## Actualizări

Clientul verifică periodic ultima versiune publicată pe GitHub și o anunță; nu instalează nimic singur. `--no-update-check` sau bifa din setări o oprește.

## Secrete pe disc

Parola și cheia nodului sunt criptate: DPAPI pe Windows, cheie din Keystore pe Android, iar pe macOS/Linux o cheie derivată din identificatorul mașinii (un fișier
copiat nu folosește altundeva, dar nu apără de cine controlează mașina).

## SOCKS5 pentru hotspot (Android)

Cu **Use routed networks** și **SOCKS5 proxy for hotspot devices** pornite, dispozitivele din hotspot ajung la rețelele rutate prin `ADRESA:1080`, cu userul și parola
afișate, de exemplu `curl --proxy socks5h://oneq:PAROLA@192.168.43.1:1080 http://192.168.1.1/`.

## Construire

    cargo build --release -p oneq-core
    # wintun.dll (din wintun.net) în client/vendor/wintun/bin/amd64/
    cd app && flutter build windows --release            # copiază oneq_core.dll din target/release lângă executabil
    python windows/build-msi.py                          # MSI (WiX 5)
    bash macos/cross-build.sh                            # de pe Windows/Linux (zig + cargo-zigbuild); rescrie temporar core/Cargo.toml
    ANDROID_NDK_HOME=... cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app/android/app/src/main/jniLibs build --release -p oneq-core --lib
    cd app && flutter build apk --release                # semnat cu cheia de test

După mutarea proiectului rulează `flutter clean`.

## Limite

- Releul trebuie să aibă un certificat valid pentru numele folosit; TLS 1.3 cu X25519MLKEM768 este obligatoriu.
- Wintun nu este în repository (licență).
