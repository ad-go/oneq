# oneqnode-go

Nodul oneq pentru servere și gateway-uri: protocolul `tunmesh-pq/v2` (X25519 + ML-KEM-768, ChaCha20-Poly1305) pe o interfață TAP. Instalarea pachetului Debian: [docs/manual.md](../../docs/manual.md#5-nodul-linux-oneqnode-go).

## Moduri

**Prin releu** (rețeaua normală): nodul se autentifică, primește adresa și membrii comunității și vorbește cu toți.

    sudo ./oneqnode-go -relay-url "https://r1.example.org https://r2.example.org" -community casa -user ana -password-file parola.txt

**Direct**, două noduri fără releu:

    ./oneqnode-go -key-file a.key -genkey-only      # la fel pentru b; dă fiecăruia fișierul .pub al celuilalt
    sudo ./oneqnode-go -key-file a.key -listen :51820 -tun-ip 10.77.0.1/24 -peer-pub-file b.key.pub
    sudo ./oneqnode-go -key-file b.key -listen :51821 -tun-ip 10.77.0.2/24 -peer-pub-file a.key.pub -peer HOST_A:51820 -initiate

## Opțiuni

| Opțiune | Sens |
|---|---|
| `-ifname` | interfața (implicit `oneq0`) |
| `-key-file` | identitatea nodului; se creează la prima pornire |
| `-name`, `-device-name`, `-serial` | cum apare nodul |
| `-relay-cafile` | autoritatea certificatului releului |
| `-peer-node-id` | leagă-te numai de un membru |
| `-exit-capable`, `-routable-net` | ce anunță că poate face; se activează din `/admin` |
| `-manage-nat` | configurează iptables pentru rolul de gateway / exit node |
| `-egress`, `-egress-port`, `-egress-probe-url` | exit node cu mai multe ieșiri, la alegerea membrilor |
| `-natcheck HOST:PORT` | arată tipul de NAT și iese |

Lista completă: `oneqnode-go -help`.

## Cum funcționează

- Rețeaua este Ethernet virtual: nodul comută cadre după MAC-ul destinație; broadcast-ul și multicast-ul ajung la toți. Un membru poate trimite numai cu MAC-ul și IP-ul lui.
- Pe Linux folosește o interfață TAP. Pe Windows și macOS folosește un TUN (Wintun / utun) și adaugă antetele Ethernet în program.
- O sesiune inițiată este confirmată imediat cu un pachet gol și reînnoită periodic.

## Limite

- Pe Windows și macOS nu face rute de gateway și nici modul direct; folosește `oneqclient`.
- Numai IPv4 în interiorul rețelei.
- Fără PCP / NAT-PMP / UPnP (le are `oneqclient`); vezi [NAT.md](../../NAT.md).

## Construire și test

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o oneqnode-go .
    go test ./...

Un `ping` spre o adresă configurată pe aceeași mașină nu trece prin tunel: testează între două mașini sau două network namespaces. Versiunea este în `version.go`.
