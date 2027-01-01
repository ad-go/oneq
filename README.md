# oneq

Rețea mesh VPN (Ethernet virtual) cu schimb de chei post-cuantic (X25519 + ML-KEM-768). Nodurile se conectează direct între ele sau, dacă nu se poate, prin releu; releele
nu pot citi traficul. Proiect educațional, **fără audit criptografic independent**.

**[Manualul de instalare și configurare](docs/manual.md)** · [Descărcări](https://apt.1q.ro/download/)

| Director | Conținut |
|---|---|
| `server-go/` | releul `oneqrelay` și pagina `/admin` ([README](server-go/README.md)) |
| `server-go/node/` | nodul Linux `oneqnode-go` ([README](server-go/node/README.md)) |
| `client/` | clientul `oneqclient` (Rust), aplicația Flutter, extensia de browser ([README](client/README.md)) |
| `packaging/` | pachetele Debian și directorul de descărcări |
| `build/` | locul în care se adună pachetele construite ([README](build/README.md)) |
| `deploy/` | gateway / exit node și certificate TLS |

Documentație tehnică: [ARCHITECTURE.md](ARCHITECTURE.md), [NAT.md](NAT.md), [POP.md](POP.md), [SECURITY.md](SECURITY.md). Licență: [Apache-2.0](LICENSE).
