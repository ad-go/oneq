# oneqrelay

Releul oneq: registrul (comunități, useri, noduri, rute), autentificare, releu WebSocket, federație cu replicare, STUN și pagina `/admin`. Un singur binar, fără dependențe
la rulare (SQLite este inclus). Instalare și configurare: [docs/manual.md](../docs/manual.md).

## Construire și test

    go build -o oneqrelay .
    go test ./...
    GOOS=windows GOARCH=amd64 go build .     # la fel pentru linux și darwin, amd64 sau arm64

Versiunea este în `version.go` și crește la fiecare schimbare de comportament.

## Organizare

| Fișiere | Rol |
|---|---|
| `main.go` | opțiunile și rutele HTTP |
| `store.go` | baza SQLite |
| `auth.go`, `ratelimit.go` | parole (scrypt), tokenuri, blocare după eșecuri |
| `nodes.go`, `reserve.go`, `routes.go` | înregistrarea nodurilor, rezervări, rute, exit node |
| `pop.go` | dovada de posesie a cheii nodului ([POP.md](../POP.md)) |
| `fed.go`, `replicate.go` | legăturile de federație și replicarea registrului |
| `stun.go`, `control.go`, `health.go` | STUN, canalul de control al nodurilor, starea |
| `admin.go`, `admin_scope.go`, `approval.go`, `totp.go` | API-ul paginii, conturi de comunitate, confirmarea din client, TOTP |
| `static/` | pagina `/admin` (Bootstrap și Bootstrap Icons incluse, licențe alăturate; CSP strict, fără resurse externe) |
| `service_windows.go` | instalarea ca serviciu Windows |
| `exportcrypto/`, `decrypt-export/` | fișierele de setări criptate |

## Replicare

Releele trimit modificările prin `POST /fed/v1/sync`, semnat cu secretul federației. Câștigă înregistrarea mai nouă `(timp, origine)`; ștergerile lasă urme. Nu se
replică prezența (cine e conectat unde), peer-ii adăugați din mers și câmpurile raportate de noduri (nume de dispozitiv, serie, rețele rutabile).

Pagina `/admin` administrează comunitățile, userii, administratorii de releu (conturi cu comunitatea goală), nodurile și rutele. Peer-ii de federație (`POST/DELETE /admin/api/federation/peers`) și delegarea de releu
(`/v1/c/{comm}/relays`) se administrează doar prin API.
