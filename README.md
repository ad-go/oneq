# VPN post-cuantic: rețea oneq (oneqrelay/oneqnode)

`oneqrelay` (servere federate) + `oneqnode` (noduri L2/TAP), IP/MAC alocate automat. Descrierea completă: [ARCHITECTURE.md](ARCHITECTURE.md).
Implementarea actuală a relay-ului și nodului este în Go (`server-go/`, `server-go/node/`); vezi `server-go/README.md` și `server-go/node/README.md` pentru construire, rulare și testare.

Instalarea clienților (Windows, macOS, Debian, Android), cu exemple de comenzi: [client/README.md](client/README.md#installing-a-client-examples).

## Pachete Debian

Depozit apt: `https://apt.1q.ro` (Debian 13 „trixie”, amd64). Adăugare, o singură dată (verifică amprenta cheii înainte de a continua):

```bash
sudo apt-get install -y curl ca-certificates gpg
sudo curl -fsSL https://apt.1q.ro/oneq-archive-keyring.gpg -o /usr/share/keyrings/oneq-archive-keyring.gpg
gpg --show-keys /usr/share/keyrings/oneq-archive-keyring.gpg      # 6A7B DD9E 2F2D 1AF9 DD7D  A6D8 8DEB 9C42 5EBB E9A2
sudo tee /etc/apt/sources.list.d/oneq.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.1q.ro
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/oneq-archive-keyring.gpg
EOF
sudo apt-get update
```

| Pachet | Ce conține | Serviciu |
|---|---|---|
| `oneqclient` | clientul (nodul TUN), ca pe Windows și macOS | `oneqclient.service` |
| `oneqrelay-go` | relay-ul federat (`server-go`) | `oneqrelay-go.service` |
| `oneqnode-go` | nodul L2/TAP (`server-go/node`) | `oneqnode-go@INTERFATA.service` |

Client:

```bash
sudo apt-get install oneqclient
(umask 077; read -rsp 'Parola contului: ' p; echo "$p" > pass.txt)
sudo oneqclient service install --relay https://x.1q.ro --relay https://y.1q.ro --community oneq --user alice --password-file pass.txt
sudo systemctl enable --now oneqclient
rm pass.txt
```

Relay și nod: `sudo apt-get install oneqrelay-go` sau `oneqnode-go`, apoi configurația din `/usr/share/doc/<pachet>/README.Debian`. Instalarea nu pornește și nu activează nimic; `apt-get upgrade` repornește serviciile deja pornite.

Pachetele `oneqrelay`, `oneqnode` și `oneq-server` din același depozit sunt vechile variante Python, care nu mai sunt întreținute: nu le instala. Pachetele Go au alte nume pentru că nu citesc configurația celor vechi.

Construire și publicare: binarele Linux, apoi `packaging/build-debs.sh BINDIR OUT` și, pe gazda depozitului, `reprepro -b /srv/apt/oneq includedeb trixie FIȘIER.deb`. Copiile publicate sunt și în `build/debian/`.

---

## Rețea oneq: pornire rapidă

Pornirea unui relay și a unui nod, cu toate comenzile administrative (`community-add`, `user-add`, `route-add`, `nat-check` etc.): vezi `server-go/README.md` (relay) și `server-go/node/README.md`
(nod) pentru construire din sursă și exemple reale; binarele păstrează, intenționat, aceeași suprafață de comandă ca implementarea originală.

- Mai multe `--relay` = failover automat. Un nod rămâne în rețea și când toate relay-urile cad.
- Schimbarea parolei sau dezactivarea unui cont revocă imediat toate token-urile, pe toată federația. `community-subnet COMUNITATE 10.10.10.0/24` mută comunitatea pe alt subnet: fiecare nod primește o adresă nouă (MAC-urile, cheile, utilizatorii și rutele rămân)
  și o preia la repornire; se refuză dacă noul subnet e prea mic sau acoperă o rută.
- Producție: `deploy/oneqrelay.service`, `deploy/oneqnode@.service`, `deploy/nginx-oneqrelay.conf`, `deploy/oneqnode.env.example` (scrise pentru lansarea directă a scripturilor Python; au nevoie de actualizare pentru binarele Go înainte de a fi folosite ca atare).

---

## Noduri delegate ca relay

Federația poate **delega noduri obișnuite să facă relay** pentru ceilalți membri, fără să le dea vreun secret. Nodul se oferă (`relay_offer = yes` în `node.conf`, `--relay-offer`),
administratorul îl delegă (pagina de admin: butonul „Delegate…” pe nod, sau `oneqrelay admin relay-grant COMUNITATE NODE [--max-kbps N] [--days D] [--force]`), iar nodurile care nu se
pot atinge direct își trimit pachetele (criptate cap-la-cap) prin el, pe UDP, înainte de a recurge la relay-ul WebSocket al `oneqrelay`. Condiții: nodul trebuie să fie accesibil din
exterior (NAT `open` sau `cone`, măsurat de STUN), iar toate relay-urile federației să cunoască delegările. Revocarea: `relay-revoke` sau „Withdraw”.

## Rute printr-un nod gateway

O rețea privată din spatele unui membru (de ex. `192.168.16.0/24`) poate fi făcută accesibilă transparent celorlalți membri. Administratorul o anunță printr-un nod **gateway**:

    oneqrelay admin route-add COMUNITATE 192.168.16.0/24 NOD [--prio 100]      # NOD: id, prefix de id (8+ cifre) sau nume; sau pagina de admin, secțiunea „Routes”
    oneqrelay admin route-del COMUNITATE 192.168.16.0/24 [NOD]                 # un gateway, sau toate

Aceeași rețea poate avea până la 4 gateway-uri (redundanță): clientul folosește cel cu prioritatea cea mai bună dintre cele care răspund și trece la următorul când acela tace, fără să revină singur.
Gatewayul este un nod obișnuit cu `ip_forward` și NAT (`deploy/oneq-gateway`, `deploy/oneq-gateway.service`: doar rețeaua anunțată iese din rețeaua oneq; `ONEQ_GATEWAY_NET=0.0.0.0/0` îl trece în modul exit-node, fără nicio restricție de destinație). Clienții Rust primesc rutele cu `--accept-routes`
(`accept_routes` în configurația serviciului, implicit oprit) și acceptă doar rețele private din afara rețelei oneq. Detalii: ARCHITECTURE.md, `client/README.md`.

### Choosing the exit address

An exit node with several ways out (an extra default route in a non-main routing table) can let each member pick one. Start it with `oneqnode-go ... -egress`
(Linux; `-egress-port`, default 8470; `-egress-probe-url`, default `https://api.ipify.org`, empty disables the address discovery) next to `deploy/oneq-gateway` in exit mode,
which then NATs on every uplink, sets `rp_filter=2` on the non-default ones and opens the port to the mesh. The API (`GET`/`POST /v1/egress`) listens on the node's mesh
address only and identifies a member by its mesh address. "auto" keeps the default route; if a router behind it rotates several public addresses, they are listed together
and cannot be picked one by one. The apps show the list under the exit node selector; on the command line: `oneqclient exit-address [ID]`.

## Relay pe Windows și macOS

Pachetele pentru Windows și macOS conțineau, pe lângă nod, și o ediție „server” care împacheta relay-ul Python (3.13 / OpenSSL 3.5 propriu) pentru instalare locală
(`oneqclient relay init`/`relay install`). Acea ediție a fost scoasă o dată cu relay-ul Python pe care îl împacheta (vezi `client/windows/build-msi.py`, acum doar ediția
nod); pachetele pentru Windows și macOS conțin de-acum doar nodul. Pe Android nu a existat niciodată relay.

## Pagina de administrare a oneqrelay

Fiecare oneqrelay poate servi o pagină de administrare pe același port TLS: `https://<relay>/admin/`. Este oprită până setezi
`admin_password_file` în `/etc/oneq/relay.conf` (parola operatorului, fișier mod 0600 al utilizatorului `oneqrelay`). **Al doilea factor
este obligatoriu**: coduri TOTP (RFC 6238) din orice aplicație de tip authenticator (Google/Microsoft Authenticator, Aegis, FreeOTP, 1Password…).
Fără `admin_totp_file` relay-ul refuză să pornească pagina: autentificarea în doi pași e obligatorie, din orice rețea.

    sudo -u oneqrelay oneqrelay gen-admin-password --out /etc/oneq/admin.pw      # scrie fișierul (0600) și afișează parola o dată
    sudo -u oneqrelay oneqrelay admin-totp --out /var/lib/oneq/relay/admin.totp --issuer "oneqrelay x" \
         --save-enrolment /tmp/enrol.txt                                       # QR în terminal, link otpauth, secret, 10 coduri de recuperare
    # în relay.conf:  admin_password_file = /etc/oneq/admin.pw
    #                 admin_totp_file     = /var/lib/oneq/relay/admin.totp
    #                 admin_allow         = 203.0.113.0/24, 10.0.0.0/8      # opțional: ceilalți primesc 404
    # apoi: systemctl restart oneqrelay

Fișierul TOTP stă în `/var/lib/oneq/relay`, nu în `/etc`: serviciul îl rescrie la fiecare login (ultimul pas folosit, codurile de recuperare consumate),
iar systemd montează `/etc` doar-citire pentru el; relay-ul verifică la pornire că îl poate scrie.

Pagina are trei secțiuni:

* **Relay**: setările efective (id, port, transport TLS-PQ, bază de date, CA de federație, configurația), versiune, uptime,
  noduri atașate, totaluri și limitele din această versiune. Setările din fișier se schimbă în `relay.conf` (cu restart).
* **Federație**: peer-ii, vârsta ultimei sincronizări, legăturile de relay active și amprenta secretului federației (aceeași pe
  toate relay-urile). Peer-ii se pot adăuga/scoate din pagină (rămân salvați local); cei din `relay.conf` doar se afișează.
  Replicarea *trage* date de la peer: pentru legătură în ambele sensuri adaugi peer-ul și pe celălalt relay.
* **Comunități**: creare, modificare (MTU, număr maxim de noduri), ștergere în cascadă (cere numele comunității); per comunitate
  utilizatori (adăugare, parolă nouă, activare/dezactivare, rol, cotă de noduri, ștergere) și noduri (adresă, MAC, proprietar,
  stare, relay-ul de care sunt atașate, scoatere). Modificările trec prin registrul replicat, deci ajung pe toate relay-urile.

Autentificare: parolă + cod din aplicație (fereastră de ±30 s pentru ceasuri diferite). Un cod nu poate fi folosit de două ori (nici după repornire:
ultimul pas acceptat e salvat), un cod greșit sau o parolă greșită dau același mesaj și aceeași blocare (5 eșecuri → 60 s, apoi dublu până la 15 min),
codul se consumă doar dacă parola era corectă, iar dacă starea nu poate fi salvată codul e refuzat. Cele 10 coduri de recuperare (hash în fișier) merg o singură dată.
Securitate: jeton de operator semnat HMAC (1 h) ținut doar în memoria paginii (fără cookie), blocare după eșecuri repetate,
CSP strict fără resurse externe, fiecare modificare apare în jurnal cu adresa clientului. Un jeton de utilizator de comunitate
(chiar cu rol `admin`) nu are acces. Parola nu se afișează și nu se stochează în pagină.

## Dovada de posesie a cheii nodului

`node_id` este hash-ul cheii publice, iar cheile publice nu sunt secrete (lista de membri le arată). Fără o dovadă, oricine are un cont al rețelei oneq ar putea înregistra
cheia altcuiva cu adrese proprii sau ar putea ocupa `node_id`-ul înainte de proprietar. Cheile nodurilor sunt chei KEM (X25519 + ML-KEM-768), nu chei de
semnătură, deci dovada e o **provocare** pe care o deschide doar deținătorul cheii private:

1. Nodul cere `POST /v1/c/<comunitate>/nodes/<id>/challenge` cu cheia publică.
2. Serverul încapsulează ML-KEM către cheia nodului, face un schimb X25519 efemer–static și sigilează un secret `R = HMAC(cheia_serverului, nonce | exp | node_id)`. **Nu ține stare**:
   la federație, `cheia_serverului` e derivată din secretul comun, deci orice relay verifică o provocare făcută de altul.
3. Nodul deschide provocarea și răspunde cu `HMAC(R, "proof" | node_id | nonce | exp)`, trimis în `PUT` ca `pop` (valabil 60 s și reutilizat până aproape de expirare).

Reguli: un nod înregistrat o dată cu dovadă **nu mai poate fi actualizat fără dovadă** (apără și împotriva coborârii în grad); `--require-pop` (`require_pop = yes`) refuză orice
înregistrare fără dovadă; un administrator poate reseta un `node_id` ștergând nodul. Un relay care nu cunoaște provocarea răspunde 404, iar nodul face o înregistrare simplă (compatibilitate).
Dovada nu acoperă restul cererii: apără de cine **nu** are cheia, nu de un atacator care citește fluxul TLS. Clientul Rust și nodul implementează același protocol.

## Noduri în spatele NAT

Orice nod ajunge la oricine prin relay (WebSocket, mereu atașat). Calea directă UDP se obține în plus, dacă NAT-urile permit.

**Ce face `oneqrelay`.** Pornește implicit un serviciu STUN (RFC 5389, cu `CHANGE-REQUEST` pe port ca în RFC 5780) pe **trei porturi UDP**
ale adresei de ascultare: portul `listen`, +1 și +2 (`stun`, `stun_port`, `stun_alt_port`, `stun_change_port` în `relay.conf`; trebuie
deschise în firewall). Poate testa și dacă un nod acceptă pachete nesolicitate: `POST /v1/c/<comunitate>/nodes/<id>/nat-test`
trimite un Binding request dintr-un port pe care nodul nu l-a contactat niciodată (doar către adresa publică a apelantului;
loopback/link-local/multicast sunt refuzate; o probă la 5 s per nod).

**Ce face nodul** (`oneqnode`, clientul Rust, aplicațiile): trei tranzacții STUN de pe același socket UDP cu care face traficul:
1. portul principal → adresa publică M1 (fără răspuns = `blocked`);
2. portul alternativ → M2; M2 ≠ M1 ⇒ maparea depinde de destinație ⇒ `symmetric`;
3. portul principal cu change-port ⇒ răspunsul vine de pe al treilea port, necontactat: dacă ajunge ⇒ `cone`, altfel `port-restricted`
   (adresa locală = M1 ⇒ `open`, fără NAT).
Rezultatul (tip, adresă publică, „inbound”) apare în registru, în pagina de administrare și în aplicații; adresa publică devine
candidat pentru ceilalți (nu la `symmetric`: portul se schimbă cu destinația). Se măsoară din nou la 5 min sau când maparea se schimbă.
`oneqnode nat-check HOST:PORT` arată rezultatul fără să intre în comunitate.

**Care perechi se conectează direct**

| | open | cone | port-restricted | symmetric |
|---|---|---|---|---|
| **open** | direct | direct | direct | direct |
| **cone** | direct | direct | direct | direct |
| **port-restricted** | direct | direct | direct | relay |
| **symmetric** | direct | direct | relay | relay |

Perechile „relay” nu așteaptă 10 s: nodurile știu dinainte că nu se poate și merg imediat pe relay (traficul funcționează la fel).
Tabelul e cel de bază; patru mecanisme îl schimbă (secțiunile de mai jos): maparea unui port pe router, predicția de porturi, al doilea NAT și IPv6.

| Situație | Regulă |
|---|---|
| simetric cu pas de port previzibil (`delta`) față de port-restricted | direct (celălalt capăt sondează porturile prezise) |
| simetric față de simetric, **ambele** cu `delta` | direct |
| o parte cu al doilea NAT (`cgnat`) | relay imediat, în afară de cazul în care celălalt capăt e `open` |
| ambele părți au IPv6 global | se încearcă mereu direct (nu există traducere, doar un firewall cu stare) |
| mapare pe router verificată din exterior | se publică `open` |

**Sincronizarea hole punching-ului.** Între două NAT-uri care filtrează, un pachet care ajunge la un NAT *înainte* ca acel NAT să fi
trimis ceva „otrăvește” tabela de conexiuni (netfilter: maparea următoare trece pe alt port) și retrimiterea o menține vie. De aceea
cele două noduri nu trimit pachete nesolicitate decât în **runde** aliniate la ceasul relay-ului (măsurat la fiecare înregistrare,
eroare ≤ jumătate din RTT): la fiecare 4 s, în primele 3 runde din 10 (liniștea de ~32 s lasă starea eșuată să expire), în rafale de 4
pachete. Când sosește un pachet de la celălalt capăt, „gaura” e folosită imediat (INIT sau probă), către acea adresă și numai către IP-uri
înregistrate de el (o adresă falsificată nu declanșează un handshake de 2 KB spre un terț). Între un nod `open`/`cone` și oricine, se
păstrează încercările continue de dinainte.

**Teste.** Suita care simula NAT-uri reale ca root pe Linux (namespace-uri + nftables, 15 ms latență pe fiecare legătură) clasificarea pentru open,
port-restricted (`masquerade`), symmetric (`masquerade random`), cone (SNAT/DNAT static) și UDP blocat, și toate perechile de rol între **clientul Rust**
(compilat pentru Linux cu Zig) și nod, a fost eliminată o dată cu nodul Python pe care îl exercita; nu are încă un înlocuitor pentru nodul Go.

**Deschiderea automată a unui port pe router (PCP, NAT-PMP, UPnP).** Dacă NAT-ul nu e `open`, nodul cere routerului de acasă să
redirecționeze portul UDP al nodului: întâi PCP (RFC 6887, UDP 5351 pe gateway), apoi NAT-PMP (RFC 6886), apoi UPnP IGD (descoperire SSDP,
`AddPortMapping` prin SOAP; `client/core/src/portmap.rs`). Maparea se reînnoiește la jumătatea duratei și
se șterge la oprire. Nodul **nu pretinde** că e deschis pe baza răspunsului routerului: cere relay-ului să sondeze adresa externă a mapării dintr-un
port necontactat (`nat-test`) și abia dacă răspunsul vine publică `open` (cu `via: pcp|natpmp|upnp`); celelalte noduri încearcă atunci adresa direct,
fără hole punching. Un răspuns UPnP se acceptă numai de la o adresă privată/link-local, cu `LOCATION` și URL-ul de control pe aceeași adresă (un
răspuns falsificat nu poate trimite nodul spre un terț), cu corpuri limitate la 64 KB. Oprire: `--no-port-mapping` (`port_mapping = no` în `node.conf`).

**Al doilea NAT (CGNAT, un router în spatele altui router).** Nodul se consideră în spatele a două NAT-uri dacă adresa văzută de relay e în
100.64.0.0/10 (RFC 6598) sau dacă routerul își raportează (NAT-PMP/PCP/UPnP) altă adresă WAN decât cea văzută de relay. O mapare pe primul router
ar fi inutilă (se șterge), nodul publică `cgnat: true`, iar perechea merge **imediat pe relay**, în afară de cazul în care celălalt capăt e `open`. Dacă
routerul nu răspunde la niciun protocol, se vede doar cazul 100.64.0.0/10; un CGNAT cu adrese publice nu poate fi recunoscut așa.

**Predicția de porturi (NAT simetric).** Pentru un NAT simetric nodul face o a treia tranzacție STUN, către portul „change” al relay-ului (anunțat ca
`stun.change_port`): trei mapări consecutive cu pas constant (`delta`, 1..64, sau pași mici pozitivi) ⇒ alocare secvențială. Publică `delta` și cea mai nouă
mapare; celălalt capăt trimite PUNCH și către `port + delta·k`, k = 1..16, în rundele sincronizate. Astfel simetric ↔ port-restricted și
simetric ↔ simetric (ambele cu `delta`) nu mai merg obligatoriu pe relay. Metoda ghicește: dacă NAT-ul a servit alte fluxuri între măsurare și
punching, ținta poate fi ratată (fereastra de 16 porturi acoperă o parte); nu ajută la NAT-uri cu porturi aleatoare, care rămân pe relay.

**IPv6.** Socketul de date al nodului e dual-stack (`::` cu `IPV6_V6ONLY` oprit; înapoi la IPv4 dacă sistemul nu poate). O adresă IPv6 globală
(2000::/3, aleasă de sistem pentru internet, fără să se trimită vreun pachet) se publică ca `[adresa]:port`, iar candidații IPv6 ai celorlalți se
încearcă la fel ca cei IPv4. Două noduri cu IPv6 global nu trec prin regulile NAT (nu există traducere, doar un firewall cu stare) și nu cad pe relay din
motive de NAT. `--no-ipv6` (`ipv6 = no`) le oprește.

`oneqnode nat-check` arată și pasul alocării de porturi și dacă există un al doilea NAT. Un `--advertise` verificat de relay: dacă nu răspunde la
sondă, nodul scrie un avertisment.


# (eliminat) Modul 2: punct-la-punct (oneqtunel)

A existat un al doilea mod, tunel L3 punct-la-punct între două noduri cu chei schimbate manual (`oneqtunel.py` + `rendezvous_server.py`), fără nicio altă
implementare (Rust/Go) a acestuia. A fost eliminat o dată cu restul codului Python al proiectului; nu are înlocuitor.

## Limite cunoscute

- **Dovada de posesie a cheii nodului** (vezi secțiunea de mai jos, [POP.md](POP.md)): rezolvă ocuparea unui `node_id` de către un deținător de token/cont care
  nu are cheia privată. Nu apără de un relay compromis (care poate șterge un nod și aloca adresa lui altei chei) și nici de un deținător al contului care are și cheia. Fără
  `--require-pop`, un nod care nu dă dovadă este acceptat și poate fi ocupat.
- Predicția de porturi ghicește (vezi „Noduri în spatele NAT”); un NAT cu porturi aleatoare, un CGNAT cu adrese publice și un NAT simetric fără pas constant rămân pe relay.

## Update check

The relay, the node and the clients look once a day on the GitHub Releases of `ad-go/oneq` whether a newer version exists
(`GET https://api.github.com/repos/ad-go/oneq/releases/latest`, HTTPS only, no identifiers, no telemetry; drafts and pre-releases are ignored).
When one exists, the relay admin page shows a one-line banner and the node writes one log line. The package can be downloaded from the admin
page (`oneqnode update-download` on a node) and is verified against the `SHA256SUMS` of the same release; a file that does not match is deleted.
Nothing is ever installed or executed automatically: you install the downloaded package yourself.
Turn the automatic check off with `update_check = no` in `relay.conf` / `node.conf` (the "Check for updates" button and
`oneqnode update-check` keep working). `update_url` overrides the release API address, `update_dir` the download directory of the relay.
