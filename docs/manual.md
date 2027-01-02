# oneq: manual de instalare și configurare

oneq este o rețea privată (mesh VPN, Ethernet virtual) cu schimb de chei post-cuantic. Are trei componente:

| Componentă | Program | Rol |
|---|---|---|
| Releu | `oneqrelay` | ține registrul (comunități, useri, noduri), releează traficul când nodurile nu se pot atinge direct, oferă pagina `/admin` |
| Client | `oneqclient` + aplicația oneq | un dispozitiv din rețea (Windows, macOS, Linux, Android) |
| Nod | `oneqnode` | nod Linux pe interfață TAP, pentru servere și gateway-uri |

O **comunitate** este o rețea: are un subnet și userii ei. Un **user** are o parolă cu care își conectează dispozitivele.

Ordinea de instalare: releu → comunitate și useri → clienți.

## 1. Descărcare

Toate pachetele sunt la `https://apt.1q.ro/download/` și în `/admin`, butonul **Downloads**. Verifică sumele cu `SHA256SUMS` din același loc:

    sha256sum -c SHA256SUMS --ignore-missing

Pe Debian 13 poți folosi depozitul apt:

```bash
sudo apt-get install -y curl ca-certificates gpg
sudo curl -fsSL https://apt.1q.ro/oneq-archive-keyring.gpg -o /usr/share/keyrings/oneq-archive-keyring.gpg
gpg --show-keys /usr/share/keyrings/oneq-archive-keyring.gpg    # 6A7B DD9E 2F2D 1AF9 DD7D  A6D8 8DEB 9C42 5EBB E9A2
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

Programele nu sunt semnate cu certificate Microsoft sau Apple.

## 2. Releul

### 2.1 Ce îți trebuie

- o mașină accesibilă de clienți, cu un nume DNS (`relay.example.org`);
- HTTPS: fie certificatul dat direct releului (`-tls-cert`, `-tls-key`), fie un proxy TLS în față;
- porturile UDP pentru STUN (`-stun-port N` folosește N, N+1, N+2) dacă vrei conexiuni directe între noduri.

Cu `-tls-cert` releul acceptă numai TLS 1.3 cu X25519MLKEM768.

### 2.2 Secretele

```bash
sudo install -d -m 700 /etc/oneq
sudo sh -c 'umask 077; openssl rand -base64 24 > /etc/oneq/admin.pw'        # parola administratorului de releu (minim 12 caractere)
sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/oneq/federation.key'  # numai pentru federație; același fișier pe toate releele
```

Fișierele trebuie să aibă modul 600.

### 2.3 Linux (Debian 13)

```bash
sudo apt-get install oneqrelay
sudo sh -c 'umask 077; cat > /etc/oneq/relay.env' <<'EOF'
ONEQRELAY_ARGS=-addr :443 -community casa/10.10.0.0/24 -tls-cert /etc/oneq/tls.crt -tls-key /etc/oneq/tls.key -stun-port 3478 -require-pop -admin-password-file /etc/oneq/admin.pw -admin-totp-file /var/lib/oneq/relay/admin.totp
EOF
sudo systemctl enable --now oneqrelay
journalctl -u oneqrelay -f
```

Baza de date și cheia ei sunt în `/var/lib/oneq/relay`. Fă-le copie de siguranță împreună.

### 2.4 Windows

Din PowerShell ca administrator, cu `oneqrelay-windows-amd64.exe` copiat ca `C:\Program Files\oneqrelay\oneqrelay.exe`:

```powershell
$d = "C:\ProgramData\oneqrelay"; New-Item -ItemType Directory -Force $d
icacls $d /inheritance:r /grant "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
notepad $d\admin.pw      # parola, pe o singură linie
& "C:\Program Files\oneqrelay\oneqrelay.exe" -addr :8097 -community casa/10.10.0.0/24 `
    -db $d\registry.db -master-key-file $d\master.key -log-file $d\relay.log `
    -admin-password-file $d\admin.pw -admin-totp-file $d\admin.totp -install-windows-service
Start-Service oneqrelay
```

### 2.5 macOS

```bash
chmod +x oneqrelay-macos-arm64                      # sau -amd64
xattr -d com.apple.quarantine oneqrelay-macos-arm64
./oneqrelay-macos-arm64 -addr :8097 -community casa/10.10.0.0/24 -admin-password-file admin.pw -admin-totp-file admin.totp
```

Pentru pornire automată folosește un LaunchDaemon cu aceiași parametri.

### 2.6 Opțiuni

| Opțiune | Sens |
|---|---|
| `-addr` | adresa de ascultare (implicit `:8088`) |
| `-community nume/subnet` | comunitatea creată la pornire; nu se poate șterge din pagină |
| `-db`, `-master-key-file` | baza de date și cheia cu care sunt criptate valorile sensibile |
| `-origin NUME adrese...` | federație: numele releului, apoi adresele celorlalte relee |
| `-secret-file` | secretul comun al federației |
| `-stun-port` | STUN (0 = oprit) |
| `-require-pop` | refuză nodurile care nu dovedesc că dețin cheia |
| `-admin-password-file`, `-admin-user` | administratorul de releu (user implicit `admin`) |
| `-admin-totp-file` | secretul TOTP al administratorului; se creează dacă lipsește |
| `-admin-approvers comunitate/user,...` | conturi ale căror dispozitive pot confirma un login, fără parolă și cod |
| `-trusted-proxy` | proxy-urile al căror `X-Forwarded-For` este crezut |
| `-download-url` | unde trimite butonul Downloads (gol = fără buton) |

Lista completă: `oneqrelay -help`.

### 2.7 În spatele unui proxy

Pornește releul cu `-addr 127.0.0.1:8081`, fără `-tls-cert`, și adaugă `-trusted-proxy` dacă proxy-ul nu e pe aceeași mașină. Proxy-ul trebuie să transmită WebSocket și antetele `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`.

### 2.8 Federație

Releele federate își copiază registrul unul altuia și releează unul pentru altul. Pe fiecare:

    -origin r1 -secret-file /etc/oneq/federation.key https://r2.example.org https://r3.example.org

Același fișier de secret peste tot și ceasuri sincronizate (diferență sub 5 minute). Numele `-origin` diferă pe fiecare releu.

### 2.9 Releu în spatele unui NAT (acasă, Windows sau macOS)

Un releu fără adresă publică intră în federație doar cu legături pe care le deschide el: pornește-l cu `-origin`, `-secret-file` și adresele releelor publice, ca la 2.8. Pe releele publice nu configurezi nimic.

- primește automat comunitățile, userii, nodurile (nume, IP, MAC, proprietar, exit node), rutele și conturile de administrare, iar modificările făcute pe el se propagă la celelalte;
- releează între nodurile conectate la el și restul federației;
- nu se replică: cine este online și ce raportează un nod despre sine (apar doar pe releul la care e conectat).

Pagina lui `/admin` nu este accesibilă din internet prin NAT. Variante: orice modificare o faci pe un releu public (ajunge la el în câteva secunde), sau rulezi și clientul oneq pe aceeași mașină și deschizi `http://IP-oneq:8097/admin/` din rețeaua oneq.

## 3. Administrare: `/admin`

Deschide `https://relay.example.org/admin/`.

### 3.1 Autentificare

| Cine | Câmpul „community” | Ce vede |
|---|---|---|
| administratorul de releu (`-admin-password-file`) | gol | tot |
| cont fără comunitate, rol `admin` | gol | tot |
| user cu rol `admin` | comunitatea lui | comunitatea lui: useri, noduri, rute |
| user cu rol `user` | comunitatea lui | comunitatea lui, doar în citire |

Pasul 1: user și parolă. Pasul 2: codul din aplicația de autentificare. La prima autentificare apare un cod QR de scanat. **Autentifică-te imediat după instalare**: până atunci, cine știe parola poate vedea QR-ul.

Accesul direct pe o adresă privată, fără HTTPS (de exemplu `http://10.10.0.5:8097/admin/`), nu cere cod administratorului de releu.

Dacă ai dat `-admin-approvers`, butonul **Log in with a oneq client** trimite o cerere pe dispozitivele acelor conturi; o confirmi în aplicația oneq.

### 3.2 Comunități și useri

- **New community**: nume, subnet IPv4 între /16 și /29, MTU, număr maxim de noduri. Numele și subnetul nu se mai schimbă. Ștergerea elimină userii, nodurile și rutele de pe toate releele federate.
- **New user**: numele, parola (minim 8 caractere), rolul, comunitatea, numărul maxim de noduri. Cu rolul `admin` poți alege „none: relay administrator”: contul administrează tot releul (apare în lista **Relay administrators**) și nu poate conecta dispozitive.
- Pe fiecare user: editare, resetare de parolă, **Reset 2FA** (QR nou), dezactivare, ștergere (numai dacă nu mai deține noduri). Schimbarea parolei sau dezactivarea închide sesiunile userului.

**Mai mulți useri deodată** (administratorul de releu sau al comunității): în fila Users, **Add many users**. Alegi prefixul, numărul (cel mult 200), rolul și numărul de noduri; releul face numele (`pc-001`, `pc-002`…) și parolele și le arată o singură dată. **Download CSV**, dă fiecăruia linia lui, apoi șterge fișierul.

### 3.3 Dispozitiv nou cu cod de unică folosință

În tabul **Users** al comunității, butonul cu telefon (**Add a device**) face un cod pentru userul respectiv. Codul merge o singură dată, 24 de ore, doar pe releul care l-a emis, și nu conține parola: userul o tastează.

- **Windows:** descarcă **Windows installer with the code** și instalează-l fără să redenumești fișierul (codul este în nume). La prima pornire aplicația întreabă dacă acceptă setările de la releul respectiv. Merge numai pe un calculator neconfigurat.
- **Android și macOS:** trimite userului adresa paginii de înrolare (`https://releu/enroll#cod`) sau lasă-l să scaneze codul QR. Pagina oferă instalarea clientului și butonul **Open in oneq**; aplicația cere confirmarea releului. Alternativ: copiază linkul și apasă **Paste from clipboard** în oneq.
- **Linux:** `oneqclient enroll oneq://…` afișează setările și comanda de instalare a serviciului.

Releul trebuie să aibă un certificat public (de exemplu Let's Encrypt). Acceptă un cod numai de la administratorul tău: releul din link îți alege rețeaua.

### 3.4 Noduri

- Un dispozitiv care se anunță fără cont apare la **Pending**: alegi userul și numele, apoi îl aprobi.
- **Add node** rezervă un nume și o adresă și descarcă fișierul de setări, criptat cu parola userului.
- La editarea unui nod: nume, proprietar, IP, MAC, **Exit node**, rețelele rutate prin el și trimiterea unei configurații către nodul conectat.
- Butonul de descărcare setează o parolă nouă userului și criptează fișierul cu ea; clientul o cere la **Import**.

## 4. Clienți

Ai nevoie de: adresele releelor, comunitatea, userul, parola. Aplicația are aceleași setări peste tot și poate exporta sau importa un fișier de setări criptat cu parola contului. La prima pornire, fără setări, aplicația oferă importul.

Parola nu se dă niciodată pe linia de comandă: pune-o singură într-un fișier citibil doar de tine și șterge-l după instalare.

Dacă releele au certificat de la o autoritate proprie, adaugă `--cafile ca.crt`.

### 4.1 Windows

```powershell
msiexec /i oneq-client-windows-x64.msi /qn
oneqclient service install --relay https://relay.example.org --community casa --user ana `
    --password-file C:\temp\parola.txt --name pc-ana
oneqclient service status
```

Sau din interfață: pornești **oneq**, completezi setările ori imporți fișierul, apeși **Connect**. Un clic pe pictograma din tray deschide fereastra, clic dreapta deschide meniul. Aplicația pornește în tray la autentificarea în Windows (**Open in the tray at sign-in** în setări) și se deschide singură când un login în `/admin` așteaptă confirmarea. După **Approve** sau **Refuse** fereastra se închide.
Dezinstalare: `oneqclient service uninstall`, apoi din Setări → Aplicații.

### 4.2 macOS (10.15 sau mai nou)

```bash
tar xzf oneq-client-macos-arm64.tar.gz      # sau -x64
cd oneq-macos && ./install.sh               # pictograma din bara de meniu; --user instalează fără drepturi de administrator, fără interfață de rețea
sudo oneqclient service install --relay https://relay.example.org --community casa --user ana --password-file ~/parola.txt
```

Dublu clic pe **oneq** din Applications sau pe pictograma din bara de meniu deschide fereastra; clic dreapta (sau Control-clic) pe pictogramă arată meniul, cu versiunea.

Opțional, `./install-ui.sh` compilează fereastra aplicației (cere Command Line Tools). Dezinstalare: `./uninstall.sh` (`--purge` șterge și setările).

### 4.3 Linux (Debian 13)

```bash
sudo apt-get install oneqclient
(umask 077; read -rsp 'Parola: ' p; echo "$p" > parola.txt)
sudo oneqclient service install --relay https://relay.example.org --community casa --user ana --password-file parola.txt
sudo systemctl enable --now oneqclient
rm parola.txt
```

Nu există fereastră pe Linux; `oneqclient ui` deschide pagina de setări în browser.

### 4.4 Android (ARM64)

Copiază `oneq-client-android-arm64.apk` pe telefon și deschide-l (permite instalarea din surse necunoscute). În aplicație: completezi setările sau **Import**, apoi **Connect** și accepți cererea VPN. APK-ul este semnat cu o cheie de test.

### 4.5 Browser, fără driver de rețea

`oneqclient proxy ...` intră în rețea fără drepturi de administrator și oferă un proxy SOCKS5 local; extensia (`oneq-browser-chromium.zip` sau `oneq-browser-firefox.zip`) trimite prin el numai adresele oneq. Instalare: dezarhivezi și încarci extensia din pagina de extensii a browserului. Detalii: [client/browser/README.md](../client/browser/README.md).

## 5. Nodul Linux (`oneqnode`)

La trecerea de la pachetul `oneqnode-go`, instalează `oneqnode` și pornește din nou fiecare instanță: `sudo systemctl enable --now oneqnode@oneq0` (setările și cheia rămân).

```bash
sudo apt-get install oneqnode
sudo install -d -m 700 /etc/oneq
sudo sh -c 'umask 077; cat > /etc/oneq/oneq0.password'      # parola userului, apoi Ctrl-D
sudo sh -c 'umask 077; cat > /etc/oneq/oneq0.env' <<'EOF'
ONEQNODE_ARGS=-relay-url "https://relay.example.org" -community casa -user ana -password-file /etc/oneq/oneq0.password
EOF
sudo systemctl enable --now oneqnode@oneq0
```

## 6. Rețele rutate și exit node

Un nod Linux poate da celorlalți acces la o rețea din spatele lui (gateway) sau la internet (exit node).

1. Pe nodul gateway: `-manage-nat` în `ONEQNODE_ARGS`, sau scriptul [deploy/oneq-gateway](../deploy/oneq-gateway) (`oneq-gateway start`; pentru exit node `ONEQ_GATEWAY_NET=0.0.0.0/0`).
2. În `/admin`, la editarea nodului: adaugi rețeaua (de exemplu `192.168.1.0/24`) sau bifezi **Exit node**.
3. Pe clienți: **Use routed networks** (`--accept-routes`), respectiv alegi exit node-ul (`--exit-node NUME`).

Până la 4 noduri pot anunța aceeași rețea; clientul folosește unul care răspunde, în ordinea priorității.

## 7. Întreținere și probleme

- **Releu de la o versiune cu `relay-go`:** `sudo apt-get install oneqrelay` mută singur setările în `/etc/oneq/relay.env` și baza în `/var/lib/oneq/relay` (copia veche rămâne cu sufixul `.old`).
- **Actualizare:** Debian `sudo apt-get update && sudo apt-get upgrade`; restul: instalezi pachetul nou peste cel vechi. La relee federate, actualizează-le pe rând.
- **Copie de siguranță:** baza de date și `master.key` ale releului, plus fișierele de secrete.
- **„too many failures”:** prea multe parole greșite; așteaptă.
- **Codul TOTP este refuzat:** verifică ceasul telefonului și al releului.
- **Conexiunile merg prin releu, nu direct:** verifică porturile UDP STUN; `oneqnode -natcheck relay.example.org:3478` arată tipul de NAT.
- **Jurnale:** `journalctl -u oneqrelay`, `journalctl -u oneqclient`; Windows: `client.log` în `C:\ProgramData\oneq`; macOS: `/Library/Application Support/oneq/client.log`.

## Limite

oneq nu are un audit criptografic independent. Topologia este completă (fiecare nod cu fiecare), potrivită pentru zeci de noduri. Vezi [ARCHITECTURE.md](../ARCHITECTURE.md) și [SECURITY.md](../SECURITY.md).
