# oneq: plan de maturizare ("de luat în calcul")

Stare la 2026-10-25: proiect educațional, protocol propriu `tunmesh-pq/v2` (X25519 + ML-KEM-768), neauditat. Funcționează pe gazde reale (7 noduri, gateway-uri redundante,
TCP de pe telefon pe LTE), dar nu are încă dovezile de încredere cerute unui VPN. Ordinea contează: încrederea (fazele 1–2) vine înaintea funcțiilor (fazele 4–5).
Estimările de timp sunt orientative.

## Faza 1. Încredere criptografică (blocant, 3–6 luni)
1. **Specificație înghețată și versionată.** `specifications.html` cu vectori de test publici (handshake, rekey, anti-replay); `spec_check.py` rulat în CI. Ambele fișiere au fost șterse pe 2026-11-02: specificația trebuie refăcută de la zero, iar protocolul e descris deocamdată doar în `ARCHITECTURE.md`.
2. **Verificare formală a handshake-ului** (Tamarin sau ProVerif): autentificare mutuală, forward secrecy, rezistență la downgrade și la KCI, siguranța hibridului
   (protocolul rămâne sigur dacă X25519 sau ML-KEM e spart separat).
3. **Fuzzing continuu** pe parserele de fir (`wire.rs`) cu cargo-fuzz/AFL; `cargo audit` și `cargo deny` în CI.
4. **Audit extern** al protocolului și al implementării Rust. Până atunci, README spune explicit „neauditat”.
5. **Primitive din biblioteci verificate** acolo unde se poate, ca să rămână de auditat doar lipiciul dintre ele.

## Faza 2. Robustețe în teren (2–3 luni, paralel cu faza 1)
1. **Matrice de rețele reale:** NAT simetric, CGNAT, IPv6-only, portal captiv, UDP blocat (fallback relay prin TCP/443).
2. **Cazul Mac:** de explicat de ce INIT-ul direct al Mac-ului nu ajunge la noduri (PC-ul ajunge). Defect deschis; neclar dacă era specific implementării Python (eliminată) sau se manifestă și cu nodul Go.
3. **Teste de haos în CI** cu `netem` pe un runner Linux real: pierdere, jitter, repornire relay/noduri, schimbare de IP (Wi-Fi ↔ LTE).
4. **Failover sub 10 s:** sondă activă la 1–2 s; indicator al gateway-ului activ în `status` (acum nu există).
5. **CI la fiecare commit:** teste Rust și Go, build pe toate platformele. Acum nu a rulat niciodată.

## Faza 3. Performanță măsurată (1 lună)
1. Benchmark `iperf3` față de WireGuard pe aceleași gazde: viteză, CPU, latență, MTU.
2. Consum de baterie pe Android și macOS.
3. Scalare la 50 / 200 / 1000 de noduri (topologie completă crește pătratic): unde se rupe.
4. Decizie luată (independent de măsurători): nodul Python a fost eliminat din depozit; nodul Go e acum singura implementare de nod de partea serverului, alături de clientul Rust.

## Faza 4. Funcții de administrare (3–4 luni)
1. **ACL-uri** între noduri și rețele, pe grupuri/etichete (acum toți văd toți).
2. **Autentificare reală:** OIDC/SSO, cheie per nod cu expirare, revocare imediată (în loc de parola comună a contului).
3. **Jurnal de audit** și metrici (Prometheus) pentru relay și noduri.
4. **DNS în rețeaua oneq** (nume în loc de IP-uri).
5. **Exit node** (tot traficul prin gateway), nu doar rute declarate.

## Faza 5. Livrare și operare (2 luni)
1. **Instalatoare semnate:** Authenticode (MSI), Developer ID + notarizare (macOS), magazin Android (Play/F-Droid), depozit apt semnat.
2. **Actualizări automate** cu verificare de semnătură.
3. **Build reproductibil** și SBOM.
4. **Politică de securitate:** contact în `SECURITY.md` (acum necompletat), proces de raportare, ciclu de patch-uri.
5. **Documentație de operare:** instalare relay, backup/restaurare registru, rotire chei, procedură de incident.

## Faza 6. Comunitate (continuu)
- Licență clară, `CONTRIBUTING`, roadmap public, semver după 0.1.
- Comparație onestă cu WireGuard și Tailscale în README.
- Nișă credibilă: „rețea L2 cu criptografie post-cuantică nativă, auto-găzduit, pentru rețele mici”.

## Criterii „gata”
- Audit extern publicat, fără probleme critice deschise.
- Dovadă formală a handshake-ului și fuzzing continuu fără crash-uri.
- Cel puțin 3 deployment-uri reale pe rețele diferite, 3 luni fără intervenție.
- Performanță de cel puțin ~70–80% din WireGuard.

## Primii pași
1. Comit corecția de rekey (`engine.rs`) și `tcpget`, reconstruiesc `build/`.
2. CI + fuzzing + `cargo audit` (câteva zile, fără costuri).
3. Matricea de NAT și cazul Mac.
4. Verificarea formală.
5. Auditul extern, abia după ce 1–4 sunt gata.
