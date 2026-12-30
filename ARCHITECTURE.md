# Arhitectura oneq

Proiect educațional, **fără audit criptografic independent**.

oneq e o rețea mesh VPN **L2** (Ethernet virtual): nodurile se conectează direct între ele (UDP, cu hole punching) sau, dacă nu se poate, prin relay. Serverele de releu (`oneqrelay`; în producție **server-go**, scris în Go — releele mai vechi din Python rămân doar ca referință) țin registrul comunității (conturi, noduri, adrese) și se federează între ele, dar **nu văd traficul**: doar planul de control.

```
   oneqrelay x <== federație (PQ-TLS) ==> oneqrelay y <==> oneqrelay z
      ^   login, membri, relay (wss)        ^
   oneqnode A <--- sesiune UDP end-to-end (PQ) ---> oneqnode B
```

## Criptografie post-cuantică

- Fiecare sesiune între două noduri face un **schimb de chei hibrid X25519 + ML-KEM-768** (protocolul de fir `tunmesh-pq/v2`: INIT/RESP/DATA, rekey la 120 s, fereastră anti-replay, keepalive). Dacă oricare dintre cele două primitive e spartă vreodată, sesiunea rămâne protejată de cealaltă.
- API-ul clienților, relay-ul și federația dintre relay-uri rulează pe **TLS 1.3 restricționat la X25519MLKEM768** (certificatul în sine rămâne clasic — doar schimbul de chei al sesiunii TLS e post-cuantic).
- **Parola nu e cheie de criptare**: deschide doar accesul la registru/relay, nu la trafic. Fiecare nod are o cheie statică proprie (X25519 + ML-KEM); `node_id = SHA-256(cheie publică)`, verificat de fiecare nod la fiecare intrare din registru — un relay compromis poate *adăuga* membri, dar nu poate înlocui cheia unui nod existent.

## Rutare LAN (gateway)

Un administrator marchează un membru ca **gateway** pentru o rețea privată (`192.168.x.0/24`), din pagina de administrare sau API. Clientul (`--accept-routes`, implicit oprit) acceptă doar rețele private (RFC 1918 / 100.64.0.0/10) din afara mesh-ului și le instalează pe interfața TUN; un pachet către acea rețea merge la MAC-ul gatewayului (longest-prefix-match), neschimbat — gatewayul însuși trebuie să aibă `ip_forward` + NAT pentru rețeaua lui (`deploy/oneq-gateway start`, orice implementare de nod), altfel gazdele din LAN nu știu să răspundă înapoi spre mesh.

## Rutare exit-node (tot internetul)

Un nod marcat **exit node** poate prelua tot traficul de internet al unui client (`--exit-node NUME`): clientul împarte ruta implicită în două, mai specifice (`0.0.0.0/1` + `128.0.0.0/1`), fără să șteargă ruta reală — iar adresa relay-ului primește o excepție `/32` prin gatewayul original, ca traficul de control să nu intre și el în tunel. Nodul de ieșire are nevoie de aceeași pereche `ip_forward` + MASQUERADE ca un gateway LAN, de data asta spre propria interfață de internet (`ONEQ_GATEWAY_NET=0.0.0.0/0 deploy/oneq-gateway start`); fără ea traficul ajunge la el (primul hop) dar nu merge mai departe.

## Redundanță și alegerea gatewayului

Aceeași rețea (sau rolul de exit node) poate fi dat **la până la 4 noduri**, cu prioritate. Clientul alege, pentru fiecare flux (adresă+port sursă/destinație, prin hashing rendezvous — HRW), un gateway dintre cele de prioritate minimă **care răspund** (sesiune stabilită + pachet primit recent); trece la prioritatea următoare doar când niciunul de pe cea curentă nu mai răspunde, și nu mută un flux deja stabil doar pentru că a reapărut un gateway mai bun. Mecanismul e identic pentru rutele LAN și pentru exit node.

## Model de încredere și limite cunoscute

- Relay-ul e de încredere doar pentru *apartenență* (cine intră în comunitate, ce adresă primește), niciodată pentru confidențialitate.
- Planul de date continuă dacă toate relay-urile cad; doar intrarea de noi membri are nevoie de ele.
- Topologie completă (n² sesiuni): gândit pentru zeci de noduri, nu mii.
- Un gateway/exit-node fără `ip_forward`+NAT configurat pe gazdă rămâne "viu" în mesh dar nu duce traficul mai departe — nu există încă o verificare automată a asta.

Detalii: `NAT.md` (hole punching, STUN, PCP/NAT-PMP/UPnP), `POP.md` (dovada de posesie a cheii nodului), `client/README.md` (opțiunile clientului), `CHANGELOG.md`.
