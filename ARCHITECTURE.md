# oneq architecture

Educational project, **with no independent cryptographic audit**.

oneq is an **L2** mesh VPN (virtual Ethernet): nodes connect to each other directly (UDP, with hole punching) or, where that is not possible, through a relay. The relay servers (`oneqrelay`, written in Go) keep the community registry (accounts, nodes, addresses) and federate with each other, but **do not see the traffic**: only the control plane.

```
   oneqrelay x <== federation (PQ-TLS) ==> oneqrelay y <==> oneqrelay z
      ^   login, members, relay (wss)        ^
   oneqnode A <--- end-to-end UDP session (PQ) ---> oneqnode B
```

## Post-quantum cryptography

- Every session between two nodes performs a **hybrid X25519 + ML-KEM-768 key exchange** (wire protocol `tunmesh-pq/v2`: INIT/RESP/DATA, rekey every 120 s, anti-replay window, keepalive). If either primitive is ever broken, the session stays protected by the other one.
- The client API, the relaying and the federation between relays run over **TLS 1.3 restricted to X25519MLKEM768** (the certificate itself stays classical: only the key exchange of the TLS session is post-quantum).
- **The password is not an encryption key**: it only opens access to the registry and the relay, not to traffic. Each node has its own static key (X25519 + ML-KEM); `node_id = SHA-256(public key)`, checked by every node for every registry entry: a compromised relay can *add* members, but cannot replace the key of an existing node.

## LAN routing (gateway)

An administrator marks a member as the **gateway** for a private network (`192.168.x.0/24`), from the administration page or the API. The client (`--accept-routes`, off by default) accepts only private networks (RFC 1918 / 100.64.0.0/10) outside the mesh and installs them on the TUN interface; a packet for such a network goes to the gateway's MAC (longest prefix match), unchanged. The gateway itself must have `ip_forward` + NAT for its network (`deploy/oneq-gateway start`, for any node implementation), otherwise the LAN hosts do not know how to answer back into the mesh.

## Exit node routing (the whole internet)

A node marked as an **exit node** can carry all of a client's internet traffic (`--exit-node NAME`): the client splits the default route into two more specific ones (`0.0.0.0/1` + `128.0.0.0/1`) without deleting the real route, and the relay address gets a `/32` exception through the original gateway, so that control traffic does not enter the tunnel too. The exit node needs the same `ip_forward` + MASQUERADE pair as a LAN gateway, this time towards its own internet interface (`ONEQ_GATEWAY_NET=0.0.0.0/0 deploy/oneq-gateway start`); without it the traffic reaches the node (first hop) but goes no further.

## Redundancy and gateway selection

The same network (or the exit node role) can be given **to up to 4 nodes**, with priorities. For each flow (source/destination address and port, by rendezvous hashing, HRW) the client picks a gateway among those with the lowest priority value **that answer** (session established + a packet received recently); it moves to the next priority only when none on the current one answers any more, and does not move an established flow just because a better gateway has reappeared. The mechanism is the same for LAN routes and for the exit node.

## Trust model and known limits

- The relay is trusted only for *membership* (who joins the community, which address they get), never for confidentiality.
- The data plane keeps working if all relays go down; only new members need them to join.
- Full topology (n² sessions): designed for tens of nodes, not thousands.
- A gateway or exit node without `ip_forward`+NAT configured on its host stays "alive" in the mesh but does not forward traffic: there is no automatic check for this.

Details: `NAT.md` (hole punching, STUN, PCP/NAT-PMP/UPnP), `POP.md` (proof of possession of the node key), `client/README.md` (client options).
