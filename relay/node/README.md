# oneqnode

The oneq node for servers and gateways: the `tunmesh-pq/v2` protocol (X25519 + ML-KEM-768, ChaCha20-Poly1305) on a TAP interface. Installing the Debian package: [docs/manual.md](../../docs/manual.md#5-the-linux-node-oneqnode).

## Modes

**Through a relay** (the normal network): the node authenticates, receives its address and the community members, and talks to all of them.

    sudo ./oneqnode -relay-url "https://r1.example.org https://r2.example.org" -community casa -user ana -password-file password.txt

**Direct**, two nodes with no relay:

    ./oneqnode -key-file a.key -genkey-only      # same for b; give each one the other's .pub file
    sudo ./oneqnode -key-file a.key -listen :51820 -tun-ip 10.77.0.1/24 -peer-pub-file b.key.pub
    sudo ./oneqnode -key-file b.key -listen :51821 -tun-ip 10.77.0.2/24 -peer-pub-file a.key.pub -peer HOST_A:51820 -initiate

## Options

| Option | Meaning |
|---|---|
| `-ifname` | the interface (default `oneq0`) |
| `-key-file` | the node identity; created on first start |
| `-name`, `-device-name`, `-serial` | how the node is shown |
| `-relay-cafile` | the certificate authority of the relay |
| `-peer-node-id` | connect to one member only |
| `-exit-capable`, `-routable-net` | what the node announces it can do; enabled from `/admin` |
| `-manage-nat` | configure iptables for the gateway / exit node role |
| `-egress`, `-egress-port`, `-egress-probe-url` | exit node with several outlets, chosen by the members |
| `-natcheck HOST:PORT` | show the NAT type and exit |

Full list: `oneqnode -help`.

## How it works

- The network is virtual Ethernet: the node switches frames by destination MAC; broadcast and multicast reach everyone. A member can send only with its own MAC and IP.
- On Linux it uses a TAP interface. On Windows and macOS it uses a TUN (Wintun / utun) and adds the Ethernet headers itself.
- An initiated session is confirmed at once with an empty packet and renewed periodically.

## Limits

- On Windows and macOS it does no gateway routes and no direct mode; use `oneqclient`.
- IPv4 only inside the network.
- No PCP / NAT-PMP / UPnP (`oneqclient` has them); see [NAT.md](../../NAT.md).

## Build and test

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o oneqnode .
    go test ./...

A `ping` to an address configured on the same machine does not go through the tunnel: test between two machines or two network namespaces. The version is in `version.go`.
