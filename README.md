# oneq

A mesh VPN network (virtual Ethernet) with post-quantum key exchange (X25519 + ML-KEM-768). Nodes connect to each other directly or, where that is not possible,
through a relay; relays cannot read the traffic. Educational project, **with no independent cryptographic audit**.

**[Installation and setup manual](docs/manual.md)** · [Downloads](https://apt.1q.ro/download/)

| Directory | Contents |
|---|---|
| `relay/` | the `oneqrelay` relay and the `/admin` page ([README](relay/README.md)) |
| `relay/node/` | the `oneqnode` Linux node ([README](relay/node/README.md)) |
| `client/` | the `oneqclient` client (Rust), the Flutter app, the browser extension ([README](client/README.md)) |
| `packaging/` | the Debian packages and the downloads directory |
| `build/` | where the built packages are collected ([README](build/README.md)) |
| `deploy/` | gateway / exit node and TLS certificates |

Technical documentation: [ARCHITECTURE.md](ARCHITECTURE.md), [NAT.md](NAT.md), [POP.md](POP.md), [SECURITY.md](SECURITY.md). Licence: [Apache-2.0](LICENSE).
