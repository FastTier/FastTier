<p align="center"><img src="assets/fasttier-logo.svg" width="112" alt="FastTier"></p>

<h1 align="center">FastTier</h1>

<p align="center"><b>Connect everything, faster.</b><br>A secure, decentralized mesh VPN written in Rust. No public IP required.</p>

<p align="center">
  <a href="https://github.com/FastTier/FastTier/releases"><img src="https://img.shields.io/github/v/tag/FastTier/FastTier" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-LGPL--3.0-blue" alt="license"></a>
  <a href="https://github.com/FastTier/FastTier/commits/main"><img src="https://img.shields.io/github/last-commit/FastTier/FastTier" alt="last commit"></a>
  <a href="https://github.com/FastTier/FastTier/issues"><img src="https://img.shields.io/github/issues/FastTier/FastTier" alt="issues"></a>
</p>

<p align="center"><a href="README_CN.md">简体中文</a> | <a href="README.md">English</a></p>

<p align="center"><img src="assets/screenshot-status.png" width="760" alt="FastTier network status"></p>

FastTier links your devices into one private network. Nodes find each other, punch through NAT and talk directly (P2P). When a direct path is impossible, traffic falls back to a relay automatically. It runs on Windows, macOS, Linux, FreeBSD and Android, and is built on the open-source [EasyTier](https://github.com/EasyTier/EasyTier) project.

## Highlights

| | |
| --- | --- |
| **Decentralized** | Every node is equal. No central server is required. |
| **P2P first** | UDP and IPv6 NAT traversal, including NAT4-NAT4. Relay only when needed. |
| **Fast** | Zero-copy data path, TCP / UDP / WSS / WireGuard transports, latency-based routing. |
| **Lossy-link friendly** | KCP / QUIC proxy keeps latency and throughput usable under heavy packet loss. |
| **Secure** | AES-GCM or WireGuard encryption between nodes. |
| **Easy to manage** | Desktop and mobile app, web console and CLI, with the same status view everywhere. |
| **Subnet proxy** | A node can share its LAN so other nodes can reach it. |
| **Single binary** | Statically linked executables. No runtime to install. |

## Interface

The desktop / mobile app and the web console share one design: connection state and virtual IP at the top, key numbers next, then live traffic, node details and the peer list.

<p align="center">
  <img src="assets/screenshot-status-dark.png" width="470" alt="Dark mode">
  <img src="assets/screenshot-status-mobile.png" width="235" alt="Mobile layout">
</p>

<p align="center">
  <img src="assets/screenshot-login.png" width="360" alt="Web console sign in">
  <img src="assets/screenshot-console.png" width="360" alt="Web console dashboard">
</p>

- **Status at a glance**: connection state, virtual IPv4 (one-click copy), node count, average latency and total traffic.
- **Peer list**: direct (P2P) or relayed, color-coded latency, loss, per-peer traffic and NAT type. On phones each peer becomes a card.
- **Web console**: manage devices and networks centrally from a browser.
- **Light and dark themes**, English and Chinese.

## Installation

Download a build from the [Releases](https://github.com/FastTier/FastTier/releases) page, or build from source.

### Build from source

Requirements: Rust 1.95 (pinned in `rust-toolchain.toml`), Protoc, and Node.js with pnpm 9+ for the web console and app.

```bash
# Command line tools: easytier-core, easytier-cli and the web server
cargo build --release

# Web console and shared UI
pnpm -r install
pnpm -r build

# Desktop / mobile app
cd easytier-gui
pnpm tauri build
```

Installers are written to `easytier-gui/src-tauri/target/release/bundle/`. See [CONTRIBUTING.md](CONTRIBUTING.md) for cross-compiling, Android and platform notes.

> The executables keep their original names, `easytier-core` and `easytier-cli`, so existing scripts, services and protocol integrations keep working.

## Quick start

### Network through shared nodes

With no public IP, point every device at a reachable shared node. Nodes try NAT traversal first and relay through the shared node only if that fails. All devices must use the same `--network-name` and `--network-secret`, so pick something unique.

Run on node A and node B:

```bash
# Run with administrator privileges
sudo easytier-core -d --network-name abc --network-secret abc -p tcp://<SharedNodeIP>:11010
```

Check the network:

```text
| ipv4         | hostname       | cost  | lat_ms | loss_rate | rx_bytes | tx_bytes | tunnel_proto | nat_type | id         | version         |
| ------------ | -------------- | ----- | ------ | --------- | -------- | -------- | ------------ | -------- | ---------- | --------------- |
| 10.126.126.1 | abc-1          | Local | *      | *         | *        | *        | udp          | FullCone | 439804259  | 2.6.2-70e69a38~ |
| 10.126.126.2 | abc-2          | p2p   | 3.452  | 0         | 17.33 kB | 20.42 kB | udp          | FullCone | 390879727  | 2.6.2-70e69a38~ |
|              | PublicServer_a | p2p   | 27.796 | 0.000     | 50.01 kB | 67.46 kB | tcp          | Unknown  | 3771642457 | 2.6.2-70e69a38~ |
```

```bash
easytier-cli peer
ping 10.126.126.2
```

If ping fails, a firewall is probably blocking inbound traffic. Turn it off or add an allow rule. For better availability, pass several `-p` options to connect to multiple shared nodes.

### Decentralized network

There is no server or client. A device joins by reaching any node already in the network.

```bash
# Node A: start the first node
sudo easytier-core -i 10.144.144.1

# Node B: join through node A's public address
sudo easytier-core -i 10.144.144.2 -p udp://<NodeA_PublicIP>:11010

# Verify
ping 10.144.144.2
easytier-cli peer     # connected peers
easytier-cli route    # routing table
easytier-cli node     # local node info
```

A node listens on TCP 11010, UDP 11010, WebSocket 11011, WebSocket SSL 11012 and WireGuard 11013 by default. Any further node can join through any existing one with `-p`.

## Advanced

### Subnet proxy

Node B shares the subnet `10.1.1.0/24` it can reach:

```mermaid
flowchart LR

subgraph Node A Public IP 22.1.1.1
nodea[FastTier<br/>10.144.144.1]
end

subgraph Node B
nodeb[FastTier<br/>10.144.144.2]
end

id1[[10.1.1.0/24]]

nodea <--> nodeb <-.-> id1
```

```bash
sudo easytier-core -i 10.144.144.2 -n 10.1.1.0/24
```

The proxied subnet is synchronized to every node and routes are configured automatically. Confirm with `easytier-cli route`; the `proxy_cidrs` column lists the proxied subnets.

![Routing Information](assets/image-3.png)

```bash
ping 10.1.1.2
```

### WireGuard portal

A node can act as a WireGuard server so any device with a WireGuard client, including iOS and Android, can join:

```mermaid
flowchart LR

ios[[iPhone<br/>WireGuard Installed]]

subgraph Node A Public IP 22.1.1.1
nodea[FastTier<br/>10.144.144.1]
end

subgraph Node B
nodeb[FastTier<br/>10.144.144.2]
end

id1[[10.1.1.0/24]]

ios <-.-> nodea <--> nodeb <-.-> id1
```

```bash
# Register one WireGuard client as virtual peer 10.144.144.3
sudo easytier-core -i 10.144.144.1 \
  --network-secret portal-secret \
  --vpn-portal wg://0.0.0.0:11013 \
  --vpn-portal-private-key "$(wg genkey)" \
  --vpn-portal-client phone=10.144.144.3

# Print the client configuration
easytier-cli vpn-portal
```

In the printed configuration, replace a wildcard `Peer.Endpoint` with your node's public IP or domain, then import it. `Interface.Address` is local to that client and can be any IPv4 address; FastTier translates it to the registered virtual-peer address.

### Self-hosted shared node

A shared node is an ordinary node that other networks use to discover each other. No virtual IPv4 is needed:

```bash
sudo easytier-core --network-name mysharednode --network-secret mysharednode
```

## Related projects

- [EasyTier](https://github.com/EasyTier/EasyTier): the upstream project FastTier is built on.
- [ZeroTier](https://www.zerotier.com/): a global virtual network for connecting devices.
- [Tailscale](https://tailscale.com/): a VPN built to simplify network configuration.

## License

Released under the [LGPL-3.0](LICENSE).

## Responsible use

Use FastTier only for lawful purposes and in compliance with applicable laws and regulations. You are responsible for ensuring that you are authorized to connect to and administer the networks and devices involved.
