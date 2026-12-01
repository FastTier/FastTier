<p align="center"><img src="assets/fasttier-logo.svg" width="112" alt="FastTier"></p>

<h1 align="center">FastTier</h1>

<p align="center"><b>让一切设备，更快互联。</b><br>基于 Rust 的安全、去中心化组网 VPN，无需公网 IP。</p>

<p align="center">
  <a href="https://github.com/FastTier/FastTier/releases"><img src="https://img.shields.io/github/v/tag/FastTier/FastTier" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-LGPL--3.0-blue" alt="license"></a>
  <a href="https://github.com/FastTier/FastTier/commits/main"><img src="https://img.shields.io/github/last-commit/FastTier/FastTier" alt="last commit"></a>
  <a href="https://github.com/FastTier/FastTier/issues"><img src="https://img.shields.io/github/issues/FastTier/FastTier" alt="issues"></a>
</p>

<p align="center"><a href="README_CN.md">简体中文</a> | <a href="README.md">English</a></p>

<p align="center"><img src="assets/screenshot-status-cn.png" width="760" alt="FastTier 网络状态"></p>

FastTier 把你的设备连成一个私有网络。节点之间自动发现、穿透 NAT 并直接通信（P2P）；无法直连时自动回退到中继。支持 Windows、macOS、Linux、FreeBSD 和 Android，基于开源项目 [EasyTier](https://github.com/EasyTier/EasyTier) 构建。

## 特性

| | |
| --- | --- |
| **去中心化** | 节点平等且独立，无需中心服务器。 |
| **优先 P2P** | 支持 UDP 与 IPv6 穿透，可在 NAT4-NAT4 网络中工作，必要时才走中继。 |
| **快** | 全链路零拷贝，支持 TCP / UDP / WSS / WireGuard，按延迟自动选路。 |
| **抗丢包** | KCP / QUIC 代理让高丢包环境下的延迟和带宽依然可用。 |
| **安全** | 节点间使用 AES-GCM 或 WireGuard 加密。 |
| **易管理** | 桌面与移动应用、网页控制台、命令行，各端状态视图一致。 |
| **子网代理** | 节点可以共享所在局域网，供其他节点访问。 |
| **单文件** | 静态链接的可执行文件，无需安装运行时。 |

## 界面

桌面与移动应用、网页控制台使用同一套设计：顶部是连接状态和虚拟 IP，其次是关键指标，然后依次是实时流量、节点详情和对等节点列表。

<p align="center">
  <img src="assets/screenshot-status-dark.png" width="470" alt="深色模式">
  <img src="assets/screenshot-status-mobile.png" width="235" alt="手机布局">
</p>

<p align="center">
  <img src="assets/screenshot-login.png" width="360" alt="网页控制台登录">
  <img src="assets/screenshot-console.png" width="360" alt="网页控制台仪表盘">
</p>

- **状态一目了然**：连接状态、虚拟 IPv4（一键复制）、节点数、平均延迟和总流量。
- **对等节点列表**：区分直连（P2P）与中继，延迟用颜色标示，并显示丢包、各节点流量和 NAT 类型。手机上每个节点显示为一张卡片。
- **网页控制台**：在浏览器里集中管理设备和网络。
- **浅色 / 深色主题**，中英文界面。

## 安装

从 [Releases](https://github.com/FastTier/FastTier/releases) 下载构建产物，或从源码构建。

### 从源码构建

环境要求：Rust 1.95（已在 `rust-toolchain.toml` 固定）、Protoc；构建网页控制台和应用还需要 Node.js 与 pnpm 9+。

```bash
# 命令行工具：easytier-core、easytier-cli 和 Web 服务端
cargo build --release

# 网页控制台与共享 UI
pnpm -r install
pnpm -r build

# 桌面 / 移动应用
cd easytier-gui
pnpm tauri build
```

安装包输出到 `easytier-gui/src-tauri/target/release/bundle/`。交叉编译、Android 与各平台说明见 [CONTRIBUTING_zh.md](CONTRIBUTING_zh.md)。

> 可执行文件仍沿用原名 `easytier-core` 和 `easytier-cli`，已有脚本、系统服务和协议集成无需改动。

## 快速开始

### 通过共享节点组网

没有公网 IP 时，让每台设备连接到一个可达的共享节点。节点会先尝试 NAT 穿透，失败后才经共享节点中继。所有设备必须使用相同的 `--network-name` 和 `--network-secret`，请取一个不易重复的值。

在节点 A 和节点 B 上分别运行：

```bash
# 以管理员权限运行
sudo easytier-core -d --network-name abc --network-secret abc -p tcp://<共享节点IP>:11010
```

查看网络状态：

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

如果 ping 不通，多半是防火墙阻止了入站流量，请关闭防火墙或添加放行规则。想提高可用性，可以用多个 `-p` 同时连接多个共享节点。

### 去中心化组网

没有服务端和客户端之分。设备只要能连到网络中的任意一个节点，就能加入网络。

```bash
# 节点 A：启动第一个节点
sudo easytier-core -i 10.144.144.1

# 节点 B：通过节点 A 的公网地址加入
sudo easytier-core -i 10.144.144.2 -p udp://<节点A公网IP>:11010

# 验证
ping 10.144.144.2
easytier-cli peer     # 已连接的对等节点
easytier-cli route    # 路由表
easytier-cli node     # 本机节点信息
```

节点默认监听 TCP 11010、UDP 11010、WebSocket 11011、WebSocket SSL 11012 和 WireGuard 11013。更多节点可以用 `-p` 连接任意已有节点加入。

## 高级功能

### 子网代理

节点 B 共享它可以访问的子网 `10.1.1.0/24`：

```mermaid
flowchart LR

subgraph 节点 A 公网 IP 22.1.1.1
nodea[FastTier<br/>10.144.144.1]
end

subgraph 节点 B
nodeb[FastTier<br/>10.144.144.2]
end

id1[[10.1.1.0/24]]

nodea <--> nodeb <-.-> id1
```

```bash
sudo easytier-core -i 10.144.144.2 -n 10.1.1.0/24
```

代理子网会同步到每个节点，并自动配置路由。用 `easytier-cli route` 确认，`proxy_cidrs` 列显示被代理的子网。

![路由信息](assets/image-3.png)

```bash
ping 10.1.1.2
```

### WireGuard 门户

节点可以充当 WireGuard 服务器，让任何装有 WireGuard 客户端的设备（包括 iOS 和 Android）加入网络：

```mermaid
flowchart LR

ios[[iPhone<br/>已安装 WireGuard]]

subgraph 节点 A 公网 IP 22.1.1.1
nodea[FastTier<br/>10.144.144.1]
end

subgraph 节点 B
nodeb[FastTier<br/>10.144.144.2]
end

id1[[10.1.1.0/24]]

ios <-.-> nodea <--> nodeb <-.-> id1
```

```bash
# 将一个 WireGuard 客户端注册为虚拟 peer 10.144.144.3
sudo easytier-core -i 10.144.144.1 \
  --network-secret portal-secret \
  --vpn-portal wg://0.0.0.0:11013 \
  --vpn-portal-private-key "$(wg genkey)" \
  --vpn-portal-client phone=10.144.144.3

# 输出客户端配置
easytier-cli vpn-portal
```

如果输出配置中的 `Peer.Endpoint` 是通配地址，把它替换为节点的公网 IP 或域名后导入。`Interface.Address` 只是客户端本地地址，可以改成任意 IPv4 地址，FastTier 会把它转换成已注册的虚拟 peer 地址。

### 自建共享节点

共享节点就是一个普通节点，供其他网络用来相互发现，无需指定虚拟 IPv4：

```bash
sudo easytier-core --network-name mysharednode --network-secret mysharednode
```

## 相关项目

- [EasyTier](https://github.com/EasyTier/EasyTier)：FastTier 所基于的上游项目。
- [ZeroTier](https://www.zerotier.com/)：用于连接设备的全球虚拟网络。
- [Tailscale](https://tailscale.com/)：旨在简化网络配置的 VPN 方案。

## 许可证

基于 [LGPL-3.0](LICENSE) 发布。

## 使用规范

请仅将 FastTier 用于合法用途，并遵守适用的法律法规。使用者有责任确保其已获授权连接和管理相关网络与设备。
