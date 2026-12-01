# EasyTier Domain Context

## Module layers

`easytier-core` layers dependencies from `foundation` upward through the
portable networking domains. `foundation` contains infrastructure Modules
that have no dependency on a networking domain and may be used by any higher
layer.

## Operation broker

An operation broker owns the lifecycle of asynchronous work submitted by an
external caller to core. It allocates opaque operation IDs, arbitrates
completion, cancellation, and disposal, retains terminal outcomes, and
publishes a batch-drainable completion queue.

The broker does not interpret operation kinds, outcomes, resources, wire
formats, or domain errors. Each domain Module owns those semantics and composes
the broker under the same lock as any state that must change atomically with an
operation transition.

Host capability operations use a separate seam. They turn Host readiness into
Rust task wakeups and do not share the caller-to-core broker state machine.

## Credential grant

A credential grant contains the authorization constraints shared by generated,
imported, managed, and attached-peer credentials: ACL groups, relay permission,
allowed proxy CIDRs, and whether concurrent reuse is allowed. It does not own
credential identity, key material, lifetime, persistence, or runtime ownership.
Each credential intake path normalizes the grant before installing it.

## Peer Relay advertisement

A platform peer may prefer an eligible directly connected credential relay by
omitting covered credential-leaf edges from only its own advertised OSPF
connection row. Its local route calculation still uses the complete physical
adjacency so direct-destination fallback remains available. Other peers'
source-owned rows and versions are never rewritten, cached for promotion, or
otherwise changed by this projection.

Before a graceful Instance stop, the owner publishes a new-version empty
connection row while keeping its physical adjacencies available for route
synchronization. It waits for the current direct route Sessions to acknowledge
that withdrawal up to a bounded deadline, then continues shutdown. Abrupt
process loss cannot publish this withdrawal and retains the normal route
expiry behavior.

Relay eligibility comes from the transport-authenticated credential identity
and grant, not self-reported route metadata. The advertisement Module does not
support changing a credential's relay permission in place; such a permission
change is a credential revocation and new authenticated Session.

## Attached peer

An attached peer is an ordinary `PeerManagerCore` connected to another
`PeerManagerCore` through an authenticated in-process transport. Each
authenticated portal client owns one complete peer manager. The managers are
protocol peers; `attached` describes only the local transport and its trusted
ingress provenance, not a parent/child peer role.

An attached peer owns one complete IPv4 CIDR (for example `10.144.0.5/16`).
Its address and advertised network are independent of the network manager's
own static or DHCP address. A VPN portal derives the attached peer route and
the external client's allowed network from that single CIDR; it does not infer
either value from the portal-hosting instance.

An external portal client uses that same IPv4 address on its native tunnel
interface. The portal validates the source address and forwards IPv4 packets
unchanged between the native tunnel and the attached peer; it does not assign
a second tunnel-only address or perform address translation.

Each manager owns its ACL execution state, route service, RPC endpoint, secure
sessions, packet processing, and lifecycle. Portal code supplies raw packets
and peer configuration but does not build, reload, or coordinate ACL filters.

When the network manager uses Secure Mode, an attached peer authenticates as a
credential peer. Its portal-owned, in-memory credential grant carries ACL
groups and is revoked with the attached runtime; the peer never receives the
network secret or ACL group secrets. A non-Secure-Mode network retains the
legacy admin-attached identity for compatibility. A credential peer cannot host
a portal because it cannot issue credential grants. Each live portal Session
owns a fresh attached-peer identity, while the external client key remains
stable across Sessions; a replacement Session must never reuse the previous
non-reusable credential identity.

## Compact compatibility Host

A compact compatibility Host retains accepted values in the authoritative TOML
model for management readback, while the shared host-aware normalization path
omits capabilities that the compact runtime cannot execute. Omitted settings
are silent no-ops and must not be advertised as live network capabilities.

## Embedded logging

Logging belongs to the WASI runtime, which installs its subscriber at module
startup. The independent logger ABI and process-level `LoggerRpc` control
the same module-wide level, including before any Instance exists. Instance
configuration and lifecycle never initialize or reset logging. The Host owns
the output sink through WASI stdout; output errors do not interrupt Core.

## Web compatibility Host

The Web compatibility Host runs the portable EasyTier guest in JavaScript
runtimes that provide WebAssembly JSPI. Its shared runtime Module owns guest
lifecycle, Host capability operations, data-plane resources, and WebSocket
message handling. Browser and Cloudflare Adapters own only the platform-specific
way that WebSockets are dialed or accepted and the matching guest artifact.

The Browser Adapter is an outbound-only EasyTier instance with a smoltcp TCP
data plane. The Cloudflare Adapter is an inbound-only relay hosted by one named
Durable Object. Their public configuration exposes only capabilities each Host
can execute; guest ABI details and serialized TOML remain internal.

## UDP FEC

The `peers/conn/fec` Module owns optional connection-local erasure recovery
for native UDP. Its Interface is the existing handshake feature and the
`enable_udp_fec` flag; either endpoint can request bidirectional protection
when both support it. KCP and QUIC proxy packets require their respective
`enable_udp_fec_kcp` and `enable_udp_fec_quic` flags. Its I/O Adapter encodes
after the existing send filters and restores before the receive filters.
The Module owns a bounded sliding coding window, batch deadlines, incremental
decoding and delivery deduplication. Independent FEC frames share the byte-8
discriminator position with ordinary peer packets; ordinary packet types
must stay below 64. UDP sessions remain ordinary transports.
The Implementation neither interprets inner traffic nor introduces feedback,
congestion actions or an independent security protocol. See
[the wire and lifecycle contract](docs/udp-fec-design.md).
Performance validation separates erasure recovery from congestion: the
2026-10-29 diagnosis traced TCP variance to pre-rate bursts overflowing a
128-packet queue. Test-side pacing removed queue loss without changing FEC,
but does not establish product pacing policy or replace the failed A/B gate.
Follow-up TUN/UDP accounting found the largest burst already present at TUN;
the sender path spread it out. This does not isolate receiver recovery or
ACK feedback, and does not justify changing the coding or repair trigger.
See the performance evidence and comparison rules in the same design document.

## Flow policy

`foundation/flow_policy` owns the optional `flow_policy` flag for shared relay
nodes. It meters the data-packet bytes received from every foreign network in
one cumulative counter and applies the rule with the highest reached
threshold: throttle to a byte rate (`limit=`), drop (`block`) or drop and
close the carrying connection (`disconnect`). `reset=`
restarts the counter on a fixed window. The counter is held by the peer
context and survives policy edits. With `flow_state_file` (protobuf 50009) the
total and the window start are written to that file at most every ten seconds and
on shutdown, and read back at start; a window that ended while the process was down
starts over. The current total is published as the `flow_policy_bytes` statistic.
Control packets are never metered or dropped, local-network traffic is never
subject to it, and an invalid policy is ignored with a warning (the CLI
rejects it up front). Connections look their limiter up again every five seconds,
so a changed policy reaches existing connections within that time.

## VLESS transport

`tunnel/vless` implements the Xray-compatible VLESS TCP command so EasyTier
packets travel inside an ordinary VLESS stream. The core protocol upgrader owns
the `vless` scheme on top of a plain TCP socket: the client sends the request
and strips the response header lazily on first read (Xray answers together
with the first payload), and the listener authenticates the UUID before
handing the socket to the normal TCP tunnel framing. Listeners take
`vless://0.0.0.0:port?uuid=<uuid>[,<uuid>...]`; clients take
`vless://<uuid>@host:port[?dest=host:port]` or `?uuid=`. `dest` is the VLESS
destination field for setups where an Xray node forwards to the real
listener. Tunnel metadata never contains the UUID. There is no flow/XTLS,
TLS or Reality layer; the EasyTier peer encryption is what protects the
payload, and VLESS only supplies the framing and access control.

## VMess transport

`tunnel/vmess` is the VMess counterpart (Xray-compatible AEAD header, alterId
0, AES-128-GCM body with chunk masking and global padding, TCP command only).
It reuses the VLESS URL forms: listeners take `vmess://0.0.0.0:port?uuid=...`,
clients take `vmess://<uuid>@host:port[?dest=host:port]`. The server checks
every allowed UUID against the auth id so timing does not reveal which one
matched, and accepts a +-120 s clock skew. The legacy MD5-timestamp
authentication, other body ciphers and UDP/mux commands are not implemented.
The module is gated on the `aes-gcm` feature (it needs AES and SHA-3); without
it the scheme is reported as unsupported. Tunnel metadata never contains the
UUID. It interoperates with Xray in both directions (manual `xray_interop`
test).

## TCP port prediction (experimental)

TCP hole punching can reach peers behind a symmetric NAT whose allocation is a
small monotonic step. The TCP STUN probe adds one extra bind from a fresh
source port when the first pass looks symmetric, and classifies the result as
`SymmetricEasyInc` / `SymmetricEasyDec` exactly like the UDP probe. Plain
`Symmetric` stays ineligible as an initiator.

`TcpHolePunchRequest` / `TcpHolePunchResponse` carry the NAT type, a
`port_prediction_window` and (response only) extra mapped addresses in high
field numbers, so peers without the extension just ignore them and fall back to
the single mapped-address exchange. The side that dials a predictable peer
probes `mapped_port +/- 1..window` concurrently from one local port (bounded
concurrency, one quick attempt per predicted port); a predictable listener
additionally dials from up to two more local ports and publishes their
mappings. The Linux/Android hole-punch socket caps SYN retransmits with
`TCP_SYNCNT`. While the TCP probe has no result yet the UDP NAT type is used as
an approximation. Success still depends on the NAT and the peer; it is not a
guarantee.

## Local config directory

`--config-dir` (or an already existing `config.d` under `--state-dir` / the
current directory) makes a folder of per-network `*.toml` files the source of
truth for the networks a process runs. `instance::config_dir` scans it at
startup and every five seconds afterwards: a new file starts its network, an
edited file restarts it, a deleted file stops it. One unreadable file or a
duplicate `instance_id` is skipped with a warning and never blocks the others.
`easytier-state.json` in the same folder records networks that were stopped
through management so a restart does not revive them; it is rewritten only
when its content changes. The default directory is never created implicitly.

## WebSocket disguise

Outbound `ws://` / `wss://` connections can present themselves as ordinary web
traffic. The `sni` flag sets the TLS server name, and `traffic_disguise`
(`speedtest` or `video`) picks a default request path, `Accept`,
`Cache-Control`, `User-Agent` and `Accept-Language`. The connection URL
overrides single parts through the query parameters `sni`, `host`, `path`,
`ua`, `lang` and `traffic_disguise`; those parameters are consumed locally and
never reach the server. With neither flag set the upgrade request is the
stock one, so officially built nodes and reverse proxies keep working. The
flags use protobuf numbers from 50001 on to stay clear of upstream numbering.

## HTTP/3 transport

`http3://` carries EasyTier packets in the body of one streaming POST on a real
QUIC v1 / TLS 1.3 connection with the standard `h3` ALPN (the `h3` and
`h3-quinn` crates), so it is distinct from the custom-crypto `quic://`
transport. It is the same UDP session class as `quic://` and therefore needs
its own port: the default is 11014 and it is never part of the default
listener set (`-l http3://0.0.0.0:11014`). The `sni`, `traffic_disguise` flags
and the `sni=`, `host=`, `path=`, `ua=`, `lang=` URL parameters apply exactly as
for WebSocket. Requests other than the tunnel POST get a plain 404. The
certificate is self-signed and not verified, like `wss://`.

## P2P disguise

The `p2p_disguise_mode` flag (protobuf 50003, default `prefer`) lets two nodes
upgrade a TCP hole punch to a disguised transport. `prefer` asks the peer for
`wss`, `off` does not ask but accepts a peer that asks, `disabled` never uses a
disguised transport and `only` accepts nothing else. The proposal rides on
`TcpHolePunchRequest.transport_scheme` and the answer on
`TcpHolePunchResponse.transport_scheme` (both 50004); an old peer ignores the
field and answers with the plain scheme, so the punch falls back to raw TCP. The
accepted side serves the punched socket as a TLS/WebSocket server (URL
parameter `punch_role=server`) while the initiator connects as a client.

UDP hole punches negotiate the same way through `SelectPunchListenerRequest` and
`SelectPunchListenerResponse` (`transport_scheme`, 50004), with the scheme `http3`.
A disguised punch runs QUIC directly on the punched socket as a `Quic` classified
session, without the EasyTier UDP session handshake; the listening end answers the
QUIC handshake (`punch_role=server`) and the other end dials. The listener of a
punch socket takes plain and native sessions according to the mode. After a
failed native punch `prefer` uses the plain session for that peer for five
minutes; `only` never falls back and, when the peer answers plain (an old peer),
the punch fails and is retried with backoff. `only` also refuses the
plain-session path where both ends are easy-symmetric, and switches UDP hole
punching off on a node without native HTTP/3. Verified by unit tests and
a loopback QUIC session test only, not across a real NAT.

Direct connection ranking prefers `http3` when `default_protocol` is `udp` and `wss`
otherwise. With `close_redundant_conns_when_disguised` (50007, default on) a
direct or hole-punched `wss`/`http3` connection with a measured round trip makes
the peer's plain direct or hole-punched connections redundant and they are closed
by the five-second maintenance pass; manual and listener connections are never
closed this way, and nothing is closed while the mode is `disabled`.

`disable_p2p` is semi-strict on the serving side: a node that sets it refuses the
TCP and UDP hole-punch RPCs of ordinary peers and still serves a peer whose request
carries `connector_need_p2p` (protobuf 50005 on both requests). Existing connections
are never closed because of it.

`NetworkConfig` carries the distribution flags (`sni`, `traffic_disguise`,
`p2p_disguise_mode`, `parallel_connections`, `disable_parallel_connections`,
`close_redundant_conns_when_disguised`, `flow_policy`) as optional fields numbered
from 50001, so they round-trip through the management API and TOML with presence
preserved. The checked-in generated TypeScript and Go bindings are not regenerated.

## Parallel connections

`parallel_connections` (1 to 16, protobuf 50005, default 1) and
`disable_parallel_connections` (50006) let two nodes keep several physical
tunnels to each other. Each end advertises its wish in the handshake `features`
list as `parallel-conns-v1=<n>` (or `off`), so a peer without the feature keeps
one tunnel and the official wire format is untouched. The agreed target is the
average of both wishes rounded half up (1 and 5 give 3); either end disabling it
gives 1. The end that holds the manual connector URL dials the missing tunnels
(at most two at a time, with backoff) until the target is met; a lost tunnel is
dialed again. Business traffic is spread per flow, not per packet: a new flow is
bound to the member with the fewest live flows among those whose latency is
within twice the best plus 20 ms, and an active flow never moves, so packets of
one flow stay ordered and no reorder buffer is needed. Control packets keep using
the stable default connection.

## Web configuration consumers

Central network management and an external Console are alternative consumers
of `ClientManager`. An external webhook selects Console mode; otherwise the
central service registers devices through an in-process webhook handler and
publishes each device's complete compiled configuration through the existing
Full reconcile API. `ClientManager` owns persistence, offline replay, and
runtime reconciliation without knowing central network business state.

The central service owns network intent, device registration and bans, and
Gateway runtimes. Central HTTP mutations and direct public configuration writes
share its mutation lock so ownership checks cannot race with enrollment.
Internal Console APIs retain their upstream behavior and central routes and
publication workers are disabled in Console mode.

Device deletion uses the upstream disconnect semantics: an already in-flight
validation may register the device again. A persisted ban rejects subsequent
validations. Deletion does not introduce device generations or session fences.
