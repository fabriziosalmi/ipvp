# IPVP v0.7.1

[![CI](https://github.com/fabriziosalmi/ipvp/actions/workflows/ci.yml/badge.svg)](https://github.com/fabriziosalmi/ipvp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fabriziosalmi/ipvp)](https://github.com/fabriziosalmi/ipvp/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)

Decentralized dual-stack (IPv4/IPv6 + explicit per-service port) naming and transport protocol with offline-shared AES-256-GCM network admission, multi-hop Ed25519 delegation, parent-signed zone revocation, 256-bucket Kademlia routing, and mandatory TLS 1.3 / native QUIC public-key pinning.

`Go 1.26` · `Ed25519` · `AES-256-GCM` · `TLS 1.3` · `QUIC (alpn=ipvp/1)` · `62 tests (-race)` · `83.8% coverage` · `40 Go files (<= 493 LoC)`

## Table of Contents

1. [Overview & Architecture](#overview--architecture)
2. [Design Invariants & Comparison](#design-invariants--comparison)
3. [Real-World Use Cases](#real-world-use-cases)
4. [Quick Start](#quick-start)
5. [Binary Wire Format & Envelopes](#binary-wire-format--envelopes)
6. [Resolution & Delegation Flow](#resolution--delegation-flow)
7. [CLI Reference (28 Subcommands)](#cli-reference-28-subcommands)
8. [Preferred Port Registry](#preferred-port-registry)
9. [Live Cross-Host Verification](#live-cross-host-verification)
10. [Quality Gates, Coverage & Module Layout](#quality-gates-coverage--module-layout)
11. [Known Boundaries & Roadmap](#known-boundaries--roadmap)

## Overview & Architecture

IPVP needs no central DNS hierarchy, domain registrar, or Certificate Authority: every root identity is anchored directly to a self-certifying Ed25519 public key (`zone_id = base32(sha256(pubkey)[:10])`). Services publish opaque, signed binary TLV records carrying explicit `(family, ip, port, priority, weight)` endpoints, optional multi-hop delegations, and mandatory target public keys verified in constant time during TLS 1.3 and native QUIC handshakes.

![IPVP v0.7.1 two-lock architecture](docs/assets/architecture.svg)

### Minimal Dependencies

- Go `1.26` standard library (`crypto/ed25519`, `crypto/aes`, `crypto/cipher`, `crypto/tls`, `crypto/subtle`)
- `github.com/quic-go/quic-go v0.67.0` (native QUIC transport with Ed25519 pinning)
- `rsc.io/qr v0.2.0` (scannable Unicode terminal QR codes)

## Design Invariants & Comparison

| Invariant | Mechanism Enforced in Code | Threat Mitigated |
|---|---|---|
| **Verify the bytes, not a re-encoding** | The Ed25519 signature covers `[kind][body_len][body]` verbatim; TLVs are decoded with strict length checks and duplicate singleton tags rejected, and nothing is trusted or stored until the signature verifies (`wire.go`, `records.go`). | Parser differentials and forged headers |
| **Reachability before admission** | A peer enters the routing table only after answering a PING nonce; a valid signed STORE from an unknown address triggers a PING, never an insert (`node_handlers.go`). | Routing-table poisoning with spoofed UDP sources |
| **Fail-closed admission** | When `--net-key` is active, unencrypted, tampered, or >±60s skewed packets are silently dropped with zero reply (`netkey.go`). | Active probing, replay, and amplification |
| **Zero CA dependency** | Peer TLS 1.3 and QUIC certificates verified by constant-time Ed25519 raw public-key comparison (`tls_pin.go`, `quic_pin.go`). | CA compromise, DNS hijacking, and MITM proxies |
| **Monotonic revocation** | Cache rejects older `seq` numbers and keeps expired records as seq high-water marks for 24h+300s; nodes withhold records under a revoked zone and return the `ZoneRevocation` instead; the resolver collects answers for a `120ms` grace window and rejects tombstoned or zone-revoked records (`cache.go`, `resolver.go`). | Split-brain replay of stale signed records |

| Dimension | IPVP v0.7.1 | DNS + TLS / PKI | mDNS / Avahi | Tailscale / MagicDNS |
|---|---|---|---|---|
| **Root of trust** | Self-certifying Ed25519 pubkey | ICANN + public CAs | None (LAN trust) | Central coordination server |
| **Service port** | Explicit in signed TLV record | Separate SRV (rarely enforced) | Local SRV (unsigned) | External / user-managed |
| **Private admission** | Offline AES-256-GCM + blind hash | None (public zone) | None (open LAN) | SSO / control-plane ACL |
| **Transport pinning** | Mandatory constant-time Ed25519 | CA chain + optional DANE | None | WireGuard Noise tunnel |
| **Zone revocation** | Parent-signed `Env 0x03` | NS removal + TTL wait | N/A | Control-plane device drop |
| **WAN NAT relay** | Optional self-hosted blind UDP relay, cookie-verified membership | Direct public IP required | LAN link-local only | Managed DERP fleet |

## Real-World Use Cases

IPVP fits environments where central DNS, public CAs, or SaaS coordination servers are undesirable, unavailable, or unnecessarily wide in blast radius.

| Scenario | IPVP Mechanism Used | Practical Benefit |
|---|---|---|
| **Private homelab & virtualization fleets** | `announce-host`, `--mcast`/`--mcast6`, `alias` (`PetnameStore`) | Hosts and containers advertise their own IPv4/IPv6 + port without editing `/etc/hosts` or running internal DNS/CA infrastructure. |
| **Zero-CA internal APIs & admin panels** | `--net-key` silent drop, blind `HMAC-SHA256` DHT hash, Ed25519 pinning | With `--net-key`, the control plane sends nothing back to packets that are not sealed with the key (service ports still accept TLS handshakes); record names travel as blind hashes and are never sent to upstream DNS. |
| **Agent-to-agent / MCP tool endpoints** | `mcp-bridge` (port `7363`), constant-time pinning | Connect local AI agents (`stdio`) to remote MCP servers without exposing endpoints publicly or managing short-lived TLS certs. |
| **Air-gapped LANs & field kits** | `init --private`, `pair`, `qr`, multicast `:7356` | Onboard isolated laptops or field nodes by scanning a terminal QR code offline; zero internet or upstream DNS required. |
| **Delegated staging / contractor zones** | `delegate` (max 4 hops), `revoke-zone` (`Env 0x03`) | Hand out a scoped sub-zone key and revoke the entire subtree with one parent-signed message, even if the child key is compromised; nodes that receive it by gossip stop serving the subtree. |
| **Multi-site edge nodes across NAT** | `relay :7359`, `node`/`up --relay`, Happy Eyeballs v4/v6 | Nodes behind NAT join a self-hosted relay group derived from `net_key`; the relay forwards sealed datagrams it cannot read and never holds `net_key` or Ed25519 private keys. |
| **Drop-in browser & CLI access** | `dns-bridge :5354`, `proxy :7380`, `install-resolver`, `export-caddy` | Use `*.ipvp` names from standard tools (`curl`, browsers, Caddy) while keeping strict Ed25519 public-key pinning underneath. |
| **Zero-downtime key rotation** | `rotate`, `next_target_pubkey` | Clients accept the current or the announced next key while the service rolls over, with no CA issuance or DNS TTL to wait for. |

```bash
# Example: private fleet service + MCP bridge with offline pairing
ipvp announce-host --key ~/.ipvp/root.key --service mcp --port 7363 --mcast --net-key ~/.ipvp/mesh.netkey
ipvp mcp-bridge --name mcp.<zone_id> --mcast --net-key ~/.ipvp/mesh.netkey
```

## Quick Start

```bash
# Install the release binary (macOS arm64/amd64, Linux amd64/arm64)
brew install fabriziosalmi/ipvp/ipvp

# Or build from source with embedded commit hash (then run ./ipvp)
go build -trimpath -ldflags "-X main.Commit=$(git rev-parse --short HEAD)" -o ipvp .

# 1. Create the Ed25519 root key, a 32B AES-256-GCM mesh.netkey, and ~/.ipvp/config (all 0600).
#    The printed ipvp-net:// pairing URI contains the network key: treat it as a secret.
ipvp init --private

# 2. Check IPv6 loopback, the ctrl/dns/proxy/metrics ports, IPv4 multicast,
#    and the net_key and state file named in ~/.ipvp/config
ipvp doctor

# 3. Start the unified daemon (ctrl :7357, mcast :7356, dns :5354, proxy :7380, metrics :7358)
ipvp up --mcast --mcast6

# 4. In a second terminal, publish a pinned demo service under your root zone
#    (init prints zone_id; the service listens on 127.0.0.1:7361)
ipvp serve-demo --key ~/.ipvp/root.key --service api --mcast --net-key ~/.ipvp/mesh.netkey

# 5. Resolve and dial it with Ed25519 pinning, then look at the node counters
ipvp dial --name api.<zone_id> --mcast --net-key ~/.ipvp/mesh.netkey
ipvp status

# 6. Pair another device offline: scan the QR code, or import the URI there with ipvp pair
ipvp qr --net-key ~/.ipvp/mesh.netkey
```

## Binary Wire Format & Envelopes

Every UDP control datagram is hard-capped at `MaxDatagram = 1200` bytes on both send and receive to avoid IPv6 path-MTU fragmentation (minimum MTU 1280 bytes). All multi-byte integers are big-endian.

```text
A. Outer AEAD Wrapper (optional --net-key, AES-256-GCM, AAD = "IPVP-NET-V1"):
+---------------+-----------------------------------------------+----------------+
| Nonce (12 B)  | Ciphertext: GCM([unix_ts 8B BE] || [Frame])   | Auth Tag (16B) |
+---------------+-----------------------------------------------+----------------+
  CSPRNG random   Silently dropped if |now - unix_ts| > 60s       Verified first

B. Plain IPVP Control Frame (HeaderSize = 10 bytes fixed):
+---------------+-------+-------+----------+--------------+----------------------+
| Magic "IPVP"  | Ver   | Type  | Flags    | payload_len  | Payload (TLV / Env)  |
| 4B (0x49505650)| 1B   | 1B    | 2B BE    | 2B BE        | payload_len bytes    |
+---------------+-------+-------+----------+--------------+----------------------+
  Fixed header    0x01    Msg*    reserved   Exact match    10 + plen == len(buf)

C. Opaque Signed Envelope (Ed25519 signature verified verbatim before TLV decode):
+----------+--------------+------------------------------------+-----------------+
| Kind 1B  | body_len 2B  | Opaque TLV Body                    | Ed25519 Sig 64B |
| 0x01..03 | BE uint16    | ServiceRecord/Delegation/ZoneRev   | Domain-tagged   |
+----------+--------------+------------------------------------+-----------------+
```

Every TLV field encodes `tag (1B) | len (2B BE) | value (len B)`. Endpoints encode `family (4|6, 1B) | IP (4|16B) | port (2B) | priority (2B) | weight (2B)`.

### Control Plane Message Types

| Message | Byte | Direction | Payload & Security Controls |
|---|---:|---|---|
| `MsgPing` | `0x01` | Client -> Peer | 8-byte random nonce. Replies suppressed if `--net-key` fails. |
| `MsgPong` | `0x02` | Peer -> Client | Echoed nonce. Client rejects replies missing from 30s pending nonce map. |
| `MsgChallenge` | `0x03` | Peer -> Client | Stateless 16-byte HMAC anti-amplification token bound to client IP (`--strict-token`). |
| `MsgAnnounce` | `0x10` | Origin -> Peers | Signed `ServiceRecord`, tombstone (`ttl=0`), or `ZoneRevocation` gossip broadcast. |
| `MsgStore` | `0x11` | Peer -> Peer | Replicates verified envelope into peer cache (monotonic `seq` enforced). |
| `MsgFindRecord` | `0x12` | Client -> Peer | 32-byte lookup hash (`SHA-256(name)` or blind `HMAC-SHA256(net_key, name)`) + optional 16B token. |
| `MsgRecordResp` | `0x13` | Peer -> Client | Matching active record, revocation tombstone, zone revocation, or peer referrals. |
| `MsgFindNode` | `0x14` | Client -> Peer | 32-byte target Kademlia node ID for iterative routing lookup. |
| `MsgNodeResp` | `0x15` | Peer -> Client | Up to 8 XOR-closest peers from the 256-bucket Kademlia table (`kbuckets.go`). |

### Signed Envelope Kinds & Hard Caps

| Envelope Kind | Byte | Signer | Constraints & Semantics |
|---|---:|---|---|
| `EnvServiceRecord` | `0x01` | Leaf zone key | FQDN, monotonic `seq`, `TTL <= 86400s` (24h cap), `skew <= 300s`, max **16** dual-stack endpoints (`port > 0`), mandatory `target_pubkey`, optional `next_target_pubkey` for dual-key rotation, embedded delegation chain. |
| `EnvDelegation` | `0x02` | Parent zone key | Binds `child_label` (`[a-z0-9-]{1,63}`) to `child_pubkey`. Hard-capped at **4 hops** (`MaxDelegationDepth = 4`). |
| `EnvZoneRevocation` | `0x03` | Parent zone key | Parent-signed revocation of `(parent_pubkey, child_label)`. Invalidates all descendants beneath that branch without needing child private keys (`zone_revoke.go`). |

### Blind Relay Protocol (`:7359`)

The relay never decrypts: members exchange datagrams already sealed with `net_key`, and the group token is `HMAC-SHA256(net_key, "ipvp-relay-group-v1")[:16]`, so the relay learns neither the key nor which network a group belongs to. Every client packet is at least as large as the reply it can trigger (amplification factor 1).

| Packet | Direction | Layout | Rule |
|---|---|---|---|
| `REGISTER` | client -> relay | `0x01` `group 16B` `cookie 16B` | All-zero cookie asks for one; a valid cookie admits or refreshes the member. |
| `COOKIE` | relay -> client | `0x03` `group 16B` `cookie 16B` | `HMAC(secret, group, ip, port, minute)`: echoing it proves the source address is reachable. |
| `REGISTERED` | relay -> client | `0x04` `group 16B` | Membership lasts 60s; nodes refresh every 20s. |
| `FORWARD` / `DELIVER` | both | `0x02` `group 16B` `sealed datagram` | Accepted only from registered members; delivered to every other member of the group. |

A node with `--relay` sends its gossip (`STORE`, `ANNOUNCE`, zone revocations) through the relay as well as to its peers, answers relayed frames back through the relay, and on joining pings the group so that existing members push their records (at most one push per member every 2s). Relayed members never enter the routing table. Lookups are answered from each node's local cache, which the relay keeps in sync: the relay does not carry `FIND_RECORD` queries.

## Resolution & Delegation Flow

![IPVP resolution, anti-amplification, blind relay, and pinning sequence](docs/assets/sequence.svg)

![Multi-hop parent-to-child delegation tree and zone revocation blast radius](docs/assets/delegation.svg)

## CLI Reference (28 Subcommands)

### Getting Started
| Command | Purpose & Key Flags |
|---|---|
| `ipvp init [--dir ~/.ipvp] [--private] [--force]` | Bootstrap `root.key`, optional `mesh.netkey`, and `~/.ipvp/config` (`0600`). |
| `ipvp doctor [--ctrl <a>] [--dns <a>] [--proxy <a>] [--metrics <a>] [--net-key <f>] [--state <f>]` | Check IPv6 loopback, the four ports, IPv4 multicast, net_key, state, and petnames; defaults come from `~/.ipvp/config`, exit 1 if a configured file is invalid. |
| `ipvp up [--relay <host:port>]` | Run unified daemon (`node` + `dns-bridge` + `proxy` + `metrics`, optional relay link) reading `~/.ipvp/config`. |
| `ipvp status [--addr 127.0.0.1:7358]` | Print live counters dashboard from `/status`. |
| `ipvp version` / `ipvp help` | Print version/commit or grouped command summary. |

### Services & Network
| Command | Purpose & Key Flags |
|---|---|
| `ipvp serve-demo --key <k> --service <lbl> [--proto tls-tcp\|quic] [--listen <ip:port>] [--mcast] [--net-key <f>]` | Serve a pinned demo endpoint (defaults to preferred port/proto). |
| `ipvp resolve --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Resolve and verify full Ed25519 signature & delegation chain. |
| `ipvp dial --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Auto-select TLS 1.3 TCP or QUIC with mandatory constant-time pinning. |
| `ipvp node --ctrl :7357 [--mcast] [--mcast6] [--strict-token] [--state <f>] [--net-key <f>] [--relay <host:port>] [--metrics-addr 127.0.0.1:7358]` | Standalone UDP control-plane node with `/status` and `/metrics`. `--relay` (requires `--net-key`) joins a blind relay group. |
| `ipvp relay --listen :7359` | Blind UDP relay: cookie-verified membership, max 32 members per group and 512 overall, forwards opaque datagrams to the other members of a 16-byte group. |
| `ipvp announce-host --key <k> --service <lbl> [--port <n>] [--mcast] [--net-key <f>] [--once]` | Auto-discover non-loopback host IPs and publish records (host / container / VM friendly). |
| `ipvp ports` | Print the optional preferred port defaults. |

### Keys, Pairing & Delegation
| Command | Purpose & Key Flags |
|---|---|
| `ipvp keygen --out <keyfile>` | Generate Ed25519 zone keypair (`0600`). |
| `ipvp netkey --out <mesh.netkey> [--print-uri]` | Generate 32-byte AES-256-GCM network admission key (`0600`). |
| `ipvp pair <ipvp-net://...> [--out ~/.ipvp/mesh.netkey]` | Import an offline pairing URI. |
| `ipvp qr <text\|ipvp-net://...> \| --net-key <f>` | Render a scannable Unicode QR code in the terminal (`rsc.io/qr`). |
| `ipvp alias [<petname> <service.zone_id> \| --list]` | Manage `~/.ipvp/hosts` (hot-reloaded by `PetnameStore`). |
| `ipvp delegate --parent-key <k> --child-pub <hex> --label <name> --seq <n> --ttl <s> --out <file.del>` | Sign parent-to-child delegation (`EnvDelegation = 0x02`). |
| `ipvp rotate --key <k> --next-pub <hex> --service <lbl> --endpoints <csv> [--proto tls-tcp\|quic]` | Publish dual-key rotation record (`next_target_pubkey`). |
| `ipvp revoke --key <k> --service <lbl> --seq <n>` | Publish signed `ttl=0` revocation tombstone. |
| `ipvp revoke-zone --parent-key <k> --label <child> [--out <f>] [--peers <csv>] [--mcast]` | Revoke an entire delegated child zone and all descendants (`EnvZoneRevocation = 0x03`). |
| `ipvp inspect <file>` | Verify and print binary `ServiceRecord` or `Delegation` envelopes. |

### Local OS Bridges & Integrations
| Command | Purpose & Key Flags |
|---|---|
| `ipvp dns-bridge [--listen 127.0.0.1:5354] [--mcast] [--net-key <f>]` | Strict RFC 1035 server (`A`, `AAAA`, `SRV`, `TXT`) for `*.ipvp` only. |
| `ipvp proxy [--listen 127.0.0.1:7380] [--mcast] [--net-key <f>]` | Pinned HTTP and HTTPS `CONNECT` proxy for `*.ipvp` only (`403` otherwise). |
| `ipvp install-resolver [--listen 127.0.0.1:5354] [--apply \| --revert]` | Dry-run-default macOS (`/etc/resolver/ipvp`) and Linux (`systemd-resolved`) config. |
| `ipvp export-caddy [--domain *.ipvp] [--proxy 127.0.0.1:7380]` | Emit a Caddyfile snippet pointing to the local pinned proxy. |
| `ipvp mcp-bridge --name <mcp.zone\|petname> [--mcast] [--net-key <f>]` | Bridge local `stdio` to a pinned remote MCP endpoint over TLS 1.3 or QUIC. |

CLI output automatically respects `NO_COLOR`, `TERM=dumb`, and non-TTY pipes (`term.go`), padding column widths before ANSI wrapping.

## Preferred Port Registry

Optional unprivileged defaults: `7356-7370` and `7380`, plus the DNS bridge on `5354`. They are not assigned to IPVP by IANA, and some overlap IANA registrations (`7300-7359` is registered to `swx`, `7365` to `lcm-server`, `5354` to `mdnsresponder` IPC); every one is a flag or config value, and a signed `ServiceRecord` always names the real service port. They avoid ports below `1024` and mDNS (`5353`).

![IPVP preferred port registry map](docs/assets/ports.svg)

| Plane | Service | Port | Proto | Description |
|---|---|---:|---|---|
| Control | `ctrl` | `7357` | `udp` | UDP control plane (Kademlia DHT, gossip, resolve) |
| Discovery | `mcast` | `7356` | `udp` | Dedicated IPv4 (`239.255.73.57`) / IPv6 (`ff02::7357`) multicast (avoids Linux bind clash with `:7357`) |
| Control | `relay` | `7359` | `udp` | Blind WAN relay for nodes behind NAT (`node`/`up --relay`) |
| Local | `dns` | `5354` | `udp` | Local strict `*.ipvp` DNS bridge |
| Local | `metrics` | `7358` | `tcp` | Local `/status` (JSON) and `/metrics` (Prometheus) |
| Local | `proxy` | `7380` | `tcp` | Local HTTP / HTTPS `CONNECT` pinned proxy |
| Service | `web`, `api`, `ws` | `7360–7362` | `tls-tcp` | Web UI, REST/JSON API, WebSocket stream |
| Service | `mcp`, `auth`, `git` | `7363–7365` | `tls-tcp` | MCP agent endpoint, identity/token service, Git endpoint |
| Service | `files`, `media` | `7366`, `7368` | `quic` | File/blob transfer and audio/video streaming |
| Service | `chat`, `mail`, `db` | `7367`, `7369`, `7370` | `tls-tcp` | Messaging, mail/inbox, internal database/KV store |

## Live Cross-Host Verification

Cross-host LAN testing verified interoperability between two hosts (`darwin/arm64` and `linux/amd64`) across IPv4 multicast, IPv6 link-local multicast, `--net-key` fail-closed silent drop, and native QUIC auto-dial. That verification caught and fixed two Linux-specific issues: moving multicast to dedicated port `7356` and preserving the IPv6 link-local interface `Zone` (`%eth0`).

```text
# Representative cross-host output (RFC 5737 / RFC 3849 documentation addresses):
peer-linux log (--ctrl :7357 --mcast --mcast6):
  [ipvp-node [::]:7357] discovered LAN peer 192.0.2.10:7357 via multicast
  [ipvp-node [::]:7357] discovered LAN peer [fe80::1%eth0]:7357 via multicast

peer-darwin -> peer-linux (zero --peers, --net-key, QUIC):
  Without --net-key  -> record not found (fail-closed silent drop verified)
  With --net-key     -> [connected & pinned] ipvp://api.<zone_id> via v4 192.0.2.20:7361
                        hello from verified ipvp://api.<zone_id> (proto=quic, alpn=ipvp/1)

Deployed binary: ipvp 0.6.0 · doctor 6/6 [OK]
```

The relay path has been verified end to end on one host (loopback, 2026-12-23): two nodes with no `--peers` between them, sharing only a `net_key` and a relay.

```text
relay  :27359 · node A :27357 --relay · node B :27457 --relay · serve-demo --peers A
dial via B           -> [connected & pinned] ipvp://api.<zone_id> via v4 127.0.0.1:27361 (TLS 1.3 Ed25519 verified)
resolve via B, no key -> record not found
revoke on A, resolve on B -> record "api.<zone_id>" has been revoked
node B status        -> peers: 0, relay: joined, stored: records=1 revocations=1
```

## Quality Gates, Coverage & Module Layout

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
```

| Gate / Tool | Result | Measured Evidence (main, 2026-12-23) |
|---|---|---|
| `gofmt` & `go vet` | CLEAN | 0 formatting diffs, 0 vet diagnostics across 40 Go files |
| `go mod tidy` | CLEAN | No drift in `go.mod` / `go.sum`; drift-checked on every CI run |
| `staticcheck` | CLEAN | 0 issues |
| `go test -race -cover` | PASS | 62/62 test functions, 0 data races, `83.8%` statement coverage (2662/3177, CI floor: `80%`); 3 consecutive `-count=3` runs green |
| Break-tests | 22/22 | Each fix of v0.7.0 (18) and of the public-surface review (4: `doctor` config defaults for net_key and state, `serve-demo --mcast` control address both ways) was disabled in turn and its regression test failed every time |
| `govulncheck` & `gosec` | CLEAN | 0 known Go vulnerabilities; `gosec -severity high -confidence medium -exclude=G115` clean (as in CI; G115 integer-conversion warnings are excluded, 28 at this commit) |
| `speedup scan` | 0 FINDINGS | 42 files scanned |
| `slopless *.go` | CLEAN | 0 errors, 0 warnings (largest file `cmd_net.go`, 493 LoC) |
| `lizard -C 30` | CLEAN | Non-test code; highest cyclomatic complexity `main` (30). One test function, `TestValidationAndStateCorruptionEdges`, measures 34 |
| `gitleaks` | CLEAN | 0 secrets in history (`*.key`, `*.netkey` gitignored) |

### Statement Coverage by Module

Rendered from `coverage.out` by `scripts/coverage_svg.py`; the release workflow regenerates it for every tag.

![Statement coverage per Go file](docs/assets/coverage.svg)

### Core Module Inventory (40 Go Files, <= 493 LoC Each)

| File(s) | Responsibility |
|---|---|
| `wire.go`, `records.go` | Fixed 10B header, TLV codec, opaque Ed25519 envelopes, `Delegation` & `ServiceRecord` verification |
| `node.go`, `node_handlers.go`, `resolver.go`, `ratelimit.go` | UDP control plane, multicast (`%iface`), `CHALLENGE`, `PONG` nonce, grace window, per-IP token bucket |
| `netkey.go`, `zone_revoke.go`, `kbuckets.go`, `cache.go` | AES-256-GCM admission (`AAD="IPVP-NET-V1"`), blind hashing, zone revocation, 256-bucket Kademlia, monotonic cache |
| `tls_pin.go`, `quic_pin.go`, `relay.go`, `relay_client.go` | Constant-time Ed25519 pinning on TLS 1.3 TCP & native QUIC, Happy Eyeballs, blind relay (`:7359`) and the node's relay membership |
| `dns_bridge.go`, `proxy.go`, `resolver_install.go` | Strict `*.ipvp` DNS (`:5354`), pinned HTTP/`CONNECT` proxy (`:7380`), dry-run-first OS resolver config |
| `hosts.go`, `config.go`, `ports.go`, `metrics.go`, `state.go`, `term.go` | Hot-reloading `PetnameStore`, `~/.ipvp/config`, port registry, `/status` & `/metrics`, persistence, ANSI helpers |
| `main.go`, `cmd_keys.go`, `cmd_net.go`, `dx.go`, `integrations.go` | CLI dispatch, key/zone commands, network commands, `init`/`doctor`/`up`/`qr`/`mcp-bridge`/`announce-host`/`export-caddy` |
| `wire_test.go`, `net_test.go`, `security_test.go`, `features_test.go`, `dx_test.go`, `v05_test.go`, `v07_test.go`, `relay_proxy_test.go`, `public_surface_test.go`, `cli_coverage_test.go`, `daemons_coverage_test.go`, `edges_cov_test.go` | 62 unit, integration, concurrency, CLI, daemon, and negative break-tests |

## Known Boundaries & Roadmap

Done in this cycle:

- **Relay client**: `node --relay` / `up --relay` join a blind relay group; verified end to end on loopback and in `TestRelayConnectsIsolatedNodes`.
- **Relay hardening for public hosting**: cookie-verified membership, per-group and global caps, member-only forwarding, amplification factor 1.
- **Homebrew tap**: [`fabriziosalmi/homebrew-ipvp`](https://github.com/fabriziosalmi/homebrew-ipvp) installs v0.7.1 (`brew install`, `brew test` and `brew audit --strict --online` pass; the v0.7.1 formula was bumped by hand with `scripts/bump_formula.py`). The tap is the only copy of the formula.
- **Release reports**: `release.yml` measures coverage, regenerates `coverage.svg` and builds `IPVP-vX.Y.Z-Technical-Report.pdf`; it stops instead of printing a default number when the measurement is missing, and refuses a tag that differs from `main.Version`. First exercised by v0.7.0 (5 assets plus `SHA256SUMS`, all checksums verified).

Open:

1. **WAN relay live verification**: run `ipvp relay` on a public host and two nodes behind different NATs. Needs a host.
2. **Formula bump automation, first run**: the `bump-homebrew` job in `release.yml` rewrites the tap formula from the published `SHA256SUMS` (`scripts/bump_formula.py`), pushes it, then installs from the tap and checks `ipvp version`. It needs the `HOMEBREW_TAP_TOKEN` secret and has not run on a tag yet.
3. **Open-network cache pressure**: without `--net-key` anyone can sign records for their own zones, so the 4096-entry cache and the 1024-entry zone revocation table can be filled; new entries are then refused. Private networks (`--net-key`) are not exposed to this.
4. **Datagram size**: measured with a 4-hop delegation chain and `--net-key`: 8 IPv6 endpoints give a 1190-byte sealed STORE, 16 give 1398, above the 1200-byte cap, so the record is not sent. A root-zone record with 16 IPv6 endpoints and a rotation key measures 725 bytes.
5. **Relay lookups**: the relay replicates records by gossip; `FIND_RECORD` is not carried across it, and IPv6 multicast is used for discovery but not for lookups.
6. **Cross-host re-verification of v0.7.x**: the darwin/linux LAN run above was done on v0.6.0; the relay, multicast announce and zone revocation changes of v0.7.0 and the `serve-demo --mcast` control address of v0.7.1 have been verified on one host only.

## Contributing, Security & License

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Security disclosures: see [SECURITY.md](SECURITY.md).
- License: [MIT](LICENSE).
