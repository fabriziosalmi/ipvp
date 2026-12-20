# IPVP v0.5.0

Decentralized dual-stack (IPv4/IPv6 + explicit per-service port) naming and transport protocol with offline-shared AES-256-GCM network admission, multi-hop Ed25519 delegation, parent-signed zone revocation, 256-bucket Kademlia routing, and mandatory TLS 1.3 / native QUIC public-key pinning.

`Go 1.26` · `Ed25519` · `AES-256-GCM` · `TLS 1.3` · `QUIC (alpn=ipvp/1)` · `36 tests (-race)` · `82–90% core coverage` · `13 MB static binary`

See [SPEC.md](SPEC.md) for formal protocol details.

## Table of Contents

1. [Overview & Architecture](#overview--architecture)
2. [Design Invariants & Comparison](#design-invariants--comparison)
3. [Quick Start](#quick-start)
4. [Binary Wire Format & Envelopes](#binary-wire-format--envelopes)
5. [Resolution & Delegation Flow](#resolution--delegation-flow)
6. [CLI Reference (28 Subcommands)](#cli-reference-28-subcommands)
7. [Preferred Port Registry](#preferred-port-registry)
8. [Live Cross-Host Verification](#live-cross-host-verification)
9. [Quality Gates, Coverage & Module Layout](#quality-gates-coverage--module-layout)
10. [Known Boundaries & Roadmap](#known-boundaries--roadmap)

## Overview & Architecture

IPVP eliminates central DNS hierarchies, domain registrars, and Certificate Authorities by anchoring every root identity directly to a self-certifying Ed25519 public key (`zone_id = base32(sha256(pubkey)[:10])`). Services publish opaque, signed binary TLV records carrying explicit `(family, ip, port, priority, weight)` endpoints, optional multi-hop delegations, and mandatory target public keys verified in constant time during TLS 1.3 and native QUIC handshakes.

```mermaid
flowchart TB
  subgraph L1["Lock 1: Offline Network Admission (--net-key, fail-closed AES-256-GCM)"]
    direction LR
    AEAD["Encrypted UDP Wrapper<br/>nonce 12B | GCM(ts 8B || frame) | tag 16B<br/>AAD='IPVP-NET-V1', ±60s skew, silent drop"]
    BLIND["Blind Rendezvous Hash<br/>HMAC-SHA256(net_key, fqdn)<br/>No plaintext names on wire"]
    RELAY["Blind DERP-Lite Relay (:7359)<br/>Forwards by 16B group token<br/>Never sees net_key or plaintext"]
  end

  subgraph L2["Lock 2: Self-Certifying Identity & Delegation (Ed25519)"]
    direction LR
    ROOT["Root Zone Ed25519<br/>zone_id = base32(sha256[:10])"]
    DEL["Delegation Chain (max 4 hops)<br/>Env 0x02 · ZoneRevocation 0x03"]
    REC["ServiceRecord (Env 0x01)<br/>v4/v6+port · target_pubkey · next_key"]
    ROOT -->|sign| DEL -->|bind| REC
  end

  subgraph PLANES["Runtime Planes"]
    direction LR
    CTRL["Control & Discovery<br/>UDP :7357 · mcast v4/v6 :7356 (%iface)<br/>256-bucket Kademlia · --strict-token"]
    DAEMON["Unified Daemon (ipvp up)<br/>DNS :5354 · Proxy :7380 · Metrics :7358<br/>PetnameStore hot-reload · Caddy · MCP"]
    DATA["Pinned Data Plane<br/>TLS 1.3 TCP / QUIC (alpn=ipvp/1)<br/>Happy Eyeballs · constant-time pin"]
  end

  L1 --> L2
  ROOT --> CTRL
  DEL --> DAEMON
  REC --> DATA
  CTRL --> DAEMON --> DATA
```

### Minimal Dependencies

- Go `1.26` standard library (`crypto/ed25519`, `crypto/aes`, `crypto/cipher`, `crypto/tls`, `crypto/subtle`)
- `github.com/quic-go/quic-go v0.67.0` (native QUIC transport with Ed25519 pinning)
- `rsc.io/qr v0.2.0` (scannable Unicode terminal QR codes)

## Design Invariants & Comparison

| Invariant | Mechanism Enforced in Code | Threat Mitigated |
|---|---|---|
| **Verify before parse** | Raw envelope bytes verified against Ed25519 signature strictly prior to TLV decoding (`wire.go`). | Malformed-TLV parser exploits and forged headers |
| **Fail-closed admission** | When `--net-key` is active, unencrypted, tampered, or >±60s skewed packets are silently dropped with zero reply (`netkey.go`). | Active probing, replay, and amplification |
| **Zero CA dependency** | Peer TLS 1.3 and QUIC certificates verified by constant-time Ed25519 raw public-key comparison (`tls_pin.go`, `quic_pin.go`). | CA compromise, DNS hijacking, and MITM proxies |
| **Monotonic revocation** | Cache rejects older `seq` numbers; resolver holds a `120ms` grace window for tombstones and `ZoneRevocation` (`cache.go`, `node.go`). | Split-brain replay of stale signed records |

| Dimension | IPVP v0.5.0 | DNS + TLS / PKI | mDNS / Avahi | Tailscale / MagicDNS |
|---|---|---|---|---|
| **Root of trust** | Self-certifying Ed25519 pubkey | ICANN + public CAs | None (LAN trust) | Central coordination server |
| **Service port** | Explicit in signed TLV record | Separate SRV (rarely enforced) | Local SRV (unsigned) | External / user-managed |
| **Private admission** | Offline AES-256-GCM + blind hash | None (public zone) | None (open LAN) | SSO / control-plane ACL |
| **Transport pinning** | Mandatory constant-time Ed25519 | CA chain + optional DANE | None | WireGuard Noise tunnel |
| **Zone revocation** | Parent-signed `Env 0x03` | NS removal + TTL wait | N/A | Control-plane device drop |
| **WAN NAT relay** | Optional blind DERP-lite UDP | Direct public IP required | LAN link-local only | Managed DERP fleet |

## Quick Start

```bash
# Build static binary with embedded commit hash
go build -trimpath -ldflags "-X main.Commit=$(git rev-parse --short HEAD)" -o ipvp .

# 1. Bootstrap local Ed25519 root key, 32B AES-256-GCM mesh.netkey, and ~/.ipvp/config (0600)
./ipvp init --private

# 2. Validate IPv6 loopback, ports (7357/5354/7380), multicast v4, keys, and state (6 checks)
./ipvp doctor

# 3. Start unified daemon (ctrl :7357, mcast :7356, dns :5354, proxy :7380, metrics :7358)
./ipvp up --mcast --mcast6

# 4. Inspect live node counters or pair another device offline via URI / terminal QR
./ipvp status
./ipvp qr --net-key ~/.ipvp/mesh.netkey
./ipvp dial --name api.<zone_id> --mcast --net-key ~/.ipvp/mesh.netkey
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

## Resolution & Delegation Flow

```mermaid
sequenceDiagram
  participant C as Client (ipvp dial)
  participant R as Blind Relay (:7359)
  participant P as DHT / LAN Peer (:7357)
  participant S as Service (:7361)

  C->>P: FIND_RECORD [HMAC(net_key, fqdn)]
  opt --strict-token enabled
    P-->>C: CHALLENGE [16B stateless token]
    C->>R: group_token + opaque ciphertext
    R->>P: forward opaque ciphertext
  end
  P-->>C: RECORD_RESP [ServiceRecord + Delegation chain + tombstone?]
  Note over C: 120ms grace window: verify Ed25519 sigs & catch revocations
  C->>S: Happy Eyeballs parallel race (IPv6 + IPv4; TLS 1.3 or QUIC alpn=ipvp/1)
  S-->>C: Self-signed cert carrying Ed25519 raw public key
  Note over C: subtle.ConstantTimeEq(cert_pub, target_pubkey | next_key)
  C<-->S: Authenticated bidirectional stream (MITM mismatch -> hard abort)
```

## CLI Reference (28 Subcommands)

### Getting Started
| Command | Purpose & Key Flags |
|---|---|
| `ipvp init [--dir ~/.ipvp] [--private] [--force]` | Bootstrap `root.key`, optional `mesh.netkey`, and `~/.ipvp/config` (`0600`). |
| `ipvp doctor [--ctrl :7357] [--dns 127.0.0.1:5354] [--proxy 127.0.0.1:7380] [--net-key <f>] [--state <f>]` | Run 6 readiness checks (IPv6 loopback, ports, multicast v4, keys, state). |
| `ipvp up` | Run unified daemon (`node` + `dns-bridge` + `proxy` + `metrics`) reading `~/.ipvp/config`. |
| `ipvp status [--addr 127.0.0.1:7358]` | Print live counters dashboard from `/status`. |
| `ipvp version` / `ipvp help` | Print version/commit or grouped command summary. |

### Services & Network
| Command | Purpose & Key Flags |
|---|---|
| `ipvp serve-demo --key <k> --service <lbl> [--proto tls-tcp\|quic] [--listen <ip:port>] [--mcast] [--net-key <f>]` | Serve a pinned demo endpoint (defaults to preferred port/proto). |
| `ipvp resolve --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Resolve and verify full Ed25519 signature & delegation chain. |
| `ipvp dial --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Auto-select TLS 1.3 TCP or QUIC with mandatory constant-time pinning. |
| `ipvp node --ctrl :7357 [--mcast] [--mcast6] [--strict-token] [--state <f>] [--net-key <f>] [--metrics-addr 127.0.0.1:7358]` | Standalone UDP control-plane node with `/status` and `/metrics`. |
| `ipvp relay --listen :7359` | Blind DERP-lite UDP relay forwarding opaque ciphertext by 16-byte group token. |
| `ipvp announce-host --key <k> --service <lbl> [--port <n>] [--mcast] [--net-key <f>] [--once]` | Auto-discover non-loopback host IPs and publish records (Proxmox / `proxxx` / `lws` friendly). |
| `ipvp ports` | Print the RFC 6335-inspired optional preferred port registry. |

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

Optional unprivileged defaults (`7356–7380`, plus DNS bridge on `5354`) avoid `<1024`, macOS `mDNSResponder` (`5353`), and IANA RFC 7350 (`7350`). A signed `ServiceRecord` always overrides defaults.

| Plane | Service | Port | Proto | Description |
|---|---|---:|---|---|
| Control | `ctrl` | `7357` | `udp` | UDP control plane (Kademlia DHT, gossip, resolve) |
| Discovery | `mcast` | `7356` | `udp` | Dedicated IPv4 (`239.255.73.57`) / IPv6 (`ff02::7357`) multicast (avoids Linux bind clash with `:7357`) |
| Control | `relay` | `7359` | `udp` | Blind DERP-lite WAN bootstrap / relay node |
| Local | `dns` | `5354` | `udp` | Local strict `*.ipvp` DNS bridge |
| Local | `metrics` | `7358` | `tcp` | Local `/status` (JSON) and `/metrics` (Prometheus) |
| Local | `proxy` | `7380` | `tcp` | Local HTTP / HTTPS `CONNECT` pinned proxy |
| Service | `web`, `api`, `ws` | `7360–7362` | `tls-tcp` | Web UI, REST/JSON API, WebSocket stream |
| Service | `mcp`, `auth`, `git` | `7363–7365` | `tls-tcp` | MCP agent endpoint, identity/token service, Git endpoint |
| Service | `files`, `media` | `7366`, `7368` | `quic` | File/blob transfer and audio/video streaming |
| Service | `chat`, `mail`, `db` | `7367`, `7369`, `7370` | `tls-tcp` | Messaging, mail/inbox, internal database/KV store |

## Live Cross-Host Verification

Cross-host LAN testing verified interoperability between two hosts (`darwin/arm64` and `linux/amd64`) across IPv4 multicast, IPv6 link-local multicast, `--net-key` fail-closed silent drop, and native QUIC auto-dial. That verification caught and fixed two Linux-specific issues in `0cd5557`: moving multicast to dedicated port `7356` and preserving the IPv6 link-local interface `Zone` (`%eth0`).

```text
# Representative cross-host output (RFC 5737 / RFC 3849 documentation addresses):
peer-linux log (--ctrl :7357 --mcast --mcast6):
  [ipvp-node [::]:7357] discovered LAN peer 192.0.2.10:7357 via multicast
  [ipvp-node [::]:7357] discovered LAN peer [fe80::1%eth0]:7357 via multicast

peer-darwin -> peer-linux (zero --peers, --net-key, QUIC):
  Without --net-key  -> record not found (fail-closed silent drop verified)
  With --net-key     -> [connected & pinned] ipvp://api.<zone_id> via v4 192.0.2.20:7361
                        hello from verified ipvp://api.<zone_id> (proto=quic, alpn=ipvp/1)

Deployed binary: ipvp 0.5.0 (d8d344b) · doctor 6/6 [OK]
```

## Quality Gates, Coverage & Module Layout

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
```

| Gate / Tool | Result | Measured Evidence (v0.5.0) |
|---|---|---|
| `gofmt` & `go vet` | CLEAN | 0 formatting diffs, 0 vet diagnostics across 23 Go files |
| `go test -race -cover` | PASS | 36/36 test functions passing in `4.491s`, 0 data races, `52.6%` weighted mean coverage |
| `speedup scan` | 0 FINDINGS | 23 files scanned after v0.5.0 (all 7 earlier `SPD-ALLOC-003` resolved) |
| `l0-graph check` | PASS | 0 cycles, 0 uncovered hotspots |
| `slopless` | 0 ERRORS | 4 `[VBC-059]` file-length advisories (`ipvp_test.go`, `node.go`, `main.go`, `wire.go`) |
| `lizard` | CCN <= 30 | `over_ccn_30: 0` (reduced from 3; `ResolveNameWithCipher` `58 -> 27`) |
| `gitleaks` & hygiene | CLEAN | 0 secrets committed, 0 tracked junk (`*.key`, `*.netkey` gitignored) |
| `code-metrics` (20 cats) | `57.1 / 100` | Baseline at `cd7fd68` (125 admitted, 0 rejected); all 10 high-priority fixes merged in `ded4eac` |

### Core Module Inventory (Measured Coverage & LoC)

| File | LoC | Stmt Cov | Responsibility |
|---|---:|---:|---|
| `hosts.go` | 124 | 90.2% | Hot-reloading `PetnameStore` aliases |
| `kbuckets.go` | 120 | 90.0% | Thread-safe 256-bucket Kademlia routing table (`kBucketSize = 20`) |
| `dns_bridge.go` | 258 | 89.2% | Strict RFC 1035 DNS bridge (`A`/`AAAA`/`SRV`/`TXT` on `:5354`) |
| `tls_pin.go` | 168 | 87.0% | TLS 1.3 TCP server/client with constant-time Ed25519 pinning and Happy Eyeballs |
| `cache.go` | 230 | 84.3% | Monotonic `seq` cache, revocation tombstones, TTL pruning |
| `wire.go` | 730 | 82.5% | Fixed 10B header, TLV codec, opaque Ed25519 envelopes, delegation verification |
| `node.go` | 948 | 81.7% | UDP control plane, dual-stack multicast (`%iface`), `CHALLENGE`, `PONG` nonce, grace window |
| `netkey.go` | 151 | 81.4% | AES-256-GCM seal/open (`AAD="IPVP-NET-V1"`), ±60s skew, blind HMAC hashing |
| `zone_revoke.go` | 118 | 78.2% | Parent-signed child-zone revocation (`EnvZoneRevocation = 0x03`) |
| `resolver_install.go` | 79 | 77.8% | Dry-run-first OS resolver config generator (macOS/Linux) |
| `relay.go` | 160 | 73.5% | Blind DERP-lite UDP WAN relay (`:7359`) |
| `quic_pin.go` | 106 | 71.4% | Native QUIC transport (`alpn=ipvp/1`) with constant-time Ed25519 pinning |
| `state.go` | 116 | 65.6% | Signed state persistence and reload tamper skipping |
| `proxy.go` | 175 | 60.9% | Pinned HTTP and HTTPS `CONNECT` local proxy (`:7380`) |
| `term.go`, `config.go`, `ports.go`, `metrics.go` | 466 | 6.5–57.9% | TTY/`NO_COLOR` ANSI helpers, `~/.ipvp/config`, port registry, `/status` & `/metrics` |
| `dx.go`, `integrations.go`, `main.go` | 1,683 | 6.3–18.5% | `init`, `doctor`, `up`, `pair`, `qr`, `mcp-bridge`, `announce-host`, `export-caddy`, CLI dispatch |
| `ipvp_test.go`, `v05_test.go` | 1,999 | tests | 36 unit, integration, concurrency, and negative break-tests |

## Known Boundaries & Roadmap

1. **WAN relay live verification**: deploy a public EU VPS running `ipvp relay --listen :7359` to test cross-NAT traversal end-to-end.
2. **File-length refactor**: split the 4 files exceeding 500 LoC (`ipvp_test.go`, `node.go`, `main.go`, `wire.go`) to clear the remaining `slopless [VBC-059]` advisories.
3. **Distribution**: publish signed release tags and a Homebrew tap formula when taking the repository public.
4. **Audit delta**: re-run the full 20-category `code-metrics` audit against `v0.5.0` to measure improvement over the `57.1 / 100` baseline.

## Contributing, Security & License

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Security disclosures: see [SECURITY.md](SECURITY.md).
- License: [MIT](LICENSE).
