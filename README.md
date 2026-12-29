# IPVP v0.15.0

[![CI](https://github.com/fabriziosalmi/ipvp/actions/workflows/ci.yml/badge.svg)](https://github.com/fabriziosalmi/ipvp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fabriziosalmi/ipvp)](https://github.com/fabriziosalmi/ipvp/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)

Decentralized dual-stack (IPv4/IPv6 + explicit per-service port) naming and transport protocol with offline-shared AES-256-GCM network admission, multi-hop Ed25519 delegation, parent-signed zone revocation, 256-bucket Kademlia routing, and mandatory TLS 1.3 / native QUIC public-key pinning.

`Go 1.26` · `Ed25519` · `AES-256-GCM` · `TLS 1.3` · `QUIC (alpn=ipvp/1)` · `140 tests + 11 fuzz targets (-race)` · `84.3% coverage` · `71 Go files (<= 490 LoC)`

## Table of Contents

1. [Overview & Architecture](#overview--architecture)
2. [Design Invariants & Comparison](#design-invariants--comparison)
3. [Threat Model](#threat-model)
4. [Real-World Use Cases](#real-world-use-cases)
5. [Quick Start](#quick-start)
6. [Binary Wire Format & Envelopes](#binary-wire-format--envelopes)
7. [Resolution & Delegation Flow](#resolution--delegation-flow)
8. [CLI Reference (31 Subcommands)](#cli-reference-31-subcommands)
9. [Preferred Port Registry](#preferred-port-registry)
10. [Live Cross-Host Verification](#live-cross-host-verification)
11. [Quality Gates, Coverage & Module Layout](#quality-gates-coverage--module-layout)
12. [Known Boundaries & Roadmap](#known-boundaries--roadmap)

## Overview & Architecture

IPVP needs no central DNS hierarchy, domain registrar, or Certificate Authority: every root identity is anchored directly to a self-certifying Ed25519 public key (`zone_id = base32(sha256(pubkey)[:10])`). Services publish opaque, signed binary TLV records carrying explicit `(family, ip, port, priority, weight)` endpoints, optional multi-hop delegations, and mandatory target public keys verified in constant time during TLS 1.3 and native QUIC handshakes.

![IPVP v0.15.0 two-lock architecture](docs/assets/architecture.svg)

### Minimal Dependencies

- Go `1.26` standard library (`crypto/ed25519`, `crypto/aes`, `crypto/cipher`, `crypto/tls`, `crypto/subtle`)
- `github.com/quic-go/quic-go v0.67.0` (native QUIC transport with Ed25519 pinning)
- `rsc.io/qr v0.2.0` (scannable Unicode terminal QR codes)

## Design Invariants & Comparison

| Invariant | Mechanism Enforced in Code | Threat Mitigated |
|---|---|---|
| **Verify the bytes, not a re-encoding** | The Ed25519 signature covers `[kind][body_len][body]` verbatim; TLVs are decoded with strict length checks and duplicate singleton tags rejected, and nothing is trusted or stored until the signature verifies (`wire.go`, `records.go`). | Parser differentials and forged headers |
| **Reachability before admission** | A peer enters the routing table, and receives the cache, only after echoing a random PING nonce; a valid signed STORE, a PING on the multicast group, or under a net_key a unicast PING from an unknown address triggers one PING, never an insert (`node_handlers.go`, `node.go`). | Routing-table poisoning and cache floods towards spoofed UDP sources |
| **Peers expire** | A peer is seen only when it echoes a PING nonce; every 30s the node PINGs a peer not seen for 30s and drops one not seen for 120s. A full bucket gives a live newcomer the place of an entry never seen or silent for 60s, never of one seen within 60s. Only peers seen within 120s are saved; configured `--peers` are never dropped or saved; live peers come first when a record is stored or a peer referred; `/status` counts live peers only (`kbuckets.go`, `peers.go`). | Dead addresses kept, saved and referred, and filling buckets until live devices are refused |
| **Fail-closed admission** | When `--net-key` is active, unencrypted, tampered, or >±60s skewed packets are silently dropped with zero reply (`netkey.go`), and a node opens each sealed datagram once (`replay.go`). | Active probing by non-members; replay of captured datagrams |
| **Zero CA dependency** | Peer TLS 1.3 and QUIC certificates verified by constant-time Ed25519 raw public-key comparison (`tls_pin.go`, `quic_pin.go`). | CA compromise, DNS hijacking, and MITM proxies |
| **Monotonic revocation** | Cache rejects older `seq` numbers and keeps expired records as seq high-water marks for 24h+300s; nodes withhold records under a revoked zone and return the `ZoneRevocation` instead; the resolver collects answers for a `120ms` grace window and rejects tombstoned or zone-revoked records (`cache.go`, `resolver.go`). | Split-brain replay of stale signed records |

| Dimension | IPVP v0.15.0 | DNS + TLS / PKI | mDNS / Avahi | Tailscale / MagicDNS |
|---|---|---|---|---|
| **Root of trust** | Self-certifying Ed25519 pubkey | ICANN + public CAs | None (LAN trust) | Central coordination server |
| **Service port** | Explicit in signed TLV record | Separate SRV (rarely enforced) | Local SRV (unsigned) | External / user-managed |
| **Private admission** | Offline AES-256-GCM + blind hash | None (public zone) | None (open LAN) | SSO / control-plane ACL |
| **Transport pinning** | Mandatory constant-time Ed25519 | CA chain + optional DANE | None | WireGuard Noise tunnel |
| **Zone revocation** | Parent-signed `Env 0x03` | NS removal + TTL wait | N/A | Control-plane device drop |
| **WAN NAT relay** | Optional self-hosted blind UDP relay, cookie-verified membership | Direct public IP required | LAN link-local only | Managed DERP fleet |

## Threat Model

This section states what the code enforces today and what it does not. It has not been reviewed by a third party. Every number below comes from a test in the repository.

### Attackers considered

1. **Off-path host** that can send UDP with a forged source address to any IPVP port.
2. **On-path observer**: a host on the same LAN, or the operator of a relay, that sees datagrams.
3. **Open-network peer** (no `--net-key`): signs records for its own zones and answers queries.
4. **Holder of a delegated child-zone key** that should stop being trusted.

### What the code enforces

| Property | How | Evidence |
|---|---|---|
| A record is accepted only as signed by its zone key | Ed25519 over the exact bytes; the name must end in the root `zone_id`; a child zone needs a delegation chain of at most 4 hops whose labels form the name suffix | `TestEverySingleByteTamperIsRefused`: every single-byte change (3 masks) and every truncation of a record, a delegation and a zone revocation is refused, 2908 variants; `FuzzServiceRecord`, `FuzzDelegation`, `FuzzZoneRevocation` |
| No rollback of a name | `seq` per name only grows; expired records stay as `seq` high-water marks for 24h+300s | `TestLiveRevocationGossipAndReplayBlock`, `TestPruneKeepsSequenceHighWaterMark` |
| The dialed service holds the published key | TLS 1.3 and QUIC compare the peer Ed25519 key with `target_pubkey` or `next_target_pubkey` in constant time; no CA is consulted | `TestDualKeyRotationPinning`, `tls_pin.go`, `quic_pin.go` |
| Non-members get nothing back (`--net-key`) | AES-256-GCM over every control datagram; anything that does not open is dropped without a reply; names travel as `HMAC-SHA256(net_key, name)` | `TestNetKeySilentDropReplayAndBlindDHT`, `FuzzNetCipherOpen` |
| A sealed datagram is answered once (`--net-key`) | The node remembers the nonce of every sealed datagram it opened for 120 to 240s, which covers the ±60s timestamp window; a second copy is dropped and counted in `replays_dropped`; at 65536 remembered nonces new datagrams are refused (`replay_cache_full`) rather than a nonce forgotten early | `TestNodeAnswersASealedDatagramOnce`, `TestReplayCacheKeepsEveryNonceAsLongAsItCanOpen`, `TestReplayCacheFailsClosedWhenFull` |
| No routing-table entry, and no cache push, for an unproven address | A peer is admitted only after echoing a random 8-byte PING nonce; a STORE or a multicast PING from an unknown address gets one PING of the same size, and so does a unicast PING under a net_key (it opened under the key and passed the replay cache); without a net_key a unicast PING gets the PONG only | `TestMulticastPingIsAnsweredByOneProbeOnly`, `TestAPingFromAStrangerIsAnsweredWithAPingUnderANetKeyOnly`, `FuzzNodeDatagram` |
| A peer that stops answering leaves the table and is not saved, and cannot crowd out a live device | Dropped 120 to 150s after its last PONG; full buckets make room only for a live peer; seeds kept; loaded peers live only once they answer | `TestStalePeersM1ADeadPeerIsDroppedAndNotSaved` to `M5`, `TestPeerLivenessN1` to `N7` (`stale_peers_test.go`) |
| No reply is larger than the request from an unproven address (`--strict-token`, on by default) | `FIND_RECORD` and `FIND_NODE` require a stateless token bound to the caller IP; a PING shorter than the PONG is dropped; the resolver answers the challenge on its own, at the cost of one extra round trip per new address | `TestStrictTokenRepliesAreNoLargerThanRequests`, `TestStrictTokenIsOnByDefault`, `FuzzNodeDatagram` |
| A hostile answer cannot steer the resolver | Referrals are literal unicast `ip:port` only (no DNS lookup), at most 8 per answer and 64 addresses per resolution; a record is kept only if its name hashes to the name asked | `TestReferralsAreLiteralAndBounded`, `FuzzResolverResponse` |
| The relay is not an amplifier | Membership needs a cookie bound to source address and minute; no reply is larger than the packet that caused it; nothing is delivered back to the sender | `TestBlindRelayCapsGroupSize`, `FuzzRelayPacket` |
| Only net_key holders reach an exposed service (`ipvp expose`) | The endpoint offers only ALPN `ipvp-expose/1`; right after the handshake the client sends `HMAC-SHA256(subkey(net_key), TLS exporter)`, so a proof read on one session opens no other; nothing is dialed upstream before the check; the upstream is a loopback `ip:port`; at most 128 connections at once, 10s to finish handshake and proof | `TestExposeRefusesClientsWithoutTheNetKey`, `TestExposeCapsConcurrentConnections`, `TestExposeUpstreamMustBeLoopback` |

Fuzzing: the 11 targets in `fuzz_test.go` ran 45s each with 4 workers on darwin/arm64 on the code of release commit `c56184a`, 2.2M to 2.7M executions per target (27.1M in all), 0 failures. Their seeds also run as ordinary tests in CI. With the short-PING check removed, `FuzzNodeDatagram` finds the 10-byte request that gets a 20-byte reply in under 1s when the Go cache already holds its corpus (3 runs of 3). From an empty `GOCACHE` it found it in 2 runs of 3, after 7s and 12s, and missed it within 30s once. Run one with `go test -run '^$' -fuzz '^FuzzServiceRecord$' -fuzztime 60s .`

### What it does not protect

- **The pairing URI is the network.** Whoever holds `net_key` is a full member: it reads every control datagram and can inject any of them. There are no per-member keys; removing a member means a new `net_key` on every node (`netkey`, then `pair` everywhere).
- **Replay across a restart or across nodes.** The replay cache is in memory and per node: a node that restarts opens again, once, a datagram it had opened in the last 60s, and a datagram captured on its way to one node can be replayed once to another node of the same network. Replayed STOREs are no-ops (equal `seq`); a replayed PING is answered with a PONG of the same size; a replayed `FIND_RECORD` that carries a token is answered only to the address the token was issued to, and one without a token gets a challenge.
- **Amplification with `--strict-token=false`.** Turning the token off makes a `FIND_RECORD` from any source get the record: measured with the v0.7.2 binary, where off was the default, a 42-byte query got 255 bytes back and a 78-byte sealed one 291, for a record with one endpoint; answers can reach the 1200-byte cap. With the token on, the same queries get a 26-byte challenge (62 bytes sealed). A `~/.ipvp/config` written by an older `ipvp init` says `strict_token = false` and keeps the token off; `ipvp doctor` warns about it.
- **`ipvp expose`.** Admission is by network, not by member: every holder of the net_key reaches the service, and the service sees connections from `127.0.0.1`. With `--public` anyone who resolves the name reaches it. Clients without this change (v0.8.1 and older) do not send the proof: they get an HTTP 426 that says to upgrade, measured through a v0.8.1 proxy, and never reach the service. The endpoint relays bytes: an HTTP service sees `Host: <service>.<zone_id>`, which a dev server that checks `Host` may reject.
- **Traffic analysis.** Sizes, timing and peer addresses are visible to an on-path observer. A relay operator sees which addresses share a group token. In an open network the lookup key is `SHA-256(name)`, so a known `zone_id` lets anyone test guessed names.
- **Cache pressure in an open network.** Anyone can sign records and zone revocations for zones of their own, and keys cost nothing, so both tables (4096 records, 1024 zone revocations) can be filled. A full table makes room instead of refusing (`cache_evict.go`). The record cache drops the record stored longest ago that this node did not publish and that no lookup used in the last 10 minutes; a record that goes is asked for again at the next lookup, and its seq high-water mark goes with it. The zone revocation table drops expired revocations, then the oldest one that cuts no cached record. A zone revocation lasts 24 h 10 min after it was signed, as long as any delegation it cuts can (`TTL <= 86400s`, plus the clock skew both ways); a parent can then delegate the same label again. Under a flood, records and revocations no one here uses are churned out; a node whose own records or in-use records fill the cache still refuses new ones (roadmap item 3).
- **Root key loss or theft.** The `zone_id` is the key: there is no recovery and no revocation above the root. A compromised child zone is cut by its parent with a `ZoneRevocation`, which spreads by gossip only; a node that never receives it serves the child until its delegation expires (at most 24h).
- **Clocks.** Freshness assumes clocks within 60s (`net_key`) and 300s (record `issued_at`).
- **The local machine.** Keys are files with mode 0600; a local administrator or malware on the host has them.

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

# 7. Publish a service that already runs here (a web app on 127.0.0.1:3000), then open it
#    through the pinned proxy of ipvp up; only holders of the net_key can connect
ipvp expose --service web --to 127.0.0.1:3000
curl -x http://127.0.0.1:7380 http://web.<zone_id>.ipvp/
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
| `MsgPing` | `0x01` | Client -> Peer | 8-byte random nonce + 2-byte control port; a shorter PING is dropped. Replies suppressed if `--net-key` fails. Under a net_key, a PING from an unknown address is answered with a PONG and a PING of the node's own. |
| `MsgPong` | `0x02` | Peer -> Client | Echoed nonce. Client rejects replies missing from 30s pending nonce map. |
| `MsgChallenge` | `0x03` | Peer -> Client | Stateless 16-byte anti-amplification token bound to client IP, asked for `FIND_RECORD` and `FIND_NODE` under `--strict-token` (on by default). |
| `MsgAnnounce` | `0x10` | Origin -> Peers | Signed `ServiceRecord`, tombstone (`ttl=0`), or `ZoneRevocation` gossip broadcast. |
| `MsgStore` | `0x11` | Peer -> Peer | Replicates verified envelope into peer cache (monotonic `seq` enforced). |
| `MsgFindRecord` | `0x12` | Client -> Peer | 32-byte lookup hash (`SHA-256(name)` or blind `HMAC-SHA256(net_key, name)`) + optional 16B token. |
| `MsgRecordResp` | `0x13` | Peer -> Client | Matching active record, revocation tombstone, zone revocation, or peer referrals. |
| `MsgFindNode` | `0x14` | Client -> Peer | 32-byte target Kademlia node ID for iterative routing lookup + optional 16B token (required under `--strict-token`, on by default). |
| `MsgNodeResp` | `0x15` | Peer -> Client | Up to 8 XOR-closest peers from the 256-bucket Kademlia table (`kbuckets.go`). |

### Signed Envelope Kinds & Hard Caps

| Envelope Kind | Byte | Signer | Constraints & Semantics |
|---|---:|---|---|
| `EnvServiceRecord` | `0x01` | Leaf zone key | FQDN, monotonic `seq`, `TTL <= 86400s` (24h cap), `skew <= 300s`, max **16** dual-stack endpoints (`port > 0`), mandatory `target_pubkey`, optional `next_target_pubkey` for dual-key rotation, embedded delegation chain. |
| `EnvDelegation` | `0x02` | Parent zone key | Binds `child_label` (`[a-z0-9-]{1,63}`) to `child_pubkey`. Hard-capped at **4 hops** (`MaxDelegationDepth = 4`). |
| `EnvZoneRevocation` | `0x03` | Parent zone key | Parent-signed revocation of `(parent_pubkey, child_label)`. Invalidates all descendants beneath that branch without needing child private keys (`zone_revoke.go`). |

A record travels whole in one datagram (`MaxDatagram = 1200`): in a STORE, an ANNOUNCE and the answer to a `FIND_RECORD`, which wraps it in a TLV and is 3 bytes larger, sealed under the net_key when there is one (`fit.go`). The two caps together allow records that do not fit: under 4 delegations and `--net-key`, 8 IPv6 endpoints make a 1193-byte answer and 16 make 1401. A publisher checks before it signs. Endpoints the user lists (`serve-demo`, `rotate`, `expose --endpoints`) are published as listed or refused at start, with the number that fits. Endpoints found on the host (`expose`, `announce-host`) are cut from the end of the list, the least preferred, to 16 and then until the record fits, and the log names the ones left out; a root-zone record with 16 IPv6 endpoints and a 3-letter label makes a 693-byte answer, so there only the count cuts.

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

A lookup from this machine that the node cannot answer from its cache makes the node ask around before it answers, under a net_key only (`lookup.go`). It sends the `FIND_RECORD` through the relay group and to the IPv4 and IPv6 multicast groups it listens on. Through the relay a query needs no token, since the address is the relay's and the sender opened under the net_key, and only a member that holds the record answers. On a group a member answers with a challenge first, and the node asks again with the token. The answer is stored as a STORE would be, and the local client gets it as soon as it arrives, or after 500 ms with what the node has. A name no one holds is therefore reported missing later: after 653 ms through a node on a relay (3 runs on loopback), against 151 ms through a node with no relay. A query that arrives from the network never makes the node ask in turn. The resolver waits up to 800 ms after its last query for a peer that has not answered yet.

## CLI Reference (31 Subcommands)

### Getting Started
| Command | Purpose & Key Flags |
|---|---|
| `ipvp init [--dir ~/.ipvp] [--private] [--force]` | Bootstrap `root.key`, optional `mesh.netkey`, and `~/.ipvp/config` (`0600`). |
| `ipvp id [--key <f>] [--net-key <f>] [--json]` | Print this machine's `zone_id`, public key, `net_id` and local ports; `--json` prints one object for programs. It prints no secret: no private key, no net_key, no pairing URI. |
| `ipvp doctor [--ctrl <a>] [--dns <a>] [--proxy <a>] [--metrics <a>] [--net-key <f>] [--state <f>]` | Check IPv6 loopback, the four ports, IPv4 multicast, net_key, state, and petnames; defaults come from `~/.ipvp/config`, exit 1 if a configured file is invalid. When an ipvp daemon already answers on the metrics address, it says so. |
| `ipvp up [--relay <host:port>]` | Run unified daemon (`node` + `dns-bridge` + `proxy` + `metrics`, optional relay link) reading `~/.ipvp/config`. One runs per machine: when its control port is taken it stops at once (exit 1) and names what holds it, an ipvp daemon whose `/status` answers on the same metrics address (the IPVP app or another `ipvp up`, which `ipvp ls`, `ipvp status` and `ipvp expose` use) or another program, with the `lsof` command that finds it. A port held in IPv4 only counts as taken: on macOS the dual-stack bind of `:port` would otherwise succeed and IPv4 datagrams would reach the other program. |
| `ipvp ls [--addr 127.0.0.1:7358] [--json]` | List the services the running node knows, grouped by device (the `root_zone`, the zone_id of the key that publishes them), from `GET /services`; `--json` prints that JSON. Revoked, expired and zone-revoked records are left out. |
| `ipvp status [--addr 127.0.0.1:7358]` | Print live counters dashboard from `/status`. |
| `ipvp version` / `ipvp help` | Print version/commit or grouped command summary. |

### Services & Network
| Command | Purpose & Key Flags |
|---|---|
| `ipvp serve-demo --key <k> --service <lbl> [--proto tls-tcp\|quic] [--listen <ip:port>] [--mcast] [--net-key <f>]` | Serve a pinned demo endpoint (defaults to preferred port/proto). |
| `ipvp expose --service <lbl> --to 127.0.0.1:<port> [--listen :0] [--endpoints <csv> \| --tailnet] [--net-key <f> \| --public]` | Publish a service that already runs on this machine: a pinned TLS 1.3 endpoint with the zone key in front of a loopback `ip:port`. With a net_key only its holders connect; without one it starts only with `--public`. It publishes the default-route address of each family; `--endpoints` chooses others. `--tailnet` adds this host's Tailscale addresses (100.64.0.0/10, fd7a:115c:a1e0::/48) to the ones it finds. Found addresses are looked at every 5 s and a new set is published at once, as after a move to another network; the ttl/2 refresh follows the wall clock, so a machine that slept publishes as soon as it wakes. |
| `ipvp resolve --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Resolve and verify full Ed25519 signature & delegation chain. |
| `ipvp dial --name <svc.zone\|petname> [--mcast] [--peers <csv>] [--net-key <f>]` | Auto-select TLS 1.3 TCP or QUIC with mandatory constant-time pinning. |
| `ipvp node --ctrl :7357 [--mcast] [--mcast6] [--strict-token=false] [--state <f>] [--net-key <f>] [--relay <host:port>] [--metrics-addr 127.0.0.1:7358]` | Standalone UDP control-plane node with `/status` and `/metrics`. `--relay` (requires `--net-key`) joins a blind relay group. |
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
| Local | `metrics` | `7358` | `tcp` | Local `/status` (JSON), `/metrics` (Prometheus) and `/services` (JSON, answered only to a loopback client whose `Host` is `localhost` or a loopback address: 403 otherwise, also when the listener is bound to a LAN address) |
| Local | `proxy` | `7380` | `tcp` | Local HTTP / HTTPS `CONNECT` pinned proxy |
| Service | `web`, `api`, `ws` | `7360–7362` | `tls-tcp` | Web UI, REST/JSON API, WebSocket stream |
| Service | `mcp`, `auth`, `git` | `7363–7365` | `tls-tcp` | MCP agent endpoint, identity/token service, Git endpoint |
| Service | `files`, `media` | `7366`, `7368` | `quic` | File/blob transfer and audio/video streaming |
| Service | `chat`, `mail`, `db` | `7367`, `7369`, `7370` | `tls-tcp` | Messaging, mail/inbox, internal database/KV store |

The IPv6 group joins on the interface that holds the source address of the IPv6, then the IPv4, default route (`mcast6.go`). A point-to-point interface (a VPN or Tailscale `utun` on macOS), a loopback interface and an interface without an IPv6 link-local address are never chosen; without a usable default-route interface, the first usable interface in system order is. A group address with a zone, given with `--mcast6-addr` (for example `[ff02::7357%en0]:7356`), joins on the interface it names. The node logs the interface and the reason. On a MacBook with Tailscale, where v0.13.0 joined on `utun0`, it joins on the wired `en6` that carries the default route; on a Mac mini it joins on `en0`.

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

The v0.7.2 release binaries were verified on 2026-12-24 between two Alpine Linux containers (separate network namespaces on one isolated bridge of a Proxmox VE host, no egress) and a darwin/arm64 laptop that reached the relay over a Tailscale path. Every expectation was written before the run. All held except one about the lab network: the Tailscale subnet router keeps the client's source address, which changed a firewall rule, not IPVP.

```text
# RFC 5737 documentation addresses
node --mcast on both containers:
  A: admitted peer 192.0.2.11:7357 (PONG verified)   under 1s after B started
  B: admitted peer 192.0.2.10:7357 (PONG verified)   4s later
unicast PING from B to A:7356 (20 bytes, advertised port 7358, then 9999):
  -> 1 probe PING of 20 bytes to the advertised port, nothing to the sender, peers unchanged
serve-demo --mcast on A, resolve and dial --mcast on B:
  -> [connected & pinned] ipvp://api.<zone_id> via v4 192.0.2.10:8443 (TLS 1.3 Ed25519 verified)

relay on A, node --relay on B, node --relay on the laptop over Tailscale, serve-demo --peers B:
  laptop: joined relay; resolve -> endpoint v4 192.0.2.11:8443
  capture of the relay port, 46 datagrams: 0 copies of the zone id, of "api.", of the frame
  magic or of the zone public key; the 16-byte relay group header found in 46 of 46 (control);
  largest datagram 305 bytes
```

The v0.13.0 release binary (darwin-arm64, hash checked against `SHA256SUMS`) was verified on 2026-12-29 between two Mac mini M4 on one LAN (macOS 26.4.1, `en0` with a link-local IPv6 address only), each node with its own temporary `HOME` and one shared test `net_key`. The predictions were written before the run; all four held.

```text
# RFC 5737 / RFC 3849 documentation addresses
node --mcast6 only, on both hosts:
  A: admitted peer [fe80::b%en0]:27357 (PONG verified)   within 2s of the second start
  B: admitted peer [fe80::a%en0]:27357 (PONG verified)
serve-demo --service files --proto quic on A, stored to A's node:
  B's node stored the record by gossip over the link-local peering   under 0.5s
  dial on B through B's node, --net-key -> [connected & pinned] ipvp://files.<zone_id> via v4 192.0.2.10:27366
                                           (QUIC / TLS 1.3 Ed25519 verified, proto=quic, alpn=ipvp/1)
  dial on B, no --net-key                -> record not found
announce-host --mcast --once on A, B's node with --mcast:
  B's node stored mcp.<zone_id> from 192.0.2.10 (IPv4 multicast, endpoints=3)   resolve on B 0.34s later
  -> endpoint v4 192.0.2.10:27363 among the three
delegation root -> staging, serve-demo under staging.<zone_id> on A, resolve on B -> endpoint v4 192.0.2.10:27361
revoke-zone sent to A's node only:
  B's node counts 1 zone revocation 0.17s after revoke-zone returned
  resolve on B -> record "api.staging.<zone_id>" withheld by peers: its zone was revoked by its parent (exit 1)
```

## Quality Gates, Coverage & Module Layout

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
```

| Gate / Tool | Result | Measured Evidence (2026-12-29, Go code of release commit `c56184a`) |
|---|---|---|
| `gofmt` & `go vet` | CLEAN | 0 formatting diffs, 0 vet diagnostics across 71 Go files |
| `go mod tidy` | CLEAN | No drift in `go.mod` / `go.sum`; drift-checked on every CI run |
| `staticcheck` | CLEAN | 0 issues |
| `go test -race -cover` | PASS | 140/140 test functions and the seeds of 11 fuzz targets, 0 data races, `84.3%` statement coverage (3411/4048, CI floor: `80%`); 3 consecutive `-count=3` runs green |
| Fuzzing | 0 FAILURES | 11 targets (`fuzz_test.go`), 45s each with 4 workers on darwin/arm64: see [Threat Model](#threat-model) |
| Break-tests | 124/124 | `python3 scripts/breaktest.py` (run on release commit `c56184a`) disables each fix in turn and requires its regression test to fail: the fixes of v0.7.0 (18), of the public-surface review (4: `doctor` config defaults for net_key and state, `serve-demo --mcast` control address both ways), of the threat-model review (8: multicast admission, cache push on PONG, literal referrals, per-answer and per-resolution referral caps, short PING, `FIND_NODE` token, and the short PING again with `FuzzNodeDatagram` alone, 30s), of the replay cache and token default (7), the `replay:` line of `ipvp status` (1), `ipvp expose` (17: proof checked, keyed by the net_key and bound to the TLS session; refused clients never piped; server ALPN; `--public`; loopback upstream; connection cap and slot release; client ALPN and proof, sent only to exposed services; every endpoint named on failure; TTL bounds; 426 reply; default-route endpoints; dispatch) the pinned dial results (2), `ipvp id` (2: the public key is derived from the key file, so its private half is never printed; a missing identity is named) `GET /services` (5: expired and zone-revoked records left out, loopback clients only, a foreign `Host` refused, each record's root zone named), peer expiry (12: a silent peer dropped, by the sweep and in the state file; a full bucket makes room only for a live peer and never evicts one seen lately; live peers first in `Closest`; configured `--peers` pinned; only recently seen peers saved; a loaded peer not live until it answers; `/status` counts live peers; the sweep PINGs quiet peers; a quiet known peer is probed when it speaks; `Serve` PINGs loaded peers at start) and an expose that follows its host (5: a new address set published at the next look, a refresh after the machine sleeps, the Tailscale ranges, an unchanged set not published again, the refresh measured on the wall clock) and the PING back to an unknown sender (2: sent under a net_key, so a configured peer gets the records; not sent without one) and an `ipvp up` on a taken control port (7: a running ipvp named instead of the bare bind error; only a taken port explained; an ipvp daemon told apart from another program; a reply without `uptime_seconds` not taken for a daemon; an unspecified metrics host asked on loopback; `doctor` names a running daemon; a port held in IPv4 only refused on macOS) and a record that has to fit one datagram (5: listed endpoints that do not fit refused; found endpoints cut until the record fits; the `FIND_RECORD` answer has to fit too; more found addresses than a record carries cut to the max; the refresh compares found addresses with found ones) and tables that make room (12: a full zone revocation table makes room; a revocation that cuts a cached record kept; a revocation older than every delegation it cuts refused; an expired revocation stops cutting and is pruned; a full record cache evicts instead of refusing; a record the node publishes never evicted; a record a lookup used lately kept; local and peer lookups mark the record used; the node stores what it publishes as its own; a refresh keeps the mark) and lookups that ask around (5: a miss asked across the relay; no token through the relay; an answer to a lookup under way stored; only a member that holds the record answers through the relay; the resolver waits for a peer that answers late) and the IPv6 multicast interface (4: never a point-to-point interface; the default-route interface first; an interface without an IPv6 link-local address passed over; a zone in the group address names the interface) and the library entry points of the iOS app (3: commands print to the app's log; they keep their files under the app's home; an empty command line refused) and an `ipvp up` that stops as a whole (3: its bridges end when the control loop ends; a second start refused; the end of the control loop reported) and configured peers admitted (2: a seed's first answer admits it and sends it the cache; a seed back after 120 s of silence admitted again). Every guarding test passes on the intact tree first; all fail on their assertion except the relay net-key check and the app's empty command line, whose removals fail with a panic |
| `govulncheck` & `gosec` | CLEAN | 0 known Go vulnerabilities; `gosec -severity high -confidence medium -exclude=G115` clean (as in CI; G115 integer-conversion warnings are excluded, 30 at this commit) |
| `speedup scan` | 0 FINDINGS | 75 files scanned |
| `slopless *.go` | CLEAN | 0 errors, 0 warnings (largest file `stale_peers_test.go`, 483 LoC) |
| `lizard -C 30` | CLEAN | Non-test code; highest cyclomatic complexity `cmdServeDemo` (26). One test function, `TestValidationAndStateCorruptionEdges`, measures 34 |
| `gitleaks` | CLEAN | 0 secrets in history (`*.key`, `*.netkey` gitignored) |

### Statement Coverage by Module

Rendered from `coverage.out` by `scripts/coverage_svg.py`; the release workflow regenerates it for every tag.

![Statement coverage per Go file](docs/assets/coverage.svg)

### Core Module Inventory (71 Go Files, <= 490 LoC Each)

| File(s) | Responsibility |
|---|---|
| `wire.go`, `records.go` | Fixed 10B header, TLV codec, opaque Ed25519 envelopes, `Delegation` & `ServiceRecord` verification |
| `node.go`, `node_handlers.go`, `resolver.go`, `ratelimit.go`, `mcast6.go`, `lookup.go`, `fit.go` | UDP control plane, multicast (`%iface`) and the choice of the IPv6 multicast interface, `CHALLENGE`, `PONG` nonce, grace window, per-IP token bucket, lookups that ask the relay and multicast groups on a miss, records cut to fit one datagram |
| `netkey.go`, `replay.go`, `zone_revoke.go`, `kbuckets.go`, `cache.go`, `cache_evict.go` | AES-256-GCM admission (`AAD="IPVP-NET-V1"`), replay cache, blind hashing, zone revocation, 256-bucket Kademlia, monotonic cache that makes room when full |
| `tls_pin.go`, `quic_pin.go`, `expose.go`, `relay.go`, `relay_client.go` | Constant-time Ed25519 pinning on TLS 1.3 TCP & native QUIC, Happy Eyeballs, `expose` admission, blind relay (`:7359`) and the node's relay membership |
| `dns_bridge.go`, `proxy.go`, `resolver_install.go` | Strict `*.ipvp` DNS (`:5354`), pinned HTTP/`CONNECT` proxy (`:7380`), dry-run-first OS resolver config |
| `hosts.go`, `config.go`, `ports.go`, `metrics.go`, `state.go`, `term.go` | Hot-reloading `PetnameStore`, `~/.ipvp/config`, port registry, `/status` & `/metrics`, persistence, ANSI helpers |
| `services.go` | `GET /services` (loopback clients only) and `ipvp ls` |
| `peers.go` | Peer admission, liveness sweep (PING quiet peers, drop silent ones) and the live-peer count |
| `main.go`, `cmd_keys.go`, `cmd_net.go`, `cmd_expose.go`, `cmd_id.go`, `dx.go`, `already.go`, `integrations.go` | CLI dispatch, key/zone commands, network commands, a taken control port explained, `init`/`doctor`/`up`/`qr`/`mcp-bridge`/`announce-host`/`export-caddy`/`expose` |
| `up.go` | `ipvp up`: the node and its bridges, which all stop together, on a signal, on a stop from the app, or when the control socket fails |
| `embed.go`, `ios_export.go` | The library entry points of the iOS app (`-buildmode=c-archive`, `GOOS=ios` only): the app passes its home directory, a log file and a command line as JSON, and stops and restarts `up` in its process |
| `wire_test.go`, `net_test.go`, `security_test.go`, `features_test.go`, `dx_test.go`, `v05_test.go`, `v07_test.go`, `relay_proxy_test.go`, `public_surface_test.go`, `expose_test.go`, `expose_follows_test.go`, `ping_back_test.go`, `already_test.go`, `dial_test.go`, `id_test.go`, `services_test.go`, `cli_coverage_test.go`, `daemons_coverage_test.go`, `edges_cov_test.go`, `threat_test.go`, `replay_test.go`, `stale_peers_test.go`, `fit_test.go`, `cache_evict_test.go`, `lookup_test.go`, `mcast6_test.go`, `embed_test.go`, `up_test.go`, `fuzz_test.go` | 140 unit, integration, concurrency, CLI, daemon, and negative break-tests, and 11 fuzz targets |

## Known Boundaries & Roadmap

Done in this cycle:

- **Relay client**: `node --relay` / `up --relay` join a blind relay group; verified end to end on loopback and in `TestRelayConnectsIsolatedNodes`.
- **Relay hardening for public hosting**: cookie-verified membership, per-group and global caps, member-only forwarding, amplification factor 1.
- **Homebrew tap**: [`fabriziosalmi/homebrew-ipvp`](https://github.com/fabriziosalmi/homebrew-ipvp) installs v0.14.0 (`brew upgrade` from v0.13.0, `brew test` and `brew audit --strict --online` pass; the v0.7.1, v0.7.2, v0.8.0, v0.8.1, v0.9.0, v0.9.1, v0.10.0, v0.11.0, v0.12.0, v0.12.1, v0.13.0 and v0.14.0 formulas were bumped by hand with `scripts/bump_formula.py`, because `HOMEBREW_TAP_TOKEN` is not set yet). The tap is the only copy of the formula.
- **Threat model and fuzzing**: the [Threat Model](#threat-model) section, 11 fuzz targets on every network decoder, and four fixes found while writing them: a PING on the multicast port no longer admits its sender or pushes the cache, resolver referrals are literal addresses and bounded, a PING shorter than its PONG is dropped, and `FIND_NODE` asks for the `--strict-token` token.
- **Lab run of v0.7.2**: the multicast discovery handshake, the probe that answers a unicast PING, `serve-demo --mcast` and the relay over a Tailscale path, verified between two containers and a laptop (see [Live Cross-Host Verification](#live-cross-host-verification)).
- **Replay cache and `--strict-token` by default**: a node answers each sealed datagram once, and `FIND_RECORD` and `FIND_NODE` from an unproven address get a 16-byte challenge unless `--strict-token=false`. Measured against real binaries on localhost: a 78-byte sealed `FIND_RECORD` sent three times got 3 answers (873 bytes) from v0.7.2 and 1 answer (a 62-byte challenge) now; a 42-byte open-network `FIND_RECORD` got 255 bytes from v0.7.2 and 26 now.
- **`ipvp expose`**: a service that already runs on the machine is published behind a pinned endpoint. Measured on a laptop with the binaries of PR #28: a plain `python3 -m http.server` on `127.0.0.1:18080` answered through `ipvp up`'s proxy; an `openssl s_client` with ALPN `ipvp-expose/1` and a forged proof, and one without ALPN, got 0 bytes; the service logged 1 request, the one that was admitted. The record carries the default-route address of each family, so on that laptop 1 endpoint instead of 5 (Tailscale and OrbStack addresses stay out); a v0.8.1 proxy gets a 426 that says to upgrade. A failed pinned dial now names every endpoint and its error instead of the last one.
- **Pinned dial results**: every TCP and QUIC dial attempt now reports exactly one result. Before, a dial won by its first endpoint left one goroutine running for good (20 dials left 20, so a long-running `ipvp up` proxy kept growing), and a QUIC dial whose context ended while attempts waited for their stagger slot never returned (`TestPinnedDialLeavesNoGoroutineBehind`, `TestQUICDialReturnsWhenTheContextEnds`).
- **`ipvp id`**: prints this machine's zone_id, public key, net_id and ports, and with `--json` the same as one object for programs such as a desktop client, without any secret. Measured on a binary of the release commit after `ipvp init --private` in an empty home: 10 fields, 442 bytes, the same zone_id and net_id that `init` printed; `TestIDJSONTellsTheIdentityAndNoSecret` checks that neither the seed, the net_key nor the pairing link appear.
- **`ipvp ls` and `GET /services`**: the services a node knows, grouped by the device that publishes them, for a desktop client and for headless use. Measured with `ipvp up` and `ipvp expose` built from PR #35 in an empty home, metrics bound to `0.0.0.0`: `ipvp ls` listed `web.<zone>` under its device with its one endpoint; a request with `Host: rebind.example` got 403, and one from the laptop's LAN address got 403 on `/services` while `/status` answered 200.
- **Peers expire**: a peer that stops answering PINGs leaves the routing table after 2 minutes, is no longer saved in the state file or handed to other nodes, and a full bucket gives its place to a device that answers. Measured on one host with one `ipvp up` and an `ipvp expose` restarted 5 times on new ports: v0.10.0 counted 12 peers at 30s, still 12 at 180s and 12 after `up` restarted; the build of PR #38 counted 12 at 30s, 2 at 180s and 2 after `up` restarted. Simulated in `TestStalePeersM4RestartsNoLongerCrowdOutNewPeers`: before the fix, after 20, 40 and 80 restarts of one device, 27.9%, 63.5% and 81.8% of new peers were refused; now 0%. v0.10.0 and PR #38 binaries list each other's services in about 0.2s, in both directions.
- **A configured peer gets the records**: a node that knows another only through `--peers` (for example its Tailscale address, with no multicast between them) now gets that node's records, so `ipvp ls` and `GET /services` list its services, as on one LAN. Before, the node answered the PING with a PONG and never PINGed back, so it never admitted the sender: names opened through the proxy, but the list stayed empty. Under a net_key the node now PINGs an unknown sender back; without one it does not. Measured with three nodes over Tailscale only (multicast off, the record naming only the tailnet address): with v0.12.0 the two peers opened the page but listed nothing for 150s; with this change both listed it at once. The node the others name as their peer must run the change: a v0.12.0 node with an updated peer still sends nothing back.
- **Two nodes that name each other as peers get the records at once**: when each node has the other in `--peers` (the desktop app and the iPhone app over Tailscale do), the first PONG of a configured peer now admits it and sends it the cache, and so does its first PONG after 120 s of silence, as from a phone back from the background. Before, a configured peer was in the table before it answered, so its PONG admitted nothing and its records arrived only with the next refresh of each record. `TestNodesThatAreEachOthersConfiguredPeersGetTheirRecordsAtOnce` times out on the previous routing table and passes on this one.
- **ipvp in an iOS app**: `embed.go` and `ios_export.go` (`GOOS=ios`, `-buildmode=c-archive`) let an app link ipvp and run its commands with its own home folder and log: `IpvpRun`, `IpvpStart`, `IpvpStop`, `IpvpRunning`. On an iPhone 16 (iOS 27.3.1) on a cellular network, an app built this way joined a network with `pair` and ran `up --mcast=false` with a Mac as its peer over Tailscale; an earlier test app linked the same way opened a service of a Mac mini through the phone's local proxy, from URLSession and from WKWebView.
- **`ipvp up` stops as a whole**: when the control socket fails under it, as iOS does to the sockets of a suspended app, `up` now ends the metrics server, the proxy, the DNS bridge and the peer sweep with it and frees their ports; before, they kept running. The CLI exits 1 in that case, as it does on startup errors. On the iPhone the node now stops when the app goes to the background and starts again on the same ports when it comes back; with the change above, the Mac's record reached the phone 2 s after the node started, in 2 runs of 2 (44 s and 53 s with a v0.14.0 Mac).
- **An expose follows its host**: every 5 seconds an expose whose endpoints it found itself (no `--endpoints`) looks at this host's addresses again; a new set is published at once with a higher seq, instead of the old addresses staying in the record until the expose restarts. The ttl/2 refresh is measured on the wall clock: a ticker runs on a clock that stops while the machine sleeps, so before, a laptop that slept past the record's TTL waited up to ttl/2 more after waking while the record had expired on the other nodes; now it publishes at its first look after it wakes. `--tailnet` adds this host's Tailscale addresses, so devices of the network that share a tailnet reach the service from another network. Measured on a laptop with the build of this change: without `--tailnet` 1 endpoint (the LAN address), with it 3 (the LAN address, the Tailscale IPv4 and IPv6); `--tailnet` with `--endpoints` is refused. `TestExposeRecordFollowsTheHostToANewAddress` and `TestExposeRecordIsPublishedAgainWhenTheMachineWakesUp` cover the move and the sleep with a stand-in for the addresses and the clock; a real change of network and a real sleep have not been run yet.
- **Release reports**: `release.yml` measures coverage, regenerates `coverage.svg` and builds `IPVP-vX.Y.Z-Technical-Report.pdf`; it stops instead of printing a default number when the measurement is missing, and refuses a tag that differs from `main.Version`. First exercised by v0.7.0 (5 assets plus `SHA256SUMS`, all checksums verified).

Open:

1. **WAN relay behind real NAT**: the relay was verified over a Tailscale path on 2026-12-24, where both ends already reach each other. A relay on a public address, with two nodes behind different NATs and exposed to unsolicited traffic, has not been run yet.
2. **Formula bump automation, first run**: the `bump-homebrew` job in `release.yml` rewrites the tap formula from the published `SHA256SUMS` (`scripts/bump_formula.py`), pushes it, then installs from the tap and checks `ipvp version`. It needs the `HOMEBREW_TAP_TOKEN` secret and has not run on a tag yet.
3. **Open-network cache pressure**: without `--net-key` the tables can still be churned: a full table makes room by dropping what this node uses least (see the threat model), so under a flood a record not looked up in 10 minutes is fetched again at its next lookup. Private networks (`--net-key`) are not exposed to this.
4. **A node detached from its ssh session on macOS**: on macOS 26.4.1, a node started with `nohup` from an ssh session that then closed could not send to the IPv6 multicast group (`sendto: no route to host`) and admitted no peer, in 2 runs of 2. Started from a session that stays open, the same binary admitted its peer in 7 runs of 7. The cause is not measured; a node started by `launchd` has not been tried.

## Contributing, Security & License

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Security disclosures: see [SECURITY.md](SECURITY.md).
- License: [MIT](LICENSE).
