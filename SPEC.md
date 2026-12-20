# IPVP Wire Protocol Specification v0.3 (unofficial)

Derived directly from the current codebase (`wire.go`, `netkey.go`, `cache.go`, `kbuckets.go`, `state.go`, `tls_pin.go`, `quic_pin.go`, `node.go`, `metrics.go`, `dns_bridge.go`, `proxy.go`, `resolver_install.go`).

## 1. Frame Header (UDP Control Plane, big-endian)

Default port: `7357/udp`. IPv4 multicast: `239.255.73.57:7356`. IPv6 multicast: `[ff02::7357]:7356` (dedicated discovery port avoids Linux bind conflict with unicast `:7357`). Max datagram size enforced on send and receive: `1200` bytes.

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | 4 | `magic` | ASCII `"IPVP"` (`0x49 0x50 0x56 0x50`) |
| `4` | 1 | `version` | `0x01` |
| `5` | 1 | `msg_type` | See table below |
| `6` | 2 | `flags` | `0x0000` (reserved) |
| `8` | 2 | `payload_len` | Byte length of following payload |

Message types:
- `0x01` `PING`: `[nonce 8B][ctrl_port 2B BE]`
- `0x02` `PONG`: `[nonce 8B][ctrl_port 2B BE]` (accepted only if nonce matches a pending `PING` within 30s)
- `0x03` `CHALLENGE`: stateless 16-byte token (`SHA-256(secret || ip16 || minute)[:16]`)
- `0x10` `ANNOUNCE`: signed `Envelope`
- `0x11` `STORE`: signed `Envelope`
- `0x12` `FIND_RECORD`: 32B name hash (`SHA-256(name)` or `HMAC-SHA256(net_key, name)`), optionally followed by 16B challenge token under `--strict-token`
- `0x13` `RECORD_RESP`: TLV list of `0x01` (signed `Envelope`) and/or `0x02` (peer `ip:port` UTF-8)
- `0x14` `FIND_NODE`: 32B Kademlia target ID
- `0x15` `NODE_RESP`: TLV list of `0x02` (up to 8 XOR-closest peer referrals)

## 2. Offline-Shared Network Admission (`--net-key`, fail-closed)

When a 32-byte `net_key` (hex or `ipvp-net://<base64url>` offline pairing URI) is configured, **every** control-plane UDP datagram (unicast and multicast) is sealed with **AES-256-GCM**:

`[nonce 12B][AES-256-GCM(key=net_key, nonce, AAD="IPVP-NET-V1", plaintext=[unix_ts 8B BE][ipvp_frame])]`

- Unauthorized, plaintext, tampered, or out-of-window (`|now - unix_ts| > 60s`) packets are **silently dropped** (no reply, no `PONG`, no `CHALLENGE`, counted in `net_dropped`).
- Rendezvous/cache hashes switch to `HMAC-SHA256(net_key, lowercase(name))`, preventing cross-network name correlation on shared public relays.
- `net_id = lowercase(base32_nopad(HMAC-SHA256(net_key, "ipvp-net-id-v1")[:10]))`.

## 3. Opaque Signed Envelope

| Offset | Size | Field | Notes |
|---|---|---|---|
| `0` | 1 | `kind` | `0x01` = `ServiceRecord`, `0x02` = `Delegation` |
| `1` | 2 | `body_len` | Big-endian length of `body` |
| `3` | `body_len` | `body` | TLV fields (signed verbatim) |
| `3+body_len` | 64 | `signature` | Ed25519 signature over `envelope[0 : 3+body_len]` |

Verifiers **must** verify Ed25519 over the raw received bytes before decoding TLVs. Duplicate singleton tags are rejected.

## 4. Zone Identity & TLV Fields

`zone_id = lowercase(base32_nopad(SHA-256(ed25519_pubkey)[0:10]))` (16 characters).

### ServiceRecord (`kind = 0x01`)
- `0x01` `zone_pubkey` (32B), `0x02` `root_pubkey` (32B), `0x03` `full_name` (UTF-8), `0x04` `proto` (`1=tcp`, `2=udp`, `3=quic`, `4=tls-tcp`), `0x05` `seq` (`uint64` BE), `0x06` `ttl` (`uint32` BE, `0` = revoke, max `86400`), `0x07` `issued_at` (`int64` BE, max future skew `300s`), `0x08` `target_pubkey` (32B), `0x09` `endpoint` (repeatable, max 16, port > 0), `0x0A` `delegation` (repeatable, max depth 4), `0x0B` `next_target_pubkey` (optional 32B rotation key).

### Delegation (`kind = 0x02`)
- `0x01` `parent_pubkey` (32B), `0x02` `child_label` (`[a-z0-9-]{1,63}`), `0x03` `child_pubkey` (32B), `0x04` `seq` (`uint64` BE), `0x05` `ttl` (`uint32` BE, max `86400`), `0x06` `issued_at` (`int64` BE, max future skew `300s`).

## 5. Data Plane & Transport

- **TLS 1.3 over TCP** (`ProtoTLSTCP`) and **native QUIC** (`ProtoQUIC`, ALPN `ipvp/1`, via `github.com/quic-go/quic-go v0.67.0`).
- Both transports ignore public CAs and require leaf certificate `ed25519.PublicKey` matching `target_pubkey` or `next_target_pubkey` via `subtle.ConstantTimeCompare`.
- `ipvp dial` auto-selects TCP/TLS 1.3 or QUIC from `rec.Proto` with Happy Eyeballs dual-stack ordering (priority ascending, IPv6 before IPv4, weight descending).

## 6. Routing, Persistence, Observability & Local UX

- **Kademlia routing table**: 256 buckets (`kBucketSize = 20`, global cap `512`), LRU promotion, peer insertion only after valid signature or `PONG` nonce.
- **State persistence**: Atomic binary `IPVS` format (`fsync` + `rename`, `0600`), periodic flush every `30s`, full re-verification on load.
- **Metrics**: Lock-free atomic counters exposed on `--metrics-addr` via `/status` (JSON) and `/metrics` (Prometheus text).
- **Local UX**: `~/.ipvp/hosts` petnames, `dns-bridge` (`A`/`AAAA`/`SRV`/`TXT` for `*.ipvp`, strict parser), `proxy` (HTTP + `CONNECT` tunneling, `403` outside `*.ipvp`), `install-resolver` (dry-run default, `--apply`/`--revert` for macOS/Linux).
