# Security Policy

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities.

Use GitHub Private Vulnerability Reporting on this repository (Security tab -> Report a vulnerability) to disclose issues privately. Include:

- A clear description of the vulnerability and impact.
- Minimal steps or a failing test to reproduce the issue.
- The affected commit or release version.

## Scope

In scope:

- Wire frame parsing and TLV decoding (`wire.go`)
- Ed25519 signature verification, delegation chain validation, and zone revocation (`wire.go`, `zone_revoke.go`)
- Offline network admission, replay protection, and blind DHT hashing (`netkey.go`, `replay.go`)
- TLS 1.3 and QUIC public-key pinning (`tls_pin.go`, `quic_pin.go`)
- Client admission to exposed local services (`expose.go`)
- Blind UDP relay forwarding (`relay.go`)
- Local DNS bridge and pinned HTTP/`CONNECT` proxy (`dns_bridge.go`, `proxy.go`)

## Disclosure Process

Reports are acknowledged as soon as practical, verified with a reproduction test, fixed with a regression test, and published after a patched release is available.
