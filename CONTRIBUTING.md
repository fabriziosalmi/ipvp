# Contributing to IPVP

Thank you for your interest in contributing to IPVP.

## Development Requirements

- Go `1.26`
- Minimal dependencies: keep changes on the Go standard library unless an external dependency is strictly justified.

## Local Verification

Before opening a pull request, run:

```bash
gofmt -l .
go mod tidy && git diff --exit-code go.mod go.sum
go vet ./...
go test -race -count=1 -cover ./...
```

All security-sensitive changes (wire parsing, cryptography, delegation, revocation, pinning, net-key admission) must include negative break-tests verifying that invalid or tampered inputs are rejected.

Record each fix in `scripts/breaktest.py`: the snippet that disables it and the test that must then fail. `python3 scripts/breaktest.py` runs every case on a clean work tree and restores it; `python3 scripts/breaktest.py --list` shows them.

## Commit Conventions

Use Conventional Commits with an optional scope:

- `feat(wire): ...`
- `fix(multicast): ...`
- `docs: ...`
- `test(cli): ...`
- `chore(ci): ...`

Keep commits focused and free of local keys, state files, personal paths, or internal hostnames/IPs.

## Pull Requests

1. Fork or branch from `main`.
2. Ensure all CI checks (`quality`, `security`, and `build`) pass.
3. Describe the resulting behavior and how you verified it.
