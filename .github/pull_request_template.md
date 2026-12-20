## Summary

<!-- Describe the resulting behavior in one or two sentences. -->

## Verification

- [ ] `gofmt -l .` is clean
- [ ] `go vet ./...` passes
- [ ] `go test -race -count=1 ./...` passes
- [ ] Negative break-tests added for security-sensitive or parser changes
- [ ] No secrets, keys, state files, or internal hosts/IPs included
