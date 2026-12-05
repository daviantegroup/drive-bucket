# Contributing to drive-bucket

Thank you for your interest in contributing to **drive-bucket**!

## Engineering Principles

1. **Zero external Go dependencies:** Keep `go.mod` free of third-party modules unless there is a compelling, approved reason. Standard library solutions keep the binary small, auditable, and free of supply-chain CVEs.
2. **Security first:** Constant-time comparisons for secrets/signatures, `0600` permissions for sensitive files, strict input validation against path traversal, and authenticated encryption on all stored blobs.
3. **Cross-platform testability:** Keep OS-specific kernel code (such as Linux FUSE3) isolated behind build tags (`//go:build linux`) so `go test ./...` runs fast and deterministically on Linux, macOS, and Windows.

## Development Workflow

```bash
# Run vet and unit tests
go vet ./...
go test -v -race -count=1 ./...

# Cross-compile static Linux binary
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/drive-bucket ./cmd/drive-bucket

# Build container image locally
podman build -t localhost/drive-bucket:latest -f deploy/Containerfile .
```

## Pull Request Checklist

- [ ] `go vet ./...` passes on both host OS and `GOOS=linux GOARCH=amd64`.
- [ ] `go test -race -count=1 ./...` passes with unit tests covering new behavior.
- [ ] No hardcoded secrets, tokens, or personal paths.
- [ ] Documentation (`README.md` / `deploy/`) updated if configuration or CLI flags changed.
