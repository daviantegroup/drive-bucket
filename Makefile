BINARY := drive-bucket
IMAGE  := ghcr.io/daviantegroup/drive-bucket:latest

.PHONY: build-ui build build-linux test vet image clean

build-ui:
	cd web && npm ci && npm run build

build: build-ui
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/$(BINARY) ./cmd/drive-bucket

build-linux: build-ui
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/$(BINARY)-linux-amd64 ./cmd/drive-bucket
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bin/$(BINARY)-linux-arm64 ./cmd/drive-bucket

test:
	go test -v -race -count=1 ./...

vet:
	go vet ./...

image:
	podman build -t $(IMAGE) -f deploy/Containerfile .

clean:
	rm -rf bin/ dist/
