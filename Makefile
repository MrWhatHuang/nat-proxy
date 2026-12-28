BIN := natproxy
GO ?= go

.PHONY: build test test-race vet fmt cross windows macos rust-build rust-test rust-e2e clean

build:
	mkdir -p bin
	$(GO) build -o bin/$(BIN) ./cmd/natproxy

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

# Build Linux binaries to upload to the AWS server.
cross:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-linux-amd64 ./cmd/natproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-linux-arm64 ./cmd/natproxy

# Build macOS binaries (for the one-click .command launcher in dist/).
macos:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-darwin-arm64 ./cmd/natproxy
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-darwin-amd64 ./cmd/natproxy

# Build Windows client exe.
windows:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-windows-amd64.exe ./cmd/natproxy
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -ldflags "-s -w" -o dist/natproxy-windows-arm64.exe ./cmd/natproxy

clean:
	rm -rf bin dist

rust-build:
	cd rust && cargo build --release

rust-test:
	cd rust && cargo test --workspace

rust-e2e:
	./scripts/rust-e2e.sh
