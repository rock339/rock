SHELL := /bin/sh
CLANG ?= clang
GO ?= go
ARCH := $(shell uname -m)
VERSION := $(shell cat VERSION)
GO_LDFLAGS := -s -w -X github.com/rockproxy/rock/internal/cli.Version=$(VERSION)
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86
BPF_INC := -I/usr/include -I/usr/include/$(ARCH)-linux-gnu
OBJ := internal/datapath/bpf/rock_bpfel.o
SRC := internal/datapath/bpf/rock.c

.PHONY: all build ebpf test spec vet fmt clean doctor webtest noui \
	deb ipk openwrt-check cross checksums release

all: build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/rock ./cmd/rock
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/rockd ./cmd/rockd

noui:
	CGO_ENABLED=0 $(GO) build -tags noui -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/rock-noui ./cmd/rock

ebpf: $(OBJ)

$(OBJ): $(SRC)
	@command -v $(CLANG) >/dev/null 2>&1 || { \
		echo "clang not found. Install clang and libbpf-dev (Debian: apt install clang libbpf-dev)"; \
		echo "The Go code builds without an object; the datapath will report ErrObjectMissing."; \
		exit 1; }
	@test -f /usr/include/bpf/bpf_helpers.h || { \
		echo "libbpf headers not found at /usr/include/bpf/bpf_helpers.h (install libbpf-dev)"; \
		exit 1; }
	$(CLANG) $(BPF_CFLAGS) $(BPF_INC) -c $(SRC) -o $(OBJ)
	@echo "built $(OBJ)"

test:
	$(GO) test ./...

spec:
	$(GO) test ./internal/datapath -run TestEmbeddedObjectSpec -v

webtest:
	cd web && npm test

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

# Debian package: uses debhelper when available, otherwise a dpkg-deb staging
# fallback (both paths build the same files from debian/).
deb:
	./scripts/build-deb.sh

# OpenWrt package: requires a 24.10 SDK tree.
ipk:
	./scripts/build-ipk.sh

openwrt-check:
	./scripts/check-openwrt.sh

# Static, noui binaries used to measure flash budget and for manual deploys.
# mips/mipsel are not supported: modernc.org/sqlite has no mips backend.
cross:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -tags noui -trimpath \
		-ldflags "$(GO_LDFLAGS)" -o dist/rock-linux-amd64-$(VERSION) ./cmd/rock
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags noui -trimpath \
		-ldflags "$(GO_LDFLAGS)" -o dist/rock-linux-arm64-$(VERSION) ./cmd/rock

checksums:
	cd dist && sha256sum * > SHA256SUMS

release: test build deb checksums
	@echo "release $(VERSION) artifacts in dist/"

clean:
	rm -rf bin dist build $(OBJ)

doctor:
	./bin/rock doctor
