SHELL := /bin/sh
CLANG ?= clang
GO ?= go
ARCH := $(shell uname -m)
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86
BPF_INC := -I/usr/include -I/usr/include/$(ARCH)-linux-gnu
OBJ := internal/datapath/bpf/rock_bpfel.o
SRC := internal/datapath/bpf/rock.c

.PHONY: all build ebpf test spec vet fmt clean doctor webtest noui

all: build

build:
	$(GO) build -trimpath -o bin/rock ./cmd/rock
	$(GO) build -trimpath -o bin/rockd ./cmd/rockd

noui:
	$(GO) build -tags noui -trimpath -o bin/rock-noui ./cmd/rock

webtest:
	cd web && npm test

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

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

clean:
	rm -rf bin $(OBJ)

doctor:
	./bin/rock doctor
