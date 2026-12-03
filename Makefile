.PHONY: all build build-pi test test-race test-diff-cipherscan vet clean

GO ?= go
CGO_ENABLED := 0
BIN_DIR := bin

all: vet test build

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsecobs ./cmd/netsecobs
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsec-orchestrator ./cmd/netsec-orchestrator
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsec-agent ./cmd/netsec-agent
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/diff-cipherscan ./tools/diff-cipherscan

build-pi:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsecobs-linux-arm64 ./cmd/netsecobs
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsec-orchestrator-linux-arm64 ./cmd/netsec-orchestrator
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/netsec-agent-linux-arm64 ./cmd/netsec-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/diff-cipherscan-linux-arm64 ./tools/diff-cipherscan

vet:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) vet ./...

test:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) test -v ./...

test-race:
	$(GO) test -race ./...

test-diff-cipherscan: build
	./$(BIN_DIR)/diff-cipherscan

clean:
	rm -rf $(BIN_DIR) coverage.txt
