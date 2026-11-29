VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  = -s -w \
	-X github.com/peg/rampart/internal/build.versionFromLDFlags=$(VERSION) \
	-X github.com/peg/rampart/internal/build.Commit=$(COMMIT) \
	-X github.com/peg/rampart/internal/build.Date=$(DATE)

.PHONY: build fmt lint test test-plugins clean

build:
	go build -ldflags "$(LDFLAGS)" -o rampart ./cmd/rampart

fmt:
	gofmt -w .

# The same static checks CI runs on Linux.
lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run: make fmt"; exit 1; }
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.7.0 ./...
	scripts/check-toolchain-sync.sh

test:
	go test ./...

# Needs node and python3. Run when you change internal/plugin/ or scripts/compat-*.
test-plugins:
	node --test scripts/compat-openclaw-latest.test.mjs
	node internal/plugin/openclaw/smoke-test.mjs
	node internal/plugin/openclaw/tool-alias-test.mjs
	node internal/plugin/openclaw/provider-surface-replay.mjs
	node internal/plugin/openclaw/approval-regression.mjs
	node internal/plugin/openclaw/degraded-mode-test.mjs
	python3 -m unittest internal/plugin/hermes/test_hermes_plugin.py
	python3 -m unittest scripts/test_compat_hermes_env.py

clean:
	rm -f rampart
