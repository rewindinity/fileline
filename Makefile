# FileLine: run `make help` for the targets. Each target is a plain go command you can also run
# by hand.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS_BUILD := -trimpath -ldflags="$(LDFLAGS)"
# Release targets as <goos>/<goarch>/<asset suffix>.
TARGETS := linux/amd64/linux-x86_64 linux/arm64/linux-arm64 darwin/arm64/macos-arm64 windows/amd64/windows-x86_64.exe

# Code map (https://github.com/rewindinity/codemap), pinned in tools/codemap/go.mod.
# tools/codemap/codemap.sh runs the version pinned in tools/codemap/go.mod: the prebuilt binary
# after `make map-tool-download`, otherwise compiled from source by `go tool` (cached).
# Developing codemap itself? Run `make map CODEMAP="go -C ../codemap run ./cmd/codemap"`.
CODEMAP ?= tools/codemap/codemap.sh

.PHONY: help run build dist test lint vuln openapi validate map map-check map-tool-update map-tool-download

help: ## Show the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

run: ## Run locally with -debug (data in ./data, ./uploads, ./chunks)
	go run ./cmd/server -debug

build: ## Build ./fileline for this machine
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -o fileline ./cmd/server

dist: ## Cross-compile every release target into dist/
	@mkdir -p dist
	@for t in $(TARGETS); do \
		os=$${t%%/*}; rest=$${t#*/}; arch=$${rest%%/*}; name=$${rest#*/}; \
		echo "fileline-$$name"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_BUILD) -o dist/fileline-$$name ./cmd/server || exit 1; \
	done

test: ## Tests with the race detector
	go test -race -count=1 -timeout 20m ./...

lint: ## go vet and staticcheck
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

vuln: ## Known-vulnerability scan
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

openapi: ## Lint docs/api/openapi.yaml (needs Node.js)
	npx --yes @redocly/cli@latest lint docs/api/openapi.yaml

validate: lint test vuln map-check ## Everything CI checks on a pull request (except Docker and OpenAPI)

map: ## Refresh the code map in .codemap/
	$(CODEMAP) build --root "$(CURDIR)"

map-check: ## Fail if .codemap/ does not match the code
	$(CODEMAP) check --root "$(CURDIR)"

map-tool-update: ## Update the pinned codemap to its latest release
	cd tools/codemap && go get -tool github.com/rewindinity/codemap/cmd/codemap@latest && go mod tidy

map-tool-download: ## Optional: download the prebuilt codemap of the pinned version (skips compiling it)
	tools/codemap/codemap.sh --download
