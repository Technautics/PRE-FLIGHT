# =============================================================================
# Makefile — preflight Build System
#
# WHAT THIS FILE DOES:
# Provides a standardized build system for the preflight project. Every
# production-ready Go project needs a Makefile to encode the build process
# so it's reproducible across developer machines and CI environments.
#
# TARGETS:
#   build      — Compile the binary with version information
#   test       — Run all tests with race detection and coverage
#   vet        — Run Go's static analysis
#   lint       — Run golangci-lint for comprehensive linting
#   clean      — Remove build artifacts
#   run        — Build and run with arguments
#   release    — Build release artifacts via GoReleaser
#   coverage   — Show coverage report in the terminal
#   docker     — Build the Docker image
#   all        — Run build + vet + lint + test
#
# VERSION INJECTION:
# The LDFLAGS variable injects version info at build time:
#   version = git tag (or "dev" if no tag)
#   commit  = current git SHA
#   date    = UTC build timestamp
# These values are consumed by cmd/preflight/main.go's ldflags variables.
#
# DESIGN PHILOSOPHY:
# - Every target is PHONY (not file-based) because Go handles its own
#   dependency tracking via go.mod and build cache.
# - Commands are silent (@ prefix) for clean CI output.
# - All targets can run in parallel (no file-based dependencies).
# =============================================================================

# ── Build Metadata ──────────────────────────────────────────────────────────
# These shell commands extract version info from git at build time.
# They work both in CI (with tags) and locally (without tags).
APP_NAME := preflight
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

# ldflags injects build-time variables into the Go binary.
# The -s and -w flags strip debug information to reduce binary size.
LDFLAGS  := -ldflags="-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)"

# ── Make Targets ────────────────────────────────────────────────────────────
# PHONY targets are always executed (not treated as file names).

.PHONY: build test vet lint clean run release coverage docker all

## build — Compile the binary with version information
build:
	@echo "→ Building $(APP_NAME) $(VERSION)..."
	@CGO_ENABLED=0 go build $(LDFLAGS) -o bin/$(APP_NAME) ./cmd/preflight/
	@echo "✓ Built bin/$(APP_NAME) ($(shell ls -lh bin/$(APP_NAME) | awk '{print $$5}'))"

## test — Run all tests with race detection and coverage
test:
	@echo "→ Running tests..."
	@go test -v -race -count=1 -coverprofile=coverage.out ./...
	@echo "✓ All tests passed"

## vet — Run Go's static analysis (catches common bugs)
vet:
	@echo "→ Running go vet..."
	@go vet ./...
	@echo "✓ go vet passed"

## lint — Run golangci-lint for comprehensive code quality checks
lint:
	@which golangci-lint > /dev/null 2>&1 || ( \
		echo "Installing golangci-lint..."; \
		go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest \
	)
	@golangci-lint run ./...

## clean — Remove all build artifacts
clean:
	@rm -rf bin/ dist/ coverage.out
	@echo "✓ Cleaned build artifacts"

## run — Build and run with arguments (use ARGS="..." to pass flags)
run:
	@go run $(LDFLAGS) ./cmd/preflight/ $(ARGS)

## release — Build multi-arch release artifacts via GoReleaser
release:
	@which goreleaser > /dev/null 2>&1 || ( \
		echo "Installing goreleaser..."; \
		go install github.com/goreleaser/goreleaser/v2@latest \
	)
	@goreleaser release --clean

## coverage — View code coverage in the terminal
coverage:
	@go test -count=1 -coverprofile=coverage.out ./... > /dev/null 2>&1
	@go tool cover -func=coverage.out | grep total
	@echo "---"
	@echo "Open HTML report: go tool cover -html=coverage.out"

## docker — Build the Docker image
docker:
	@docker build -t $(APP_NAME):$(VERSION) -t $(APP_NAME):latest .

## all — Run the full build pipeline
all: clean build vet lint test
	@echo "✓ All checks passed"
