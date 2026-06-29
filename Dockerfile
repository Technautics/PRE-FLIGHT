# =============================================================================
# Dockerfile — Multi-Stage Docker Build for preflight
#
# WHAT THIS FILE DOES:
# Builds a minimal Docker image for preflight using multi-stage builds.
# The final image uses a scratch base (completely empty) with only the
# preflight binary and CA certificates — no shell, no package manager,
# no attack surface.
#
# USE CASES:
#   - ArgoCD PreSync hook (PRD §14.3)
#   - Kubernetes init containers
#   - CI runners that use Docker instead of direct binary download
#
# MULTI-STAGE STRATEGY:
#   Stage 1 (builder):  golang:1.23-alpine — compiles the binary
#   Stage 2 (final):    scratch — contains only the binary + CA certs
#   Final image size:   ~8MB (just the Go binary + CA bundle)
# =============================================================================

# ── Stage 1: Build ─────────────────────────────────────────────────────────
# Use the official Go image with Alpine Linux for a small builder image.
FROM golang:1.23-alpine AS builder

# Install git for version information
RUN apk add --no-cache git ca-certificates

# Set working directory
WORKDIR /src

# Copy dependency files first for layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build a fully static binary
# - CGO_ENABLED=0: no C library dependencies
# - -s -w: strip debug info for smaller binary
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /bin/preflight ./cmd/preflight/

# ── Stage 2: Runtime ───────────────────────────────────────────────────────
# Use scratch (completely empty filesystem) for minimal attack surface.
# The only things we need are:
#   1. The preflight binary
#   2. CA certificates (for TLS verification)
FROM scratch

# Copy the binary from the builder stage
COPY --from=builder /bin/preflight /preflight

# Copy CA certificates for TLS verification (PRD §12.3)
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Set the entrypoint
ENTRYPOINT ["/preflight"]

# Default command (runs `preflight check` with no args)
CMD ["check"]
