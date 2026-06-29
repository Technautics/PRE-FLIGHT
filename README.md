<<<<<<< HEAD
# 🔍 preflight — Pre-Flight Connectivity Checker

> **A zero-dependency, single-binary Go CLI that validates network connectivity and service reachability *before* a deployment runs.**

[![CI](https://github.com/technautics/preflight/actions/workflows/ci.yaml/badge.svg)](https://github.com/technautics/preflight/actions/workflows/ci.yaml)
[![Go Report Card](https://goreportcard.com/badge/github.com/technautics/preflight)](https://goreportcard.com/report/github.com/technautics/preflight)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.23+-00ADD8.svg)](https://go.dev/doc/devel/release)

---

## 🤔 Why preflight?

Every deployment pipeline has a blind spot: **network connectivity**. You merge code, the pipeline runs, the pod starts, and... `connection refused`. Now you're debugging at 2am with `curl`, `nc`, and `dig`.

**preflight catches these failures BEFORE the deploy runs.** It checks TCP, TLS, DNS, and HTTP against all your dependencies — databases, caches, APIs, mesh endpoints — and gives you a clear report of what's broken and how to fix it.

### What it catches:
| Problem | Example |
|---|---|
| 🔴 **Firewall rules** | New RDS instance in different security group |
| 🟡 **Expired TLS certs** | Certificate expired last week, production is down |
| 🔴 **DNS misconfig** | Split-horizon DNS gives wrong answer from CI runner |
| 🟡 **Service not ready** | Dependency not yet healthy during rolling restart |
| 🔴 **Auth issues** | Health endpoint returns 401 because it's behind auth middleware |

---

## 🚀 Quick Start

### 1. Install

```bash
# Download the latest binary
curl -sSfL https://github.com/technautics/preflight/releases/latest/download/preflight_linux_amd64.tar.gz \
  | tar -xz -C /usr/local/bin

# Or use Go
go install github.com/technautics/preflight/cmd/preflight@latest

# Or use Docker
docker pull ghcr.io/technautics/preflight:latest
```

### 2. Create a manifest

```yaml
# preflight.yaml
version: "1"
defaults:
  timeout: 5s
checks:
  - name: postgres-primary
    type: tcp
    host: "${DB_HOST}"
    port: 5432

  - name: payments-api-tls
    type: tls
    host: payments.internal
    port: 443

  - name: redis-dns
    type: dns
    host: redis.internal
    record_type: A
    expected_ips:
      - "10.0.0.0/8"

  - name: auth-service-health
    type: http
    url: "https://${AUTH_HOST}/health"
    expected_status: 200
```

### 3. Run checks

```bash
# Set required env vars
export DB_HOST=postgres.prod.internal
export AUTH_HOST=auth.prod.internal

# Run checks
preflight check -f preflight.yaml --env prod
```

### 4. See the results

```
preflight v1.0.0 — 4 checks | env: prod

  ✓  postgres-primary         tcp      postgres.prod.internal:5432   12ms
  ✓  payments-api-tls         tls      payments.internal:443        87ms   cert expires in 42 days
  ✓  redis-dns-resolution     dns      redis.internal               4ms    → 10.0.1.22
  ✗  auth-service-health      http     https://auth.prod/health     5001ms TIMEOUT

────────────────────────────────────────────────────────
  FAILED (1 error, 0 warnings, 3 passed, 4 total)

  ✗ auth-service-health
    Type:    HTTP GET https://auth.prod/health
    Error:   [E013] HTTP GET https://auth.prod/health timed out after 5s
    Hint:    The target did not respond within 5s. Check the health endpoint
             is not behind auth middleware. Try: curl -v --max-time 5
             https://auth.prod/health

Exit: 1
```

---

## 📋 CLI Reference

```
preflight [global flags] <command> [command flags]

Commands:
  check      Run all connectivity checks from a manifest
  validate   Validate manifest schema and env vars without network calls
  version    Print version, commit SHA, and build date
  help       Show help for any command

Global Flags:
  -f, --file string      Manifest file path (default: ./preflight.yaml)
  -e, --env string       Filter checks by environment tag
  -o, --output string    Output format: text | json | junit | github (default: text)
      --no-color         Disable ANSI color output
      --timeout int      Global timeout in seconds for all checks (default: 30)
      --fail-fast        Exit immediately on first check failure
      --verbose          Show per-check debug information
  -q, --quiet            Suppress all output except errors

Check Flags:
      --dry-run                  Parse and validate manifest without executing checks
      --summary-only             Print only the pass/fail summary line
      --warn-tls-expiry-days int Warn if cert expires within N days (default: 14)
```

---

## 🔧 CI/CD Integration

### GitHub Actions

```yaml
jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run connectivity checks
        run: |
          curl -sSfL https://github.com/technautics/preflight/releases/latest/download/\
            preflight_linux_amd64.tar.gz | tar -xz -C /usr/local/bin
          preflight check -f preflight.yaml --env prod --output github
        env:
          DB_HOST: ${{ secrets.DB_HOST }}
          AUTH_TOKEN: ${{ secrets.PREFLIGHT_TOKEN }}
```

### GitLab CI

```yaml
preflight:
  stage: .pre
  script:
    - preflight check -f preflight.yaml --env $CI_ENVIRONMENT_NAME --output junit > report.xml
  artifacts:
    reports:
      junit: report.xml
```

### ArgoCD PreSync Hook

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  annotations:
    argocd.argoproj.io/hook: PreSync
spec:
  template:
    spec:
      containers:
        - name: preflight
          image: ghcr.io/technautics/preflight:latest
          command: ["preflight", "check", "-f", "/config/preflight.yaml"]
```

---

## 🏗️ Architecture

```
                     ┌─────────────────────┐
                     │   preflight.yaml     │
                     │  (Declarative YAML)  │
                     └──────────┬──────────┘
                                │
                     ┌──────────▼──────────┐
                     │  manifest/loader.go  │
                     │  Parse + Interpolate │
                     │  + Validate          │
                     └──────────┬──────────┘
                                │
                     ┌──────────▼──────────┐
                     │  checker/runner.go   │
                     │  Concurrent Engine   │
                     └──┬──────┬──────┬───┬─┘
                        │      │      │   │
              ┌─────────┘  ┌───┘  ┌──┘   └──────────┐
              ▼            ▼      ▼                  ▼
        ┌─────────┐ ┌─────────┐ ┌───────┐ ┌──────────────┐
        │ TCP     │ │ TLS     │ │ DNS   │ │ HTTP         │
        │ Dial    │ │ Hand-   │ │ Reso- │ │ Health       │
        │ Check   │ │ shake   │ │ lution│ │ Check        │
        └─────────┘ └─────────┘ └───────┘ └──────────────┘
              │         │         │            │
              └─────────┴─────────┴────────────┘
                                │
                     ┌──────────▼──────────┐
                     │   output/renderer    │
                     │  Text | JSON | JUnit │
                     │  | GitHub Actions    │
                     └─────────────────────┘
```

---

## 📊 Output Formats

| Format | Flag | Use Case |
|---|---|---|
| `text` | (default) | Human-readable terminal output with colors |
| `json` | `--output json` | Machine parsing, SIEM integration, `jq` |
| `junit` | `--output junit` | Jenkins, GitLab CI, CircleCI dashboards |
| `github` | `--output github` | GitHub Actions PR annotations |

---

## 🎯 Exit Codes

| Code | Meaning | CI Pipeline Action |
|---|---|---|
| `0` | All checks passed | ✅ Proceed with deploy |
| `1` | One or more checks failed | ❌ Block deploy |
| `2` | Warnings only (e.g., cert expiring) | ⚠️ May block (policy-dependent) |
| `3` | Manifest validation error | ❌ Block deploy |
| `4` | Runtime error (file not found, etc.) | ❌ Block deploy |

---

## 📝 Manifest Schema

Full schema reference: [docs/manifest-schema.md](docs/manifest-schema.md)

```yaml
version: "1"
defaults:
  timeout: 5s
  retries: 0
  retry_delay: 1s
  tls_warn_expiry_days: 14
  tags: []

checks:
  - name: "my-check"              # Required, unique
    type: tcp | tls | dns | http  # Required
    host: "${HOST}"               # Required for tcp/tls/dns
    port: 443                     # Required for tcp/tls
    url: "https://..."            # Required for http
    timeout: 5s                   # Override default
    tags: [prod]                  # For --env filtering
    # ... type-specific fields
```

---

## 🛡️ Security

- **Credentials never leak**: Environment variable values are never logged or included in any output format (PRD §15.1)
- **No side-effect HTTP methods**: Only GET, HEAD, POST allowed (PRD §15.3)
- **Response body limits**: Capped at 1 MB to prevent OOM (PRD §12.4)
- **Static binary**: CGO_ENABLED=0, no runtime dependencies (PRD §12.3)
- **Supply chain**: Releases include SHA-256 checksums and SBOM (PRD §15.4)

---

## 🧪 Development

```bash
# Prerequisites
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest

# Build
make build

# Test
make test

# Lint
make lint

# Run
make run ARGS="check -f preflight.example.yaml"

# Full pipeline
make all
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🙏 Acknowledgments

Built with inspiration from:
- [goss](https://github.com/aelsabbahy/goss) — Infrastructure validation
- [tcpcheck](https://github.com/gruntwork-io/tcpcheck) — Lightweight TCP checker
- [Go standard library](https://pkg.go.dev/std) — The most impressive dependency we have
=======
# PRE-FLIGHT
A production-ready CLI for validating deployment connectivity, networking, DNS, TLS, and service health before release.
>>>>>>> d9c6a97476cfbf953801399733f14b7b501f92bb
