# PRD: `preflight` — Pre-Flight Connectivity Checker for Deployments

**Document Status:** Draft v1.0  
**Author:** Platform Engineering  
**Last Updated:** 2026-06-23  
**Target Milestone:** v1.0.0 GA  

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Problem Statement](#2-problem-statement)
3. [Goals & Non-Goals](#3-goals--non-goals)
4. [User Personas](#4-user-personas)
5. [User Stories](#5-user-stories)
6. [Functional Requirements](#6-functional-requirements)
7. [YAML Manifest Schema](#7-yaml-manifest-schema)
8. [CLI Design & Interface](#8-cli-design--interface)
9. [Check Types & Behavior](#9-check-types--behavior)
10. [Output Formats](#10-output-formats)
11. [Exit Codes](#11-exit-codes)
12. [Non-Functional Requirements](#12-non-functional-requirements)
13. [Technical Architecture](#13-technical-architecture)
14. [CI/CD Integration](#14-cicd-integration)
15. [Security Considerations](#15-security-considerations)
16. [Error Taxonomy](#16-error-taxonomy)
17. [Observability & Telemetry](#17-observability--telemetry)
18. [Implementation Phases](#18-implementation-phases)
19. [Success Metrics](#19-success-metrics)
20. [Open Questions](#20-open-questions)
21. [Appendix](#21-appendix)

---

## 1. Executive Summary

`preflight` is a zero-dependency, self-contained Go CLI that validates network connectivity and service reachability **before** a deployment runs. It accepts a declarative YAML manifest describing every dependency a service requires — databases, caches, third-party APIs, internal mesh endpoints — and executes a battery of parallel checks: TCP dial, TLS handshake with certificate expiry, DNS resolution with expected-record assertions, and HTTP health probes.

On any failure it exits non-zero, blocking the deploy and emitting a structured, human-readable failure report that answers the question *"what is broken and why?"* before the on-call engineer has touched a keyboard.

The core thesis: **shift-left network validation**. Connectivity failures are deterministic and detectable before code is deployed. Running `preflight` as the first step of every pipeline means the gap between "deploy fails" and "cause understood" collapses from minutes to seconds.

---

## 2. Problem Statement

### 2.1 The Status Quo

When a deployment fails due to a network issue, the debugging process is reactive, slow, and expensive:

- A pod starts, the app boots, it tries to connect to `postgres.prod:5432`, and the TCP handshake hangs for 30 seconds before timing out.
- The log line reads `connection refused` or `i/o timeout` with no further context.
- The engineer on-call checks: Is the security group updated? Is the DNS name right? Did the cert rotate? Is the port open? Is the proxy stripping the header?
- Each question is a manual, sequential probe — `curl`, `openssl s_client`, `dig`, `nc`, `telnet` — run under pressure, at 2am, in a production environment.

### 2.2 Root Causes That `preflight` Catches

| Category | Concrete Failure |
|---|---|
| DNS | CNAME resolves to stale IP after a blue/green cut; split-horizon DNS gives wrong answer from CI runner |
| Firewall / Security Group | New RDS instance in different SG; port 5432 blocked between VPCs |
| TLS | Certificate expired (or expires in < 7 days); wrong CA in bundle; SNI mismatch |
| Proxy / MTU | HTTP CONNECT proxy strips Authorization header; PMTUD blackhole causing silent packet loss |
| Service Readiness | Dependency not yet healthy during rolling restart; incorrect target group weights |
| Credential / Auth | HTTP endpoint returns 401/403 on health path — service exists but is misconfigured |

### 2.3 Why Existing Tooling Is Insufficient

- **`curl` / `nc`**: Ad-hoc, not declarative, not parallel, produces no structured output, not composable in CI.
- **Terraform / IaC validation**: Validates configuration intent, not runtime reachability.
- **Service-mesh health checks**: Run after deployment, not before.
- **Application startup probes**: Too late — they fire after the container is scheduled and traffic is routed.
- **Cloud provider connectivity tests** (e.g., AWS Reachability Analyzer): Require IAM permissions, slow to run, don't test TLS or DNS logic layer.

---

## 3. Goals & Non-Goals

### 3.1 Goals

- **G1** — Detect the most common classes of pre-deployment connectivity failures: TCP, TLS, DNS, HTTP.
- **G2** — Run all checks in parallel with configurable per-check timeouts.
- **G3** — Exit non-zero on any failure so CI/CD pipelines block automatically.
- **G4** — Produce output in both human-readable (terminal) and machine-parseable (JSON, JUnit XML) formats.
- **G5** — Ship as a single static binary with zero runtime dependencies.
- **G6** — Be fully declarative: all check configuration lives in a versioned YAML manifest.
- **G7** — Integrate transparently into GitHub Actions, GitLab CI, CircleCI, Jenkins, Argo Workflows, and Tekton.
- **G8** — Support environment variable interpolation in the manifest for secret-free CI configurations.
- **G9** — Provide a `--dry-run` mode for manifest validation without executing checks.
- **G10** — Emit per-check latency and a pass/fail summary with actionable remediation hints.

### 3.2 Non-Goals

- **NG1** — `preflight` does not remediate failures. It is a diagnostic, not an automation agent.
- **NG2** — It does not manage secrets or inject credentials. It consumes env vars already present.
- **NG3** — It does not perform layer-4 throughput or load tests. Use `iperf3` or `k6` for that.
- **NG4** — It does not trace packet paths (no raw socket / ICMP traceroute).
- **NG5** — It does not replace service mesh mTLS configuration validation.
- **NG6** — It does not have a daemon mode or continuous monitoring loop (v1).
- **NG7** — It does not perform authenticated checks beyond HTTP Bearer/Basic (no OAuth flows in v1).

---

## 4. User Personas

### 4.1 Platform / DevOps Engineer (Primary)

**Alex, Staff SRE** at a fintech with 40 microservices across 3 environments.

- Owns the CI/CD pipeline templates used by 12 teams.
- Spends ~3 hours/week debugging "infra looks fine, deploy failed" tickets.
- Wants a single gate they can drop into every pipeline without per-team customization.
- Success metric: Zero deploy-blocked-by-network incidents that weren't caught before merge.

### 4.2 Application Developer (Secondary)

**Maria, Senior Backend Engineer** who occasionally deploys to staging.

- Writes a YAML manifest alongside her `docker-compose.yml` to describe her service's deps.
- Runs `preflight check` locally before opening a PR to catch "works on my machine, fails in CI" issues.
- Does not want to learn networking primitives — wants plain-language failure messages.

### 4.3 Security / Compliance Engineer (Tertiary)

**Jordan, Security Engineer** running quarterly cert audits.

- Uses `preflight scan --output json` in a nightly cron to get a JSON report of all TLS expiry windows across 200 endpoints.
- Pipes the output into a SIEM / alerting pipeline.
- Needs reliable, structured, machine-parseable output above all else.

---

## 5. User Stories

| ID | Persona | Story | Acceptance Criteria |
|---|---|---|---|
| US-01 | Alex | As a platform engineer, I want to add a single `preflight check -f preflight.yaml` step to our pipeline template so every team's deploy is gated on connectivity. | Binary exits 0 on full pass, non-zero on any failure; works in GitHub Actions runner environment. |
| US-02 | Maria | As a developer, I want to run `preflight check -f preflight.yaml --env staging` locally and get a plain-English explanation of what is failing and why. | Output shows which check failed, the error, the target host, and a remediation hint within 10 seconds. |
| US-03 | Jordan | As a security engineer, I want `preflight scan --output json` to return a JSON array of all TLS cert expiry dates so I can automate alerting when any cert expires within 30 days. | JSON output includes `host`, `port`, `cert_subject`, `cert_expiry_utc`, `days_until_expiry`, `status` for each TLS check. |
| US-04 | Alex | As a platform engineer, I want checks to run in parallel so a manifest with 20 dependencies completes in ≤ the slowest single check's timeout, not 20× it. | Total wall-clock time ≤ max(individual_timeouts) + 500ms overhead. |
| US-05 | Maria | As a developer, I want to use `${DB_HOST}` syntax in the manifest so I don't commit hostnames or credentials to the repo. | Manifest values with `${VAR}` are expanded from env at runtime; missing required vars cause a clear error, not a silent empty string. |
| US-06 | Alex | As a platform engineer, I want the CLI to accept a `--fail-fast` flag so the pipeline aborts immediately on the first failure rather than waiting for all checks to complete. | With `--fail-fast`, binary exits as soon as first goroutine returns failure. |
| US-07 | Jordan | As a security engineer, I want `--warn-tls-expiry-days 30` to treat certs expiring within 30 days as warnings (exit 2) rather than errors (exit 1), so we get advance notice without blocking deploys. | Exit code 2 when only warnings; exit code 1 when hard failures present. |
| US-08 | Maria | As a developer, I want a `preflight validate -f preflight.yaml` command that checks the YAML schema and env var references without making any network calls. | Exits 0 if manifest is valid and all referenced env vars are set; non-zero otherwise. |
| US-09 | Alex | As a platform engineer, I want JUnit XML output so our CI dashboard shows per-check pass/fail without parsing custom log formats. | `--output junit` produces a valid `<testsuites>` XML document readable by Jenkins / GitLab. |
| US-10 | Maria | As a developer, I want to tag checks with `env: [staging, prod]` so the same manifest can be used across environments with different checks active per env. | With `--env staging`, only checks tagged `staging` (or untagged) execute. |

---

## 6. Functional Requirements

### 6.1 Check Execution

| ID | Requirement | Priority |
|---|---|---|
| FR-01 | All checks in a manifest MUST execute concurrently via goroutines. | P0 |
| FR-02 | Each check MUST have an independently configurable `timeout` (default: `5s`). | P0 |
| FR-03 | A global `--timeout` flag MUST act as a ceiling for all checks, overriding per-check values. | P0 |
| FR-04 | The CLI MUST support `--fail-fast` to cancel remaining goroutines on first failure. | P1 |
| FR-05 | Checks MUST be retryable: a `retries` field (default: `0`) causes a failed check to retry up to N times before marking as failed. | P1 |
| FR-06 | Retry backoff MUST be configurable per check (`retry_delay`, default: `1s`, strategy: linear). | P2 |

### 6.2 Manifest & Configuration

| ID | Requirement | Priority |
|---|---|---|
| FR-07 | The CLI MUST accept a manifest file via `-f / --file` flag and default to `./preflight.yaml` if present. | P0 |
| FR-08 | Manifest values MUST support `${ENV_VAR}` and `$ENV_VAR` interpolation at parse time. | P0 |
| FR-09 | Missing required env vars referenced in the manifest MUST produce a fatal error with the variable name(s) listed. | P0 |
| FR-10 | The manifest MUST support a top-level `defaults` block that applies to all checks (timeout, retries, tags). | P1 |
| FR-11 | The CLI MUST support `--env <name>` to filter checks by tag. | P1 |
| FR-12 | Multiple manifest files MUST be composable: `-f base.yaml -f overrides.yaml` merges checks, with latter file winning on key conflicts. | P2 |

### 6.3 Check Types

| ID | Requirement | Priority |
|---|---|---|
| FR-13 | TCP dial check MUST verify a TCP connection can be established to `host:port`. | P0 |
| FR-14 | TLS check MUST perform a full TLS handshake and validate the certificate chain against the system trust store (or a custom CA bundle). | P0 |
| FR-15 | TLS check MUST assert certificate expiry is beyond a configurable threshold (default: warn if `< 14 days`). | P0 |
| FR-16 | TLS check MUST support custom SNI via `sni_override` field. | P1 |
| FR-17 | TLS check MUST support `skip_verify: true` for self-signed certs in dev environments (with a warning in output). | P1 |
| FR-18 | DNS check MUST resolve a hostname and assert at least one returned IP matches an expected CIDR or exact IP list, if provided. | P0 |
| FR-19 | DNS check MUST support specifying a custom resolver address (`resolver: 8.8.8.8:53`). | P1 |
| FR-20 | DNS check MUST support asserting record type (`A`, `AAAA`, `CNAME`, `TXT`, `SRV`). | P1 |
| FR-21 | HTTP check MUST perform a GET (or configurable method) request and assert HTTP status code. | P0 |
| FR-22 | HTTP check MUST support asserting response body contains a substring or matches a regex. | P1 |
| FR-23 | HTTP check MUST support custom headers (for auth tokens, `Host` overrides, etc.). | P1 |
| FR-24 | HTTP check MUST follow redirects up to a configurable limit (default: `5`). | P1 |
| FR-25 | HTTP check MUST support disabling redirect following. | P2 |

### 6.4 Output & Reporting

| ID | Requirement | Priority |
|---|---|---|
| FR-26 | Default output MUST be a human-readable, colored terminal report with per-check status (✓/✗/⚠), latency, and failure details. | P0 |
| FR-27 | `--output json` MUST emit a single JSON object to stdout, with all check results as an array. | P0 |
| FR-28 | `--output junit` MUST emit a JUnit-compatible XML document. | P1 |
| FR-29 | `--output github` MUST emit GitHub Actions workflow commands (`::error::`, `::warning::`) for native annotation. | P1 |
| FR-30 | `--no-color` MUST disable ANSI escape codes for non-TTY environments. | P0 |
| FR-31 | A `--summary-only` flag MUST suppress per-check details and print only the final pass/fail count. | P2 |
| FR-32 | Each failure MUST include a `remediation_hint` string with actionable next steps (e.g., "Check that security group sg-XXXX allows inbound TCP 5432"). | P1 |

---

## 7. YAML Manifest Schema

### 7.1 Full Schema Reference

```yaml
# preflight.yaml
version: "1"                          # Schema version (required)

# Global defaults applied to every check unless overridden per-check
defaults:
  timeout: 5s                         # Go duration string
  retries: 0                          # Number of retries after first failure
  retry_delay: 1s                     # Delay between retries
  tls_warn_expiry_days: 14            # Warn if cert expires within N days
  tags: []                            # Default tags (usually left empty)

checks:
  # ── TCP Check ──────────────────────────────────────────────────────────────
  - name: "postgres-primary"          # Human-readable name (required, unique)
    type: tcp                         # Check type: tcp | tls | dns | http
    host: "${DB_HOST}"                # Env var interpolation supported
    port: 5432
    timeout: 3s                       # Override default
    retries: 2
    retry_delay: 500ms
    tags: [staging, prod]             # Only run when --env matches

  # ── TLS Check ──────────────────────────────────────────────────────────────
  - name: "payments-api-tls"
    type: tls
    host: "payments.internal"
    port: 443
    sni_override: "payments.example.com"   # Optional: override SNI in handshake
    ca_bundle: "/etc/ssl/custom-ca.crt"    # Optional: custom CA PEM file
    skip_verify: false                      # Default false; true emits a warning
    warn_expiry_days: 30                    # Override global expiry warning threshold
    timeout: 10s
    tags: [prod]

  # ── DNS Check ──────────────────────────────────────────────────────────────
  - name: "redis-dns-resolution"
    type: dns
    host: "redis.internal"
    record_type: A                         # A | AAAA | CNAME | TXT | SRV
    resolver: "169.254.169.253:53"         # Optional: specific DNS server
    expected_ips:                          # Optional: assert IPs are in result set
      - "10.0.1.0/24"                      # CIDR ranges supported
    expected_cname: ""                     # Optional: assert CNAME target
    timeout: 3s
    tags: [staging, prod]

  # ── HTTP Check ─────────────────────────────────────────────────────────────
  - name: "auth-service-health"
    type: http
    url: "https://${AUTH_HOST}/health"
    method: GET                            # Default: GET
    expected_status: 200                   # Assert HTTP status code (default: 200)
    expected_body_contains: "\"status\":\"ok\""   # Optional: substring assertion
    expected_body_regex: ""                # Optional: regex assertion (mutually exclusive with above)
    headers:
      Authorization: "Bearer ${AUTH_TOKEN}"
      X-Deployment-Check: "preflight"
    follow_redirects: true                 # Default: true
    max_redirects: 5
    timeout: 5s
    tls:                                   # Inline TLS config for HTTPS checks
      skip_verify: false
      ca_bundle: ""
    tags: [prod]
```

### 7.2 Schema Validation Rules

- `name` must be unique within a manifest. Duplicate names are a fatal validation error.
- `type` must be one of `tcp`, `tls`, `dns`, `http`. Unknown types are fatal.
- `host` is required for `tcp`, `tls`, `dns`. `url` is required for `http`.
- `port` is required for `tcp` and `tls`; it is parsed from `url` for `http`.
- `skip_verify: true` on a `tls` check MUST log a `[WARN]` line even on success.
- `expected_body_contains` and `expected_body_regex` are mutually exclusive; both set is a validation error.
- Duration values (`timeout`, `retry_delay`) must parse as Go `time.Duration` strings (e.g., `500ms`, `3s`, `1m`).

### 7.3 Environment Variable Interpolation

- Syntax: `${VAR_NAME}` or `$VAR_NAME`
- Interpolation occurs at manifest parse time, before schema validation.
- A missing variable that is referenced in any non-optional field causes a `FATAL` error listing all missing variables together (no partial execution).
- Default values are supported via `${VAR_NAME:-default}` syntax.
- Values are never logged or included in output to prevent credential leakage.

---

## 8. CLI Design & Interface

### 8.1 Command Structure

```
preflight [global flags] <command> [command flags]

Commands:
  check      Run all connectivity checks from a manifest         (default)
  validate   Validate manifest schema and env vars without network calls
  version    Print version, commit SHA, and build date
  help       Show help for any command

Global Flags:
  -f, --file string          Manifest file path (default: ./preflight.yaml)
  -e, --env string           Filter checks by environment tag
  -o, --output string        Output format: text | json | junit | github (default: text)
      --no-color             Disable ANSI color output
      --timeout duration     Global timeout ceiling for all checks (default: 30s)
      --fail-fast            Exit immediately on first check failure
      --verbose              Show per-check debug information (resolver used, TLS details, etc.)
  -q, --quiet                Suppress all output except errors and final exit code
      --version              Print version and exit

check Flags:
  --warn-tls-expiry-days int   Warn if cert expires within N days (default: 14)
  --dry-run                    Parse and validate manifest but do not execute checks
  --summary-only               Print only the pass/fail summary line
```

### 8.2 Terminal Output (Default `text` Format)

```
preflight v1.2.0 — 6 checks | env: prod

  ✓  postgres-primary         tcp      10.0.1.45:5432           12ms
  ✓  payments-api-tls         tls      payments.internal:443    87ms   cert expires in 42 days
  ✓  redis-dns-resolution     dns      redis.internal           4ms    → 10.0.1.22
  ✗  auth-service-health      http     https://auth.prod/health 5001ms TIMEOUT
  ✓  kafka-broker-0           tcp      kafka-0.internal:9092    9ms
  ⚠  legacy-api-tls           tls      legacy.internal:443      44ms   cert expires in 6 days

────────────────────────────────────────────────────────
  FAILED  (1 error, 1 warning)

  ✗ auth-service-health
    Type:    HTTP GET https://auth.prod/health
    Error:   context deadline exceeded after 5s
    Hint:    Check that the target responds within the timeout. Verify the
             health endpoint is not behind auth middleware. Try:
               curl -v --max-time 5 https://auth.prod/health

  ⚠ legacy-api-tls
    Type:    TLS payments.internal:443
    Warning: Certificate expires 2026-06-29 (6 days). Renew before deploy.
    Subject: CN=legacy.internal, O=Example Corp
    Issuer:  CN=Internal CA
────────────────────────────────────────────────────────
Exit: 1
```

### 8.3 JSON Output Schema

```json
{
  "preflight_version": "1.2.0",
  "manifest": "preflight.yaml",
  "env": "prod",
  "started_at": "2026-06-23T02:14:00Z",
  "duration_ms": 5014,
  "summary": {
    "total": 6,
    "passed": 4,
    "warned": 1,
    "failed": 1
  },
  "checks": [
    {
      "name": "auth-service-health",
      "type": "http",
      "target": "https://auth.prod/health",
      "status": "failed",
      "duration_ms": 5001,
      "error": "context deadline exceeded",
      "remediation_hint": "Check that the target responds within the timeout..."
    },
    {
      "name": "legacy-api-tls",
      "type": "tls",
      "target": "legacy.internal:443",
      "status": "warned",
      "duration_ms": 44,
      "tls": {
        "subject": "CN=legacy.internal, O=Example Corp",
        "issuer": "CN=Internal CA",
        "expiry_utc": "2026-06-29T00:00:00Z",
        "days_until_expiry": 6
      },
      "warning": "Certificate expires in 6 days"
    }
  ],
  "exit_code": 1
}
```

---

## 9. Check Types & Behavior

### 9.1 TCP Dial Check

**Implementation:** `net.DialTimeout("tcp", "host:port", timeout)`

**Pass condition:** Connection established and gracefully closed (no data exchanged).  
**Failure conditions:**

| Error | Remediation Hint |
|---|---|
| `connection refused` | Port is closed on target. Check service is running and listening. Verify firewall rules. |
| `i/o timeout` | No route to host or packet dropped. Check security group, NACL, or host-based firewall. |
| `no such host` | DNS did not resolve. Run the DNS check first. |
| `connection reset by peer` | Host reachable but actively rejecting. Check application-layer firewall / fail2ban. |

### 9.2 TLS Handshake Check

**Implementation:** `crypto/tls.Dial` with configurable `tls.Config`

**Sequence:**

1. TCP connect to `host:port`
2. Perform TLS handshake with configured SNI
3. Validate certificate chain (or skip if `skip_verify: true`)
4. Parse leaf certificate `NotAfter` field
5. Assert expiry > (now + `warn_expiry_days`)

**Pass conditions:** Handshake succeeds AND cert is valid AND expiry threshold met.  
**Warning condition:** Handshake and chain valid, but expiry within `warn_expiry_days`.  
**Failure conditions:**

| Error | Remediation Hint |
|---|---|
| Certificate expired | Renew certificate immediately. |
| `x509: certificate signed by unknown authority` | CA bundle missing or wrong. Set `ca_bundle` or add CA to system trust store. |
| `TLS handshake timeout` | Inspect network path for TLS-terminating proxies or MTU issues. |
| `x509: certificate is valid for X, not Y` | SNI mismatch. Set `sni_override` to match the certificate's SAN. |

**TLS Details emitted (verbose):** Protocol version, cipher suite, ALPN, certificate SANs, full chain depth.

### 9.3 DNS Resolution Check

**Implementation:** `net.Resolver` with optional custom `Dial` function for custom resolver

**Sequence:**

1. Resolve `host` for `record_type` (default: A) using configured resolver
2. Assert response is non-empty
3. If `expected_ips` provided: assert at least one returned IP falls within a listed CIDR
4. If `expected_cname` provided: assert CNAME chain terminates at expected target

**Pass condition:** Resolution succeeds and all assertions pass.  
**Failure conditions:**

| Error | Remediation Hint |
|---|---|
| `no such host` | Name does not exist in DNS. Check zone configuration and propagation. |
| `server misbehaving` | Resolver returned malformed response. Try specifying an alternate `resolver`. |
| IP not in expected CIDR | Possible split-horizon DNS mismatch or stale record. Verify record TTL and value. |
| CNAME mismatch | CNAME points to unexpected target. Check DNS record after a blue/green switch. |

### 9.4 HTTP Health Check

**Implementation:** `net/http` client with configurable transport (TLS, redirect, timeout)

**Sequence:**

1. Build HTTP client with configured transport (respects `tls.skip_verify`, `tls.ca_bundle`)
2. Execute request with configured method, URL, headers
3. Assert response status matches `expected_status`
4. If body assertion configured: read body (up to 1 MB), assert substring or regex
5. Close body

**Pass condition:** Status matches AND body assertion passes (if configured).  
**Failure conditions:**

| Error | Remediation Hint |
|---|---|
| Status mismatch | Service returned unexpected code. Check health endpoint logic and auth middleware. |
| Body assertion failed | Service reachable but unhealthy response body. Check application logs. |
| `no route to host` | Combine with TCP check on parsed port to confirm layer-4 reachability. |
| TLS error | See TLS check failure conditions. |

**Security note:** Response body is never included in output by default. Only the assertion result (pass/fail) is shown. Use `--verbose` to include a truncated body snippet (first 256 bytes).

---

## 10. Output Formats

| Format | Flag | Use Case |
|---|---|---|
| `text` | (default) | Human-readable terminal; colored with ANSI; adapts to TTY width |
| `json` | `--output json` | Machine consumption; SIEM integration; custom dashboards |
| `junit` | `--output junit` | Jenkins, GitLab CI, CircleCI test report widgets |
| `github` | `--output github` | GitHub Actions — emits `::error::` and `::warning::` annotations |

All formats write to `stdout`. Log lines (verbose/debug) always write to `stderr` to avoid polluting piped output.

---

## 11. Exit Codes

| Code | Meaning |
|---|---|
| `0` | All checks passed |
| `1` | One or more checks **failed** (hard error) |
| `2` | No hard failures, but one or more checks **warned** (e.g., cert expiring soon) |
| `3` | Manifest validation error (schema invalid, env vars missing) |
| `4` | Runtime error unrelated to checks (file not found, permission denied) |

CI/CD pipelines SHOULD treat exit code `1` as a blocking failure. They MAY treat exit code `2` as a non-blocking warning depending on policy. Codes `3` and `4` MUST always block.

---

## 12. Non-Functional Requirements

### 12.1 Performance

| Requirement | Target |
|---|---|
| Wall-clock time for 20 parallel checks (all with 5s timeout, all passing) | ≤ 2s |
| Binary startup time (cold, no checks) | ≤ 50ms |
| Memory usage for 100 concurrent checks | ≤ 50 MB RSS |
| Binary size (compressed, no CGO) | ≤ 8 MB |

### 12.2 Reliability

- Goroutine panics within individual checks MUST be recovered and surfaced as check failures — they MUST NOT crash the parent process.
- The CLI MUST handle `SIGTERM` and `SIGINT` gracefully: cancel all in-flight check goroutines, flush output, and exit with code `4`.
- All network operations MUST respect context cancellation derived from the global timeout.

### 12.3 Portability

- Statically compiled binary with `CGO_ENABLED=0`.
- Target platforms: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`.
- No runtime dependency on system `openssl`, `libc`, or any external binary.
- System CA bundle (`/etc/ssl/certs/ca-certificates.crt`) used by default; bundled Mozilla CA store available as fallback via build tag.

### 12.4 Security

- The CLI MUST NOT log, print, or include in JSON output any value that was sourced from an environment variable.
- No credentials, tokens, or env var values appear in output at any verbosity level.
- HTTP response bodies are capped at 1 MB to prevent memory exhaustion from unbounded reads.
- Custom CA bundles are validated at parse time; malformed PEM causes a fatal error with a clear message.

### 12.5 Usability

- First-run experience: `preflight --help` renders a complete, example-rich help page.
- Any error message MUST include: what went wrong, which check caused it, and at least one remediation hint.
- `preflight validate` MUST provide the line number of any YAML schema violation.
- Unknown YAML keys in the manifest MUST produce a warning (not a fatal error) to support forward-compatible manifests.

---

## 13. Technical Architecture

### 13.1 Package Structure

```
preflight/
├── cmd/
│   └── preflight/
│       └── main.go              # Entry point; flag parsing; command dispatch
├── internal/
│   ├── manifest/
│   │   ├── types.go             # Go structs for YAML manifest schema
│   │   ├── loader.go            # YAML parse, env interpolation, validation
│   │   └── loader_test.go
│   ├── checker/
│   │   ├── runner.go            # Goroutine pool; context; result aggregation
│   │   ├── tcp.go               # TCP dial check
│   │   ├── tls.go               # TLS handshake + cert expiry check
│   │   ├── dns.go               # DNS resolution check
│   │   ├── http.go              # HTTP health check
│   │   └── *_test.go            # Table-driven tests with net/http/httptest, mock DNS
│   ├── result/
│   │   └── types.go             # CheckResult, Status enum, Summary
│   └── output/
│       ├── text.go              # Terminal renderer (color, alignment)
│       ├── json.go              # JSON marshaler
│       ├── junit.go             # JUnit XML serializer
│       └── github.go            # GitHub Actions annotation emitter
├── go.mod
├── go.sum
├── Makefile
├── .goreleaser.yaml             # GoReleaser config for multi-arch builds
└── README.md
```

### 13.2 Core Data Flow

```
main()
  └─ Parse flags & load manifest
       └─ loader.Load(path) → []Check + Defaults
            ├─ YAML unmarshal
            ├─ Env var interpolation
            └─ Schema validation

  └─ checker.RunAll(ctx, checks)
       ├─ Create errgroup with concurrency limit (default: unlimited)
       ├─ For each check → goroutine:
       │    ├─ tcp.Run(ctx, check)    → CheckResult
       │    ├─ tls.Run(ctx, check)    → CheckResult
       │    ├─ dns.Run(ctx, check)    → CheckResult
       │    └─ http.Run(ctx, check)   → CheckResult
       └─ Collect results → []CheckResult

  └─ output.Render(format, results) → stdout
  └─ os.Exit(exitCode)
```

### 13.3 Concurrency Model

- `golang.org/x/sync/errgroup` with a parent context derived from the global timeout.
- With `--fail-fast`: `errgroup.WithContext` — first failure cancels the group context, propagating to all in-flight checks via `ctx.Done()`.
- Without `--fail-fast`: `sync.WaitGroup` with buffered result channel — all goroutines run to completion or individual timeout.
- Goroutines are bounded to prevent resource exhaustion on very large manifests: configurable `--concurrency` (default: `0` = unbounded; recommended max: `50`).

### 13.4 Dependencies

The goal is minimal external dependencies to maximize auditability and keep the binary small.

| Package | Purpose | Justification |
|---|---|---|
| `gopkg.in/yaml.v3` | YAML parsing | Standard Go YAML library; well-maintained |
| `golang.org/x/sync` | `errgroup` | Maintained by Go team; no viable stdlib alternative |
| `github.com/spf13/cobra` | CLI framework | Industry standard; provides help generation and flag parsing |
| `github.com/fatih/color` | Terminal color | Lightweight; respects `NO_COLOR` env var |

All other functionality uses the Go standard library (`net`, `crypto/tls`, `net/http`, `encoding/json`, `encoding/xml`).

---

## 14. CI/CD Integration

### 14.1 GitHub Actions

```yaml
# .github/workflows/deploy.yml
jobs:
  preflight:
    name: Pre-flight connectivity checks
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install preflight
        run: |
          curl -sSfL https://github.com/yourorg/preflight/releases/latest/download/preflight_linux_amd64.tar.gz \
            | tar -xz -C /usr/local/bin
      - name: Run connectivity checks
        run: preflight check -f preflight.yaml --env prod --output github
        env:
          DB_HOST: ${{ secrets.DB_HOST }}
          AUTH_HOST: ${{ secrets.AUTH_HOST }}
          AUTH_TOKEN: ${{ secrets.PREFLIGHT_TOKEN }}
```

Native GitHub output (`--output github`) surfaces check failures as inline PR annotations.

### 14.2 GitLab CI

```yaml
preflight:
  image: alpine:3.19
  stage: .pre            # Runs before all other stages
  script:
    - curl -sSfL .../preflight_linux_amd64.tar.gz | tar -xz -C /usr/local/bin
    - preflight check -f preflight.yaml --env $CI_ENVIRONMENT_NAME --output junit > preflight-report.xml
  artifacts:
    reports:
      junit: preflight-report.xml
    when: always
```

### 14.3 ArgoCD Pre-Sync Hook

```yaml
# templates/preflight-hook.yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: preflight
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: preflight
          image: yourorg/preflight:latest
          command: ["preflight", "check", "-f", "/config/preflight.yaml", "--env", "prod"]
          envFrom:
            - secretRef:
                name: preflight-env
          volumeMounts:
            - name: config
              mountPath: /config
      volumes:
        - name: config
          configMap:
            name: preflight-manifest
```

### 14.4 Makefile Integration

```makefile
.PHONY: preflight

preflight:
	@echo "→ Running pre-flight connectivity checks..."
	@preflight check -f preflight.yaml --env $(ENV)

deploy: preflight
	@echo "→ Deploying..."
	kubectl apply -f k8s/
```

---

## 15. Security Considerations

### 15.1 Credential Handling

- All sensitive values MUST be passed via environment variables. The manifest MUST NOT contain plaintext secrets.
- The tool never echoes env var values at any log level.
- `--verbose` output includes the name of env vars that were interpolated (e.g., `Using DB_HOST from environment`) but never the values.

### 15.2 TLS Verification

- `skip_verify: true` is explicitly logged as a warning in all output formats and in the JSON `tls.skip_verify_active: true` field.
- Manifests with `skip_verify: true` on any check produce a warning in `preflight validate`.
- Custom CA bundles are read-once at startup; the file path is logged but the content is not.

### 15.3 HTTP Check Safety

- The HTTP checker follows a strict allowlist of methods: `GET`, `HEAD`, `POST`. No `DELETE`, `PUT`, or `PATCH` (no side-effect mutations from a health checker).
- Response bodies are streamed and capped at 1 MB via `io.LimitReader`.
- HTTP basic auth credentials are sourced from env var interpolation only; never from the manifest in plain text.

### 15.4 Binary Supply Chain

- Releases are built via GoReleaser in CI with reproducible builds (`-trimpath`, `-ldflags=-s -w`).
- Release artifacts include SHA-256 checksums and are signed with `cosign` (keyless, via GitHub OIDC).
- SBOM (Software Bill of Materials) generated per release in SPDX format.

---

## 16. Error Taxonomy

| Code | Class | Meaning | Exit |
|---|---|---|---|
| `E001` | DNS_NXDOMAIN | Hostname does not exist in DNS | 1 |
| `E002` | DNS_TIMEOUT | DNS resolution timed out | 1 |
| `E003` | DNS_IP_MISMATCH | Resolved IP not in expected CIDR | 1 |
| `E004` | TCP_REFUSED | Connection refused (port closed) | 1 |
| `E005` | TCP_TIMEOUT | Dial timed out (no route / firewall drop) | 1 |
| `E006` | TCP_RESET | Connection reset by peer | 1 |
| `E007` | TLS_EXPIRED | Certificate is past `NotAfter` | 1 |
| `E008` | TLS_UNKNOWN_CA | Certificate chain untrusted | 1 |
| `E009` | TLS_SNI_MISMATCH | Certificate SAN does not match host | 1 |
| `E010` | TLS_HANDSHAKE_FAIL | Handshake failed (miscellaneous) | 1 |
| `E011` | HTTP_STATUS_MISMATCH | Response code did not match `expected_status` | 1 |
| `E012` | HTTP_BODY_MISMATCH | Response body assertion failed | 1 |
| `E013` | HTTP_TIMEOUT | HTTP request timed out | 1 |
| `W001` | TLS_EXPIRING_SOON | Cert valid but expires within `warn_expiry_days` | 2 |
| `W002` | TLS_SKIP_VERIFY | `skip_verify: true` is active | 2 |
| `M001` | MANIFEST_INVALID | YAML schema violation | 3 |
| `M002` | ENV_VAR_MISSING | Referenced env var not set | 3 |
| `M003` | DUPLICATE_NAME | Duplicate check name in manifest | 3 |

Error codes are included in JSON output and in GitHub Actions annotations.

---

## 17. Observability & Telemetry

### 17.1 Structured Logging (stderr)

When `--verbose` is set, each check emits structured log lines to `stderr`:

```
2026-06-23T02:14:00Z [DEBUG] check=postgres-primary type=tcp target=10.0.1.45:5432 attempt=1
2026-06-23T02:14:00Z [DEBUG] check=postgres-primary type=tcp result=pass duration=12ms
2026-06-23T02:14:05Z [DEBUG] check=auth-service-health type=http attempt=1 url=https://auth.prod/health
2026-06-23T02:14:05Z [ERROR] check=auth-service-health type=http code=E013 error="context deadline exceeded" duration=5001ms
```

### 17.2 OpenTelemetry (v1.1, future)

A build tag `otel` will enable trace span emission per check run. Traces will be emitted to a configurable OTLP endpoint via the `PREFLIGHT_OTEL_ENDPOINT` env var. This is scoped to v1.1 to avoid adding the OTEL SDK to the default binary.

### 17.3 Metrics (v1.1, future)

With `--metrics-port 9090`, expose a Prometheus-compatible `/metrics` endpoint for the duration of a check run, then close it. Metrics: `preflight_check_duration_seconds`, `preflight_check_status` (labels: `name`, `type`, `status`).

---

## 18. Implementation Phases

### Phase 1 — Core (v1.0.0) · Target: 6 weeks

**Week 1–2: Foundation**
- Project scaffold: module, `cobra` CLI skeleton, Makefile, GoReleaser config
- Manifest loader: YAML parsing, env interpolation, validation, `preflight validate`

**Week 3–4: Check Implementations**
- TCP check with full error classification
- TLS check with expiry window and custom CA
- DNS check with record type and CIDR assertion
- HTTP check with status + body assertion

**Week 5: Runner & Output**
- Goroutine runner with `errgroup`, `--fail-fast`, global timeout
- `text` and `json` output renderers
- Exit code logic

**Week 6: Polish & Release**
- JUnit XML output
- GitHub Actions output
- Integration tests against real services (Docker Compose test fixture)
- Documentation, README, example manifests
- v1.0.0 release via GoReleaser

### Phase 2 — Integrations (v1.1.0) · Target: +4 weeks post-GA

- `--output gitlab` (GitLab CI report format)
- OpenTelemetry trace support (`otel` build tag)
- Prometheus metrics endpoint
- ArgoCD hook example and documentation
- `preflight init` scaffold command (generates a `preflight.yaml` from a service's `docker-compose.yml`)

### Phase 3 — Ecosystem (v1.2.0) · Target: +8 weeks post-GA

- MTU check (sends and receives ICMP packets with `DF` bit, requires `CAP_NET_RAW` or root)
- gRPC health check (implements [gRPC Health Checking Protocol](https://grpc.io/docs/guides/health-checking/))
- Manifest `extends` field for inheritance between base and service-specific manifests
- `preflight diff` — compare two manifest runs and highlight newly-failed checks

---

## 19. Success Metrics

### 19.1 Adoption Metrics (90 days post-GA)

| Metric | Target |
|---|---|
| GitHub stars | ≥ 500 |
| Binary download count | ≥ 2,000 |
| Reported CI integrations (GitHub Actions marketplace / GitLab templates) | ≥ 3 |

### 19.2 Quality Metrics

| Metric | Target |
|---|---|
| Test coverage (unit + integration) | ≥ 85% |
| `go vet` and `staticcheck` violations | 0 |
| Open critical bugs at 90 days post-GA | 0 |
| Mean time to merge community PRs | ≤ 5 business days |

### 19.3 Product Outcome Metrics (Internal, if adopted by a pilot team)

| Metric | Target |
|---|---|
| Reduction in "deploy failed due to network" incidents | ≥ 70% |
| Time from deploy failure to root cause (MTTR) | ≤ 2 minutes (down from ~30 minutes) |
| Engineer satisfaction with pre-deploy gate (survey) | ≥ 4.2/5 |

---

## 20. Open Questions

| # | Question | Owner | Resolution Date |
|---|---|---|---|
| OQ-01 | Should `preflight` support an optional HTTP POST to a webhook on completion (e.g., to a Slack hook or audit log endpoint)? Or should this be handled by the CI system consuming the exit code? | Platform team | v1.0 planning |
| OQ-02 | For the gRPC check (v1.2), should we bundle a reflection-based probe or require the service to implement the standard health protocol? | API team | v1.2 scoping |
| OQ-03 | Should `--concurrency` default to `GOMAXPROCS` or remain unlimited? Unlimited is simpler but may cause resource exhaustion in constrained CI runners. | Engineering | v1.0 RC |
| OQ-04 | Is there a use case for a persistent check mode (polling on an interval) for use in `initContainers`? Or does that overlap too much with readiness probes? | Platform SRE | v1.1 planning |
| OQ-05 | Should the SBOM be attached to GitHub releases as an artifact, or published to a separate registry? | Security team | Pre-GA |

---

## 21. Appendix

### A. Glossary

| Term | Definition |
|---|---|
| Pre-flight check | A network connectivity validation run before a deployment begins |
| Shift-left | Moving a quality/safety activity earlier in the development lifecycle |
| SNI | Server Name Indication — a TLS extension that allows a server to present multiple certificates on the same IP |
| CIDR | Classless Inter-Domain Routing — IP address range notation (e.g., `10.0.1.0/24`) |
| PMTUD | Path MTU Discovery — the mechanism by which TCP discovers the maximum transmission unit along a network path |
| MTU | Maximum Transmission Unit — the largest packet size that can be sent on a network link |
| NACL | Network Access Control List (AWS) — stateless subnet-level firewall |
| mTLS | Mutual TLS — both client and server authenticate with certificates |

### B. Related Tools & Prior Art

| Tool | Relationship |
|---|---|
| `nc` / `netcat` | Ad-hoc TCP probe; not declarative, no TLS, no parallelism |
| `curl` | Ad-hoc HTTP + TLS probe; not parallelizable in standard usage |
| `goss` | Infrastructure validation tool; broader scope, heavier, node-local |
| `tcpcheck` | Lightweight Go TCP checker; no TLS, DNS, or HTTP |
| `terratest` | Infrastructure testing framework; Terraform-coupled, not CI-step focused |
| AWS Reachability Analyzer | Cloud-native; requires IAM, slow, no TLS layer |

### C. Example Repository Structure

```
myservice/
├── src/
├── Dockerfile
├── docker-compose.yml
├── preflight.yaml          ← Lives alongside infra config
├── preflight.staging.yaml  ← Override for staging (optional)
└── .github/
    └── workflows/
        └── deploy.yml      ← Calls preflight check as first step
```

### D. Remediation Hint Catalogue

Remediation hints are compiled strings selected based on error code. Each hint follows the format:

> **What happened** (one sentence) + **Where to look** (one sentence) + **What to try** (one CLI command or config change).

Example for `E005` (TCP_TIMEOUT):

> The TCP connection to `{host}:{port}` timed out after `{timeout}`. This usually means the traffic is being silently dropped by a firewall or security group. Check your security group inbound rules and NACLs. Try: `nc -zv {host} {port}` from the CI runner to confirm.

---

*This document is a living specification. Changes are tracked in version control alongside the codebase. All significant changes require a PR with at least one reviewer from the Platform Engineering team.*
