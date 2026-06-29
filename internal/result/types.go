// =============================================================================
// Package: result
//
// WHAT THIS FILE IS:
// The central nervous system of the entire preflight application. Every single
// check (TCP, TLS, DNS, HTTP) produces a CheckResult. All CheckResults get
// aggregated into a Report. And every error that can possibly happen in the
// system is represented by a typed ErrorCode from the taxonomy defined in
// the PRD §16.
//
// WHY IT EXISTS IN A SEPARATE PACKAGE:
// Both the checker package (which produces results) and the output package
// (which renders results) need to agree on what a "result" looks like.
// By putting these types in their own package, we avoid circular imports
// between checker and output. This is the canonical Go pattern for shared
// domain types — see the AWS Cost Optimization CLI build plan Phase 1.
//
// ARCHITECTURAL ROLE:
//   manifest/ → loader parses YAML
//   checker/  → runner dispatches checks → produces []CheckResult
//   result/   ← CheckResult, Report, CheckError (shared types)
//   output/   → renderers consume Report
//
// The data flows in one direction: checker → result → output. There is
// never a reason for checker to import output, or output to import checker.
// That's why result exists as the "contract" package between them.
//
// ERROR TAXONOMY (PRD §16):
// Every error in the system has a unique code like "E004" or "W001".
// This allows CI/CD pipelines to programmatically classify failures
// without parsing human-readable error messages. The codes are grouped:
//   E0xx = DNS errors
//   E0xx = TCP errors
//   E0xx = TLS errors
//   E0xx = HTTP errors
//   W0xx = Warnings (non-blocking)
//   M0xx = Manifest/validation errors
// =============================================================================

package result

import (
	"fmt"
	"time"
)

// ---------------------------------------------------------------------------
// Status — The outcome of a single connectivity check
// ---------------------------------------------------------------------------
// We use iota-based constants instead of strings because:
// 1. They're type-safe — you can't accidentally pass "pass" vs "Pass"
// 2. They're cheap to compare — integer comparison vs string comparison
// 3. They serialize nicely — we define String() ourselves
//
// The ordering matters for aggregate logic: if we ever need to determine
// the "worst" status across multiple checks, we can compare ordinal values.
// StatusFail (2) > StatusWarn (1) > StatusPass (0).

// Status represents whether a check passed, passed with a warning, or failed.
type Status int

const (
	// StatusPass means the check succeeded without any issues.
	// Example: TCP dial to google.com:80 connected successfully.
	StatusPass Status = iota // 0

	// StatusWarn means the check succeeded, but something needs attention.
	// Example: TLS certificate is valid but expires in 5 days.
	// Warnings produce exit code 2 — CI pipelines MAY block on this.
	StatusWarn // 1

	// StatusFail means the check definitively failed.
	// Example: TCP connection was refused, TLS cert was expired.
	// Failures produce exit code 1 — CI pipelines MUST block on this.
	StatusFail // 2
)

// String returns a human-readable lowercase version of the status.
// This is used in JSON output and terminal display.
func (s Status) String() string {
	switch s {
	case StatusPass:
		return "pass"
	case StatusWarn:
		return "warn"
	case StatusFail:
		return "fail"
	default:
		// Defensive: if someone adds a new Status value and forgets to
		// update this switch, we don't want to silently return an empty string.
		return "unknown"
	}
}

// ---------------------------------------------------------------------------
// ErrorCode — Typed error taxonomy (PRD §16)
// ---------------------------------------------------------------------------
// ErrorCode is a string type (not iota) because error codes are defined
// externally by the specification, and they have semantic meaning in their
// string form. "E004" is more meaningful to an engineer reading a log than
// an opaque integer.
//
// Each code maps to a specific, known failure mode with a known remediation
// strategy. This is inspired by AWS's error code system — every error has
// a unique identifier you can search for in documentation.

// ErrorCode is a unique identifier for each type of failure in the system.
type ErrorCode string

// ── DNS Errors (E001–E003) ──────────────────────────────────────────────
// These fire when DNS resolution fails or returns unexpected results.
const (
	// ErrDNSNXDOMAIN — The hostname does not exist in DNS.
	// Resolution: Check DNS zone configuration and record propagation.
	ErrDNSNXDOMAIN ErrorCode = "E001"

	// ErrDNSTimeout — DNS resolution timed out.
	// Resolution: Check DNS server reachability. Try a different resolver.
	ErrDNSTimeout ErrorCode = "E002"

	// ErrDNSIPMismatch — The resolved IP does not fall within expected CIDRs.
	// Resolution: Possible split-horizon DNS or stale record. Verify with dig.
	ErrDNSIPMismatch ErrorCode = "E003"
)

// ── TCP Errors (E004–E006) ──────────────────────────────────────────────
// These fire when a TCP connection attempt fails at the transport layer.
const (
	// ErrTCPRefused — The remote host actively rejected the connection.
	// This means the host is reachable but nothing is listening on the port.
	// Resolution: Check if the service is running and the port is correct.
	ErrTCPRefused ErrorCode = "E004"

	// ErrTCPTimeout — The connection attempt timed out.
	// This means the SYN packet was sent but no SYN-ACK was received.
	// Resolution: Check firewall rules, security groups, and routing.
	ErrTCPTimeout ErrorCode = "E005"

	// ErrTCPReset — Connection was reset by the remote peer.
	// This typically means a firewall or iptables rule is actively dropping
	// or rejecting the connection with a RST packet.
	// Resolution: Check application-layer firewall, fail2ban, or rate limiting.
	ErrTCPReset ErrorCode = "E006"
)

// ── TLS Errors (E007–E010) ──────────────────────────────────────────────
// These fire during TLS handshake or certificate validation.
const (
	// ErrTLSExpired — The server's certificate has passed its NotAfter date.
	// Resolution: Renew the certificate immediately. Deploy will be blocked.
	ErrTLSExpired ErrorCode = "E007"

	// ErrTLSUnknownCA — The certificate was signed by an unknown CA.
	// Resolution: Add the CA to the system trust store or set ca_bundle.
	ErrTLSUnknownCA ErrorCode = "E008"

	// ErrTLSSNIMismatch — The certificate's SAN does not match the hostname.
	// Resolution: Set sni_override to match the certificate's Common Name.
	ErrTLSSNIMismatch ErrorCode = "E009"

	// ErrTLSHandshakeFail — The TLS handshake failed for an unspecified reason.
	// Resolution: Check TLS configuration, protocol version, and cipher suites.
	ErrTLSHandshakeFail ErrorCode = "E010"
)

// ── HTTP Errors (E011–E013) ─────────────────────────────────────────────
// These fire during HTTP request/response cycle.
const (
	// ErrHTTPStatusMismatch — The HTTP response status code was unexpected.
	// Example: Expected 200 but got 503.
	// Resolution: Check the health endpoint logic and auth middleware.
	ErrHTTPStatusMismatch ErrorCode = "E011"

	// ErrHTTPBodyMismatch — The response body didn't contain what was expected.
	// Example: Expected body to contain "healthy" but it said "degraded".
	// Resolution: Check application logs for service health issues.
	ErrHTTPBodyMismatch ErrorCode = "E012"

	// ErrHTTPTimeout — The HTTP request timed out.
	// Resolution: Check if the endpoint is behind auth middleware or overloaded.
	ErrHTTPTimeout ErrorCode = "E013"
)

// ── Warnings (W001–W002) ────────────────────────────────────────────────
// Warnings are non-blocking. They produce exit code 2, not 1.
// CI pipelines MAY treat exit code 2 as a warning rather than a failure.
const (
	// WarnTLSExpiringSoon — Certificate is valid but expires within the
	// configured warning threshold (default: 14 days).
	WarnTLSExpiringSoon ErrorCode = "W001"

	// WarnTLSSkipVerify — TLS verification was disabled with skip_verify: true.
	// This is always logged as a warning even if the check passes, because
	// disabling verification defeats the purpose of TLS.
	WarnTLSSkipVerify ErrorCode = "W002"
)

// ── Manifest Errors (M001–M003) ─────────────────────────────────────────
// These fire before any network checks run — during YAML parsing and validation.
// They always produce exit code 3.
const (
	// ErrManifestInvalid — The YAML manifest failed schema validation.
	ErrManifestInvalid ErrorCode = "M001"

	// ErrEnvVarMissing — A required environment variable was not set.
	ErrEnvVarMissing ErrorCode = "M002"

	// ErrDuplicateName — Two checks in the manifest have the same name.
	ErrDuplicateName ErrorCode = "M003"
)

// ---------------------------------------------------------------------------
// CheckError — Wraps an error with taxonomy metadata and remediation hints
// ---------------------------------------------------------------------------
// A regular Go error just says WHAT went wrong. A CheckError says:
//  - WHAT went wrong (Code + Message)
//  - WHY it matters (context-aware message)
//  - HOW to fix it (Hint with actionable remediation)
//  - WHAT caused it (the underlying Err for unwrapping)
//
// This implements the error interface (via Error()) and supports error
// wrapping (via Unwrap()), so you can use errors.Is() and errors.As()
// on CheckErrors just like regular Go errors.

// CheckError wraps an error with the preflight error taxonomy metadata.
type CheckError struct {
	// Code is the machine-readable error code from the taxonomy above.
	// Examples: "E004", "W001", "M002"
	Code ErrorCode

	// Message is a human-readable description of what went wrong.
	// This is what gets displayed to the user in the terminal output.
	// Example: "TCP connection to postgres.internal:5432 timed out"
	Message string

	// Hint is an actionable remediation suggestion.
	// This is the most important field — it tells the engineer what to DO.
	// Example: "Check security group sg-xxxx inbound rules for TCP/5432"
	Hint string

	// Err is the underlying Go error that caused this failure.
	// This preserves the original error for debugging and unwrapping.
	Err error
}

// Error returns the formatted error string with the taxonomy code prefix.
// Format: "[E004] TCP connection to postgres.internal:5432 timed out"
// The code prefix makes it easy to search logs and filter by error type.
func (e *CheckError) Error() string {
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// Unwrap returns the underlying error for errors.Is/errors.As support.
// This allows callers to do:
//
//	var checkErr *result.CheckError
//	if errors.As(err, &checkErr) {
//	    fmt.Println("Error code:", checkErr.Code)
//	}
func (e *CheckError) Unwrap() error {
	return e.Err
}

// ---------------------------------------------------------------------------
// TLSResult — TLS-specific metadata (PRD §9.2)
// ---------------------------------------------------------------------------
// When you run a TLS check, we don't just want to know "did it pass?" —
// we also want to know "what cert did they present?" and "when does it expire?"
// This struct captures all of that metadata for display and JSON output.

// TLSResult holds metadata about a TLS certificate after a successful handshake.
type TLSResult struct {
	// Subject is the certificate's Subject Common Name and Organization.
	// Example: "CN=*.google.com, O=Google LLC"
	Subject string `json:"subject"`

	// Issuer is the certificate authority that signed this cert.
	// Example: "CN=GTS CA 1C3, O=Google Trust Services"
	Issuer string `json:"issuer"`

	// ExpiryUTC is the RFC3339-formatted expiration timestamp.
	// Example: "2026-12-23T00:00:00Z"
	ExpiryUTC string `json:"expiry_utc"`

	// DaysUntilExpiry tells you how many days until the cert expires.
	// Negative values mean the cert is already expired.
	DaysUntilExpiry int `json:"days_until_expiry"`

	// SkipVerifyActive is true if skip_verify was used for this check.
	// This is included in JSON output so security audits can flag it.
	SkipVerifyActive bool `json:"skip_verify_active"`
}

// ---------------------------------------------------------------------------
// CheckResult — The outcome of a single connectivity check
// ---------------------------------------------------------------------------
// Every time preflight runs a check (say, "can we reach postgres:5432?"),
// the result is captured in a CheckResult. This struct holds:
//  - What we checked (name, type, target)
//  - How it went (status, duration)
//  - What went wrong (error details, remediation hint)
//  - TLS-specific metadata if applicable

// CheckResult holds the complete outcome of a single connectivity check.
type CheckResult struct {
	// Name is the human-readable name from the manifest.
	// Example: "postgres-primary"
	Name string `json:"name"`

	// Type is the check type: tcp, tls, dns, or http.
	Type string `json:"type"`

	// Target is what we checked — host:port for TCP/TLS, host for DNS, URL for HTTP.
	Target string `json:"target"`

	// Status indicates pass, warn, or fail.
	Status Status `json:"status"`

	// Duration is how long the check took (wall-clock time).
	Duration time.Duration `json:"duration"`

	// Error contains the failure details if the check failed.
	// This is nil if the check passed or warned.
	Error *CheckError `json:"error,omitempty"`

	// Warning is a human-readable warning message.
	// Example: "Certificate expires in 5 days. Renew before deploy."
	Warning string `json:"warning,omitempty"`

	// TLSDetails contains TLS-specific metadata from TLS checks.
	TLSDetails *TLSResult `json:"tls,omitempty"`

	// RemediationHint is a copy of the hint from CheckError for convenience.
	// It's duplicated here so output renderers don't need to dig into Error.
	RemediationHint string `json:"remediation_hint,omitempty"`
}

// ---------------------------------------------------------------------------
// Summary — Aggregated statistics across all checks (PRD §8.3)
// ---------------------------------------------------------------------------
// Instead of counting passes and failures manually, the runner produces
// a Summary that output renderers use to display the big picture.

// Summary aggregates results across all checks in a single run.
type Summary struct {
	Total  int `json:"total"`  // How many checks ran
	Passed int `json:"passed"` // How many passed
	Warned int `json:"warned"` // How many warned
	Failed int `json:"failed"` // How many failed
}

// ---------------------------------------------------------------------------
// Report — The complete output of a preflight run (PRD §8.3)
// ---------------------------------------------------------------------------
// This is the top-level structure returned by checker.RunAll().
// It contains everything needed to render any output format:
//  - Text output uses Checks, Summary, StartedAt
//  - JSON output serializes the entire Report
//  - JUnit XML output extracts test cases from Checks
//  - GitHub Actions output reads Errors from Checks

// Report is the complete output of a full preflight run.
type Report struct {
	// Version is the preflight binary version.
	Version string `json:"preflight_version"`

	// Manifest is the path to the manifest file that was used.
	Manifest string `json:"manifest"`

	// Env is the environment filter that was applied (if any).
	Env string `json:"env"`

	// StartedAt is when the run started, in RFC3339 format.
	StartedAt string `json:"started_at"`

	// DurationMs is the total wall-clock time of the run in milliseconds.
	DurationMs int64 `json:"duration_ms"`

	// Summary is the aggregated pass/fail/warn counts.
	Summary Summary `json:"summary"`

	// Checks is the ordered list of individual check results.
	Checks []CheckResult `json:"checks"`

	// ExitCode is the final exit code (0, 1, 2, 3, or 4).
	ExitCode int `json:"exit_code"`
}
