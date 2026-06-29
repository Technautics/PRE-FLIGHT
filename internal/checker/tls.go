// =============================================================================
// File: tls.go — TLS Handshake Check with Certificate Validation
//
// WHAT THIS FILE DOES:
// Performs a full TLS handshake to a host:port and validates the server's
// TLS certificate. Beyond just checking "can I establish a TLS connection?",
// it also:
//   1. Validates the certificate chain against the system CA store (or custom CA)
//   2. Checks the certificate's expiry date
//   3. Verifies SNI (Server Name Indication) matches
//   4. Extracts certificate metadata (subject, issuer, expiry) for reporting
//
// WHY TLS CHECKS MATTER (PRD §9.2):
// A TCP connection doesn't guarantee a working TLS layer. Many production
// outages are caused by:
//   - Expired certificates (the most common TLS failure)
//   - Wrong CA bundle in load balancers
//   - SNI mismatches after DNS changes
//   - TLS-terminating proxies that strip or modify the handshake
//
// The TLS check exposes all of these BEFORE a deployment runs.
//
// CERTIFICATE EXPIRY WARNING SYSTEM:
// The check supports a configurable warning threshold (default: 14 days).
// If a certificate expires within that window, the check emits a W001
// warning (exit code 2) instead of failing outright. This lets teams
// schedule cert renewals without blocking emergency deployments.
//
// SECURITY NOTE:
// The skip_verify option disables certificate chain validation. When active,
// a W002 warning is always emitted — even if the check "passes" — because
// using skip_verify in production defeats the purpose of TLS.
// =============================================================================

package checker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/technautics/preflight/internal/manifest"
	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// RunTLS — Execute a TLS handshake check (PRD §9.2, FR-14, FR-15, FR-16, FR-17)
// ---------------------------------------------------------------------------
// This is the entry point for TLS checks. The function:
//   1. Builds a tls.Config with SNI, CA bundle, and skip_verify settings
//   2. Attempts a TLS handshake via DialContext
//   3. Extracts certificate metadata from the handshake
//   4. Checks certificate expiry against the warning threshold
//   5. Emits warnings for skip_verify and expiring certs
//
// The check parameter is a manifest.Check, which contains all TLS-specific
// configuration fields (SNIOverride, CABundle, SkipVerify, WarnExpiryDays)
// alongside the common fields (Host, Port, Timeout).
//
// Parameters:
//   - ctx: parent context for cancellation and timeout
//   - check: the full check configuration from the manifest
//
// Returns:
//   - *result.CheckResult: pass, warn, or fail with full TLS metadata

func RunTLS(ctx context.Context, check manifest.Check) *result.CheckResult {
	target := fmt.Sprintf("%s:%d", check.Host, check.Port)
	start := time.Now()

	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "tls",
		Target: target,
	}

	// ─── Step 1: Build TLS Configuration ─────────────────────────────
	// The tls.Config controls every aspect of the TLS handshake.
	// We configure:
	//   - ServerName (SNI): tells the server which certificate to present
	//   - InsecureSkipVerify: disables chain validation (dev only)
	//   - RootCAs: custom CA bundle (overrides system trust store)
	tlsConfig := &tls.Config{
		// SNI: default to the hostname, override if specified.
		// Without SNI, servers with multiple TLS certificates (virtual
		// hosting) may present the wrong certificate (FR-16).
		ServerName: check.Host,

		// SkipVerify: only set to true for self-signed certs in dev.
		// A warning is always emitted when this is true (FR-17).
		InsecureSkipVerify: check.SkipVerify,
	}

	// Override SNI if specified. This is needed when connecting to a
	// load balancer IP but the cert is issued for a specific domain.
	if check.SNIOverride != "" {
		tlsConfig.ServerName = check.SNIOverride
	}

	// Custom CA bundle support (FR-14).
	// If specified, we read the PEM file and add it to the root CA pool.
	if check.CABundle != "" {
		caCert, err := os.ReadFile(check.CABundle)
		if err != nil {
			res.Status = result.StatusFail
			res.Error = &result.CheckError{
				Code:    result.ErrTLSHandshakeFail,
				Message: fmt.Sprintf("failed to read CA bundle %q: %s", check.CABundle, err.Error()),
				Hint:    fmt.Sprintf("Check that the CA bundle file exists at %q and is a valid PEM file.", check.CABundle),
				Err:     err,
			}
			res.Duration = time.Since(start)
			return res
		}

		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(caCert) {
			res.Status = result.StatusFail
			res.Error = &result.CheckError{
				Code:    result.ErrTLSHandshakeFail,
				Message: fmt.Sprintf("CA bundle %q contains no valid PEM certificates", check.CABundle),
				Hint:    "The file exists but contains no parseable certificates. Ensure it is a valid PEM-formatted CA bundle.",
			}
			res.Duration = time.Since(start)
			return res
		}
		tlsConfig.RootCAs = certPool
	}

	// ─── Step 2: Execute TLS Handshake ───────────────────────────────
	// We use tls.Dialer.DialContext (new in Go 1.23) which properly
	// integrates with context cancellation. This is important for the
	// fail-fast mode and global timeout.
	//
	// The handshake sequence:
	//   1. TCP connect to host:port
	//   2. Client sends ClientHello (with SNI extension)
	//   3. Server responds with ServerHello + Certificate
	//   4. Client validates certificate chain
	//   5. Key exchange completes
	//   6. Connection established
	dialer := &tls.Dialer{Config: tlsConfig}
	tlsConn, err := dialer.DialContext(ctx, "tcp", target)
	res.Duration = time.Since(start)

	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyTLSError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}
	defer tlsConn.Close()

	// ─── Step 3: Extract Certificate Metadata ────────────────────────
	// After a successful handshake, the ConnectionState contains the
	// server's certificate chain. We extract the leaf certificate (the
	// server's own cert, not the CA's) for metadata reporting.
	// The tls.Dialer returns a *tls.Conn, which has the ConnectionState()
	// method needed to access certificate details.
	// We use a comma-ok type assertion for defensive safety — if Go's
	// API changes in the future, we'll fail gracefully instead of panicking.
	tlsConnTyped, ok := tlsConn.(*tls.Conn)
	if !ok {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrTLSHandshakeFail,
			Message: "TLS dialer returned unexpected connection type (internal error)",
			Hint:    "This is a bug in preflight. Please report it with the check configuration.",
		}
		res.Duration = time.Since(start)
		return res
	}
	state := tlsConnTyped.ConnectionState()
	tlsDetails := &result.TLSResult{}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		tlsDetails.Subject = leaf.Subject.String()
		tlsDetails.Issuer = leaf.Issuer.String()
		tlsDetails.ExpiryUTC = leaf.NotAfter.UTC().Format(time.RFC3339)
		tlsDetails.DaysUntilExpiry = int(time.Until(leaf.NotAfter).Hours() / 24)
		tlsDetails.SkipVerifyActive = check.SkipVerify
	}

	res.TLSDetails = tlsDetails

	// ─── Step 4: Check Certificate Expiry (FR-15) ───────────────────
	// Three possible outcomes:
	//   DaysUntilExpiry < 0     → FAIL (cert expired)
	//   DaysUntilExpiry < threshold → WARN (expiring soon)
	//   DaysUntilExpiry >= threshold → PASS (valid for now)
	expiryDays := check.WarnExpiryDays
	if expiryDays <= 0 {
		expiryDays = 14 // Default: warn 2 weeks before expiry
	}

	switch {
	case tlsDetails.DaysUntilExpiry < 0:
		// Certificate already expired — hard failure (E007).
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrTLSExpired,
			Message: fmt.Sprintf("TLS certificate expired %d days ago on %s",
				-tlsDetails.DaysUntilExpiry, tlsDetails.ExpiryUTC),
			Hint: "Renew the certificate immediately. " +
				"The deployment will fail until a valid cert is installed. " +
				"Check: (1) cert-manager renewal status (2) Let's Encrypt expiry (3) Manual cert rotation",
		}

	case tlsDetails.DaysUntilExpiry < expiryDays:
		// Certificate expiring soon — warning only (W001).
		res.Status = result.StatusWarn
		res.Warning = fmt.Sprintf(
			"Certificate expires in %d days (threshold: %d days). Renew before deploy.",
			tlsDetails.DaysUntilExpiry, expiryDays,
		)
		res.Error = &result.CheckError{
			Code:    result.WarnTLSExpiringSoon,
			Message: res.Warning,
			Hint: fmt.Sprintf(
				"Certificate for %s expires on %s. Schedule renewal within %d days.",
				check.Host, tlsDetails.ExpiryUTC, tlsDetails.DaysUntilExpiry,
			),
		}

	default:
		// Certificate valid and not expiring soon — pass.
		res.Status = result.StatusPass
	}

	// ─── Step 5: Warn if SkipVerify is Active (W002) ────────────────
	// Even if the check passes, we must warn when TLS verification is
	// disabled. This is a safety measure to prevent silent security gaps.
	if check.SkipVerify {
		warnMsg := fmt.Sprintf("TLS verification is disabled for %s (skip_verify: true)", target)
		if res.Status == result.StatusPass {
			res.Status = result.StatusWarn
			res.Warning = warnMsg
		}
		res.Error = &result.CheckError{
			Code:    result.WarnTLSSkipVerify,
			Message: warnMsg,
			Hint: "Configure a CA bundle or add the certificate to the system trust store " +
				"instead of using skip_verify. See: docs/ca-bundle-configuration.md",
		}
	}

	return res
}

// ---------------------------------------------------------------------------
// classifyTLSError — Map TLS handshake errors to the error taxonomy (PRD §9.2)
// ---------------------------------------------------------------------------
// Go's crypto/tls package returns errors with specific message patterns that
// we can parse to determine the failure mode. Each pattern maps to an error
// code in the taxonomy (E007-E010) with an actionable remediation hint.
//
// The patterns we check for:
//   - "certificate has expired" / "is expired" → E007 (TLS_EXPIRED)
//   - "signed by unknown authority"          → E008 (TLS_UNKNOWN_CA)
//   - "is valid for X, not Y"               → E009 (TLS_SNI_MISMATCH)
//   - "handshake timeout" / "i/o timeout"    → E010 (TLS_HANDSHAKE_FAIL)
//   - Everything else                        → E010 (TLS_HANDSHAKE_FAIL)

func classifyTLSError(err error, check manifest.Check) *result.CheckError {
	msg := err.Error()

	switch {
	// E007: Certificate has expired.
	// The server presented a certificate whose NotAfter date is in the past.
	case strings.Contains(msg, "certificate has expired") || strings.Contains(msg, "is expired"):
		return &result.CheckError{
			Code:    result.ErrTLSExpired,
			Message: fmt.Sprintf("TLS certificate for %s has expired", check.Host),
			Hint:    "Renew the certificate immediately. Check the cert's NotAfter date using: openssl x509 -in cert.pem -noout -dates",
			Err:     err,
		}

	// E008: Unknown certificate authority.
	// The certificate chain doesn't terminate at a trusted root CA.
	case strings.Contains(msg, "signed by unknown authority") || strings.Contains(msg, "unknown authority"):
		return &result.CheckError{
			Code:    result.ErrTLSUnknownCA,
			Message: fmt.Sprintf("TLS certificate for %s signed by unknown authority", check.Host),
			Hint: fmt.Sprintf(
				"CA bundle missing or wrong. Either: "+
					"(1) Set ca_bundle in the manifest to point to the correct CA PEM file, or "+
					"(2) Add the CA to the system trust store at /etc/ssl/certs/",
			),
			Err: err,
		}

	// E009: SNI mismatch.
	// The server's certificate was issued for a different hostname.
	case strings.Contains(msg, "is valid for") && strings.Contains(msg, "not"):
		return &result.CheckError{
			Code:    result.ErrTLSSNIMismatch,
			Message: fmt.Sprintf("TLS certificate for %s does not match SNI %q", check.Host, check.SNIOverride),
			Hint: fmt.Sprintf(
				"SNI mismatch. Set sni_override in the manifest to match the certificate's SAN. "+
					"Check the cert's SANs with: openssl x509 -in cert.pem -noout -ext subjectAltName",
			),
			Err: err,
		}

	// E010: Handshake timeout.
	// The TLS handshake started but didn't complete within the timeout.
	case strings.Contains(msg, "handshake timeout") || strings.Contains(msg, "i/o timeout"):
		return &result.CheckError{
			Code:    result.ErrTLSHandshakeFail,
			Message: fmt.Sprintf("TLS handshake with %s:%d timed out", check.Host, check.Port),
			Hint: "Inspect the network path for TLS-terminating proxies or MTU issues. " +
				"Check: (1) Is there a proxy that intercepts TLS? (2) Is PMTUD working? " +
				"(3) Can you connect with openssl s_client?",
			Err: err,
		}
	}

	// Fallback: unrecognized TLS error.
	return &result.CheckError{
		Code:    result.ErrTLSHandshakeFail,
		Message: fmt.Sprintf("TLS handshake with %s:%d failed: %s", check.Host, check.Port, msg),
		Hint: "Check the TLS configuration, certificate validity, and network path. " +
			"Try: openssl s_client -connect " + fmt.Sprintf("%s:%d", check.Host, check.Port) + " -servername " + check.Host,
		Err: err,
	}
}
