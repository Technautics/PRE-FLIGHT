// =============================================================================
// File: tcp.go — TCP Dial Connectivity Check
//
// WHAT THIS FILE DOES:
// Implements the TCP connectivity check — the simplest and most fundamental
// network probe in the preflight tool. It attempts to establish a TCP
// connection to a host:port and reports whether the connection succeeded.
//
// WHY TCP CHECK FIRST (PRD §9.1):
// TCP is the foundation of virtually all application-layer protocols.
// Before you can do TLS, HTTP, or anything else, you need a TCP connection.
// The TCP check answers the most basic question: "Is there something
// listening on this host:port?"
//
// WHAT HAPPENS DURING A TCP DIAL:
//   1. DNS resolution (Go's net.DialTimeout handles this transparently)
//   2. SYN packet sent to host:port
//   3. Wait for SYN-ACK (or timeout/error)
//   4. Send ACK (connection established, or error returned)
//   5. Close the connection immediately (we don't exchange any data)
//
// ERROR CLASSIFICATION (PRD §9.1, §16):
// The classifyTCPError() function maps low-level Go network errors to
// the preflight error taxonomy so that output renderers can display
// actionable remediation hints:
//   - E004 (connection refused): Port is closed, no service listening
//   - E005 (timeout): SYN-ACK never received, likely firewall drop
//   - E006 (connection reset): Actively rejected by application firewall
//   - E001 (no such host): DNS resolution failed
// =============================================================================

package checker

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// RunTCP — Execute a TCP dial connectivity check (PRD §9.1, FR-13)
// ---------------------------------------------------------------------------
// This is the entry point for TCP checks. It:
//   1. Creates a context with the configured timeout
//   2. Calls net.DialTimeout to attempt a TCP connection
//   3. Classifies any errors into the error taxonomy
//   4. Returns a CheckResult with status, duration, and error details
//
// The function signature takes host and port as separate parameters (not a
// pre-formatted string) so that the caller (runner.go) is responsible for
// constructing the target string. This keeps the TCP check focused on
// networking, not string formatting.
//
// Parameters:
//   - ctx: parent context (for cancellation and timeout propagation)
//   - host: hostname or IP address to connect to
//   - port: TCP port number
//   - timeout: maximum time to wait for connection
//
// Returns:
//   - *result.CheckResult: complete check outcome with status and error details

func RunTCP(ctx context.Context, host string, port int, timeout time.Duration) *result.CheckResult {
	// Format the target as "host:port" for net.DialTimeout.
	// We use net.JoinHostPort instead of fmt.Sprintf("%s:%d", ...) because
	// it properly handles IPv6 addresses by wrapping them in brackets:
	//   IPv4: "192.168.1.1:443"
	//   IPv6: "[::1]:443" (not "::1:443" which is ambiguous)
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()

	// Initialize the result with identifying information.
	// The Name is set by the runner from the manifest — we use a fallback
	// here for cases where RunTCP is called directly (e.g., in tests).
	res := &result.CheckResult{
		Target: target,
		Type:   "tcp",
	}

	// ─── Step 1: Dial with Context ──────────────────────────────────
	// We use net.DialTimeout (not net.Dial) so we can set a maximum wait
	// time. The timeout prevents a hung deployment pipeline when a service
	// is silently dropping packets.
	//
	// Why not use DialContext with the parent context?
	// DialTimeout handles the common case better — it gives us a timeout
	// that resets on retry, while a cancelled parent context would propagate
	// to all retries. We let runner.go manage the parent context for
	// fail-fast scenarios.
	conn, err := net.DialTimeout("tcp", target, timeout)
	duration := time.Since(start)
	res.Duration = duration

	// ─── Step 2: Handle Failure ─────────────────────────────────────
	// A nil error means the connection succeeded. Non-nil means it failed,
	// and we need to classify the failure for the user.
	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyTCPError(err, host, port)
		res.RemediationHint = res.Error.Hint
		return res
	}

	// ─── Step 3: Handle Success ─────────────────────────────────────
	// Close the connection immediately — we don't exchange any data.
	// A TCP check is purely about reachability, not protocol correctness.
	conn.Close()
	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// classifyTCPError — Map Go network errors to the preflight error taxonomy
// ---------------------------------------------------------------------------
// Go's net package returns various error types depending on what went wrong
// during the dial attempt. This function inspects the error and maps it to
// one of the preflight error codes (E004-E006, or E001 for DNS failures).
//
// The mapping logic:
//   1. Check if it's a net.Error (timeout errors implement this interface)
//   2. If timeout → E005 (TCP_TIMEOUT)
//   3. If not timeout, check the error message string for known patterns:
//      - "connection refused" → E004 (TCP_REFUSED)
//      - "connection reset"  → E006 (TCP_RESET)
//      - "no such host"      → E001 (DNS_NXDOMAIN)
//   4. Default → E004 (TCP_REFUSED — the safest fallback)
//
// Each mapped error includes a remediation hint specific to the failure mode.
// These hints are designed to be actionable by a developer on-call (PRD §21.D).

func classifyTCPError(err error, host string, port int) *result.CheckError {
	// ── Check for net.Error (timeout errors) ─────────────────────────
	// Go's net.Error interface has a Timeout() method. Network timeouts
	// indicate that the SYN packet was sent but no SYN-ACK was received
	// before the deadline. This usually means a firewall is silently
	// dropping packets (PRD E005).
	netErr, ok := err.(net.Error)
	if ok && netErr.Timeout() {
		return &result.CheckError{
			Code:    result.ErrTCPTimeout,
			Message: fmt.Sprintf("TCP connection to %s:%d timed out after %v", host, port, err),
			Hint: fmt.Sprintf(
				"No route to host or packet dropped on %s:%d. "+
					"Check security group inbound rules, NACLs, and host-based firewall. "+
					"Try: nc -zv %s %d from the CI runner to confirm.",
				host, port, host, port,
			),
			Err: err,
		}
	}

	// ── Check Error Message Patterns ─────────────────────────────────
	// Connection string matching is fragile but necessary because Go
	// doesn't have typed error codes for TCP dial failures. These strings
	// have been stable across Go versions for over a decade.
	msg := err.Error()

	switch {
	// ── E004: Connection Refused ──────────────────────────────────
	// The remote host received our SYN and responded with a RST.
	// This means the host is reachable but nothing is listening on the port.
	// Common causes: service not started, wrong port, or iptables REJECT.
	case strings.Contains(msg, "connection refused"):
		return &result.CheckError{
			Code:    result.ErrTCPRefused,
			Message: fmt.Sprintf("Connection refused on %s:%d", host, port),
			Hint: fmt.Sprintf(
				"Port %d is closed on %s. Check: (1) Is the service running? "+
					"(2) Is it listening on the correct port? "+
					"(3) Is there a firewall rule using REJECT instead of DROP?",
				port, host,
			),
			Err: err,
		}

	// ── E006: Connection Reset ────────────────────────────────────
	// Similar to refused, but the RST came AFTER the connection was
	// established. This usually means an application-layer firewall
	// or intrusion detection system is actively blocking the connection.
	case strings.Contains(msg, "connection reset by peer"):
		return &result.CheckError{
			Code:    result.ErrTCPReset,
			Message: fmt.Sprintf("Connection reset by peer on %s:%d", host, port),
			Hint: fmt.Sprintf(
				"Host %s is reachable but actively rejecting after connection established. "+
					"Check: (1) fail2ban or rate limiting (2) Application-layer firewall "+
					"(3) IP whitelist rules.",
				host,
			),
			Err: err,
		}

	// ── E001: DNS Resolution Failure ─────────────────────────────
	// Go's net.DialTimeout handles DNS internally. If the hostname
	// can't be resolved, the error message will mention it.
	case strings.Contains(msg, "no such host"):
		return &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("Hostname %q does not resolve to an IP address", host),
			Hint: fmt.Sprintf(
				"DNS resolution failed for %q. Check: (1) Is the hostname spelled correctly? "+
					"(2) Is the DNS record published? (3) Is the DNS server reachable from this network? "+
					"Try: dig %s +short",
				host, host,
			),
			Err: err,
		}
	}

	// ── Fallback ──────────────────────────────────────────────────
	// If we don't recognize the error pattern, we return a generic
	// E004 with the original error message. This is a safe fallback
	// because E004 means "connection failed" which is always true when
	// err != nil.
	return &result.CheckError{
		Code:    result.ErrTCPRefused,
		Message: fmt.Sprintf("TCP connection to %s:%d failed: %s", host, port, msg),
		Hint: fmt.Sprintf(
			"Unexpected error connecting to %s:%d. "+
				"Check: (1) Network connectivity from this host (2) Firewall rules "+
				"(3) Whether the target service is healthy.",
			host, port,
		),
		Err: err,
	}
}
