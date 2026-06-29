// =============================================================================
// File: dns.go — DNS Resolution Check with Record Type and CIDR Assertion
//
// WHAT THIS FILE DOES:
// Performs DNS resolution checks against a hostname and optionally asserts
// that the resolved IPs fall within expected CIDR ranges. It supports
// multiple DNS record types (A, AAAA, CNAME, TXT) and custom DNS resolvers.
//
// WHY DNS CHECKS ARE CRITICAL (PRD §9.3):
// DNS failures are one of the most common and hardest-to-debug deployment
// issues. Common failure modes:
//   - Split-horizon DNS: the CI runner resolves a different IP than production
//   - Stale CNAME records after a blue/green cutover
//   - DNS propagation delays after a record change
//   - Wrong resolver configuration in cloud environments
//
// The DNS check catches all of these BEFORE code is deployed by:
//   1. Resolving the hostname through a configurable DNS server
//   2. Verifying the record type matches expectations
//   3. Asserting resolved IPs fall within expected CIDR ranges
//   4. Asserting CNAME targets match expected values
//
// CUSTOM RESOLVER SUPPORT (FR-19):
// This is critical for cloud environments where the system DNS may differ
// from the production DNS. For example:
//   - AWS: use 169.254.169.253:53 (VPC DNS)
//   - GCP: use 169.254.169.254:53 (metadata DNS)
//   - Kubernetes: use kube-dns:53 (cluster DNS)
//   - Public: use 8.8.8.8:53 or 1.1.1.1:53
//
// CIDR ASSERTION (FR-18):
// After resolving IPs, you can assert they fall within expected CIDR ranges.
// This catches split-horizon DNS issues where a hostname resolves to a
// private IP inside the VPC but a public IP from the CI runner.
// =============================================================================

package checker

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/technautics/preflight/internal/manifest"
	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// RunDNS — Execute a DNS resolution check (PRD §9.3, FR-18, FR-19, FR-20)
// ---------------------------------------------------------------------------
// This function is the entry point for all DNS checks. It:
//   1. Creates a custom resolver if specified (or uses the system default)
//   2. Dispatches to the appropriate resolution function based on record type
//   3. Runs any configured assertions (CIDR, CNAME)
//   4. Returns a CheckResult with the resolution outcome
//
// The dispatch pattern separates concerns:
//   - RunDNS() — parses config, creates resolver, dispatches
//   - resolveA() — handles A record lookups + CIDR assertions
//   - resolveAAAA() — handles AAAA record lookups + IPv6 filtering
//   - resolveCNAME() — handles CNAME lookups + target assertion
//   - resolveTXT() — handles TXT lookups + existence check

func RunDNS(ctx context.Context, check manifest.Check) *result.CheckResult {
	start := time.Now()

	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "dns",
		Target: check.Host,
	}

	// ─── Build Custom Resolver (if specified) ────────────────────────
	// The resolver field in the manifest lets you specify an alternate
	// DNS server. Without it, the system default resolver is used (which
	// reads /etc/resolv.conf on Linux).
	resolver := net.DefaultResolver
	if check.Resolver != "" {
		// We create a custom resolver that routes queries through the
		// specified DNS server. The PreferGo: true flag ensures we use
		// Go's built-in DNS resolver (not cgo) for portability.
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				// Override the DNS server address. Normally Go would use
				// the system DNS servers from /etc/resolv.conf, but we
				// redirect all DNS queries to the user-specified resolver.
				d := net.Dialer{Timeout: check.Timeout}
				return d.DialContext(ctx, "udp", check.Resolver)
			},
		}
	}

	// ─── Dispatch by Record Type (FR-20) ─────────────────────────────
	// Each record type has its own resolution logic and assertions.
	// Unsupported types return an error immediately.
	switch strings.ToUpper(check.RecordType) {
	case "A":
		res = resolveA(ctx, resolver, check)
	case "AAAA":
		res = resolveAAAA(ctx, resolver, check)
	case "CNAME":
		res = resolveCNAME(ctx, resolver, check)
	case "TXT":
		res = resolveTXT(ctx, resolver, check)
	default:
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrManifestInvalid,
			Message: fmt.Sprintf("unsupported DNS record type: %s (supported: A, AAAA, CNAME, TXT)", check.RecordType),
			Hint:    "Check the record_type field in your manifest. Supported values: A, AAAA, CNAME, TXT.",
		}
	}

	res.Duration = time.Since(start)
	return res
}

// ---------------------------------------------------------------------------
// resolveA — A Record (IPv4) Resolution with CIDR Assertion
// ---------------------------------------------------------------------------
// Performs a host lookup and asserts that at least one resolved IPv4 address
// falls within the expected CIDR ranges. If no expected IPs are specified,
// the check passes as long as the hostname resolves to at least one IP.
//
// The CIDR assertion works by parsing each returned IP and checking it
// against each CIDR prefix using netip.Prefix.Contains().

func resolveA(ctx context.Context, resolver *net.Resolver, check manifest.Check) *result.CheckResult {
	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "dns",
		Target: check.Host,
	}

	// Step 1: Look up hostname
	ips, err := resolver.LookupHost(ctx, check.Host)
	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyDNSError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}

	// Step 2: Check that we got at least one IP
	if len(ips) == 0 {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("No A records found for %s (hostname exists but returns no addresses)", check.Host),
			Hint:    "The hostname resolved successfully but returned no A records. Check your DNS zone configuration.",
		}
		return res
	}

	// Step 3: Assert IPs match expected CIDRs (if specified)
	if len(check.ExpectedIPs) > 0 {
		if err := assertIPsInCIDRs(ips, check.ExpectedIPs); err != nil {
			res.Status = result.StatusFail
			res.Error = &result.CheckError{
				Code:    result.ErrDNSIPMismatch,
				Message: fmt.Sprintf("Resolved A records for %s are [%s] — %s", check.Host, strings.Join(ips, ", "), err.Error()),
				Hint: fmt.Sprintf(
					"Expected IPs to fall within: %s. "+
						"Possible split-horizon DNS mismatch or stale DNS record. "+
						"Verify with: dig %s A +short",
					strings.Join(check.ExpectedIPs, ", "), check.Host,
				),
			}
			return res
		}
	}

	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// resolveAAAA — AAAA Record (IPv6) Resolution with CIDR Assertion
// ---------------------------------------------------------------------------
// Same as resolveA but filters results to IPv6 addresses only.
// Uses net/netip to parse and check address family (Is6()).

func resolveAAAA(ctx context.Context, resolver *net.Resolver, check manifest.Check) *result.CheckResult {
	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "dns",
		Target: check.Host,
	}

	ips, err := resolver.LookupHost(ctx, check.Host)
	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyDNSError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}

	// Filter to IPv6 addresses only
	var v6IPs []string
	for _, ip := range ips {
		parsed, err := netip.ParseAddr(ip)
		if err == nil && parsed.Is6() {
			v6IPs = append(v6IPs, ip)
		}
	}

	if len(v6IPs) == 0 {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("No AAAA records found for %s (hostname has no IPv6 addresses)", check.Host),
			Hint:    "The hostname resolved but no IPv6 AAAA records were returned. Check AAAA record configuration in DNS.",
		}
		return res
	}

	if len(check.ExpectedIPs) > 0 {
		if err := assertIPsInCIDRs(v6IPs, check.ExpectedIPs); err != nil {
			res.Status = result.StatusFail
			res.Error = &result.CheckError{
				Code:    result.ErrDNSIPMismatch,
				Message: fmt.Sprintf("Resolved AAAA records for %s are [%s] — %s", check.Host, strings.Join(v6IPs, ", "), err.Error()),
				Hint:    fmt.Sprintf("IPv6 resolution doesn't match expected CIDRs: %s", strings.Join(check.ExpectedIPs, ", ")),
			}
			return res
		}
	}

	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// resolveCNAME — CNAME Record Resolution with Target Assertion
// ---------------------------------------------------------------------------
// Follows the CNAME chain and asserts that it terminates at the expected
// target. This is useful for verifying blue/green cutovers where the CNAME
// should point to the new active environment.

func resolveCNAME(ctx context.Context, resolver *net.Resolver, check manifest.Check) *result.CheckResult {
	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "dns",
		Target: check.Host,
	}

	cname, err := resolver.LookupCNAME(ctx, check.Host)
	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyDNSError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}

	// Assert CNAME target matches expected value (case-insensitive)
	if check.ExpectedCNAME != "" && !strings.EqualFold(cname, check.ExpectedCNAME) {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrDNSIPMismatch,
			Message: fmt.Sprintf("CNAME for %s points to %q, expected %q", check.Host, cname, check.ExpectedCNAME),
			Hint: "CNAME points to an unexpected target. " +
				"This often happens after a blue/green switch. " +
				"Verify with: dig " + check.Host + " CNAME +short",
		}
		return res
	}

	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// resolveTXT — TXT Record Resolution
// ---------------------------------------------------------------------------
// Simple existence check for TXT records. No assertions beyond "at least
// one TXT record exists". This is useful for verifying domain ownership
// records (e.g., for Let's Encrypt or AWS SES).

func resolveTXT(ctx context.Context, resolver *net.Resolver, check manifest.Check) *result.CheckResult {
	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "dns",
		Target: check.Host,
	}

	records, err := resolver.LookupTXT(ctx, check.Host)
	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyDNSError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}

	if len(records) == 0 {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("No TXT records found for %s", check.Host),
			Hint:    "The hostname resolved but no TXT records were returned. Check your TXT record configuration.",
		}
		return res
	}

	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// assertIPsInCIDRs — Check that at least one IP falls within expected CIDRs
// ---------------------------------------------------------------------------
// This is the core CIDR assertion logic. It:
//   1. Parses each expected CIDR string into a netip.Prefix
//   2. Parses each resolved IP string into a netip.Addr
//   3. Returns nil (pass) if ANY IP falls within ANY CIDR
//   4. Returns an error if NO IP matches any CIDR
//
// Using net/netip (instead of net.ParseCIDR + net.ParseIP) because:
//   - netip.Prefix.Contains() is the standard way to check CIDR membership
//   - netip.Addr is a value type (no heap allocation) — better performance
//   - netip handles both IPv4 and IPv6 transparently

func assertIPsInCIDRs(ips []string, cidrs []string) error {
	// Parse all CIDR prefixes upfront. Invalid CIDRs cause a fatal error
	// rather than being silently ignored.
	var parsedCIDRs []netip.Prefix
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("invalid CIDR notation %q: %s", cidr, err.Error())
		}
		parsedCIDRs = append(parsedCIDRs, prefix)
	}

	// If no CIDRs specified, there's nothing to assert — pass.
	if len(parsedCIDRs) == 0 {
		return nil
	}

	// Check each IP against each CIDR. We only need ONE match.
	for _, ipStr := range ips {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			// If an IP doesn't parse (unlikely for valid DNS results),
			// skip it and check the next one.
			continue
		}
		for _, cidr := range parsedCIDRs {
			if cidr.Contains(addr) {
				return nil // Found a match — pass
			}
		}
	}

	// No matches found — fail with a descriptive message.
	return fmt.Errorf("none of the resolved IPs fall within expected CIDR ranges: %v", cidrs)
}

// ---------------------------------------------------------------------------
// classifyDNSError — Map DNS errors to the error taxonomy (PRD §9.3, §16)
// ---------------------------------------------------------------------------
// Maps Go DNS resolver errors to preflight error codes:
//   - "no such host" / "NXDOMAIN" → E001 (DNS_NXDOMAIN)
//   - "i/o timeout" / "timeout"   → E002 (DNS_TIMEOUT)
//   - "server misbehaving"        → E002 (DNS_TIMEOUT)
//   - Everything else             → E001 (DNS_NXDOMAIN — safe fallback)

func classifyDNSError(err error, check manifest.Check) *result.CheckError {
	msg := err.Error()

	switch {
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "NXDOMAIN"):
		return &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("Hostname %q does not exist in DNS (NXDOMAIN)", check.Host),
			Hint: fmt.Sprintf(
				"The domain %q does not resolve. "+
					"Check: (1) Is the hostname spelled correctly? (2) Is the zone published? "+
					"(3) Has the DNS record propagated? Try: dig %s +short",
				check.Host, check.Host,
			),
			Err: err,
		}

	case strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "timeout"):
		return &result.CheckError{
			Code:    result.ErrDNSTimeout,
			Message: fmt.Sprintf("DNS resolution for %q timed out", check.Host),
			Hint: fmt.Sprintf(
				"DNS server not responding. Try: (1) Specify a different resolver "+
					"(e.g., 8.8.8.8:53) in the manifest (2) Check DNS server health "+
					"(3) Verify network connectivity to port 53",
			),
			Err: err,
		}

	case strings.Contains(msg, "server misbehaving"):
		return &result.CheckError{
			Code:    result.ErrDNSTimeout,
			Message: fmt.Sprintf("DNS server returned malformed response for %q", check.Host),
			Hint:    "The DNS server is reachable but returning invalid responses. Try specifying an alternate resolver in the manifest (resolver field).",
			Err:     err,
		}
	}

	return &result.CheckError{
		Code:    result.ErrDNSNXDOMAIN,
		Message: fmt.Sprintf("DNS resolution for %q failed: %s", check.Host, msg),
		Hint:    "Check DNS configuration and network connectivity to DNS servers.",
		Err:     err,
	}
}
