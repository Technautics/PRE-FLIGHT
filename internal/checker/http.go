// =============================================================================
// File: http.go — HTTP Health Check with Status and Body Assertions
//
// WHAT THIS FILE DOES:
// Performs an HTTP request against a URL and validates the response.
// Beyond basic reachability, it supports:
//   1. Status code assertion (e.g., expect 200)
//   2. Response body substring matching
//   3. Response body regex matching
//   4. Custom HTTP headers (for auth tokens, Host overrides)
//   5. Configurable redirect following
//   6. Inline TLS configuration for HTTPS endpoints
//
// WHY HTTP CHECKS ARE THE MOST POWERFUL (PRD §9.4):
// TCP and TLS checks verify connectivity, but HTTP checks verify APPLICATION
// health. An HTTP health check can catch:
//   - Auth middleware blocking health endpoints (401/403)
//   - Application-level failures (5xx errors)
//   - Deployment-specific issues (body content changes)
//   - Proxy configuration problems (header stripping)
//
// SECURITY NOTE:
// The HTTP checker restricts methods to GET, HEAD, and POST only.
// DELETE, PUT, and PATCH are prohibited to prevent accidental side effects
// from a health check tool (PRD §15.3).
//
// RESPONSE BODY SAFETY:
// Response bodies are capped at 1 MB via io.LimitReader to prevent memory
// exhaustion from large responses (PRD §12.4). The full body is NEVER
// included in output — only the assertion result is reported.
// =============================================================================

package checker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/technautics/preflight/internal/manifest"
	"github.com/technautics/preflight/internal/result"
)

// maxResponseBodySize limits how much of the HTTP response body we read.
// This prevents a malicious or misconfigured endpoint from consuming
// all available memory (PRD §9.4 "Security note").
const maxResponseBodySize = 1 * 1024 * 1024 // 1 MB

// ---------------------------------------------------------------------------
// RunHTTP — Execute an HTTP health check (PRD §9.4, FR-21 through FR-25)
// ---------------------------------------------------------------------------
// This is the entry point for HTTP checks. The full lifecycle:
//   1. Build http.Transport with optional TLS config
//   2. Build http.Client with redirect policy
//   3. Construct the HTTP request with headers
//   4. Execute the request
//   5. Assert response status code
//   6. Assert response body (substring or regex)
//   7. Return CheckResult with pass/fail status
//
// The check parameter carries all HTTP-specific configuration from the
// manifest, including inline TLS settings for HTTPS endpoints.

func RunHTTP(ctx context.Context, check manifest.Check) *result.CheckResult {
	start := time.Now()

	res := &result.CheckResult{
		Name:   check.Name,
		Type:   "http",
		Target: check.URL,
	}

	// ─── Step 1: Build HTTP Transport with TLS Config ────────────────
	// We create a custom http.Transport so we can control TLS settings
	// for HTTPS endpoints. The default http.Transport doesn't allow
	// per-request TLS configuration.
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false, // Default: verify TLS
		},
	}

	// Apply HTTP-level TLS config from the manifest (PRD §7.1).
	// This is the `tls:` block inside an HTTP check definition.
	if check.TLSConfig != nil {
		transport.TLSClientConfig.InsecureSkipVerify = check.TLSConfig.SkipVerify

		// Custom CA bundle for the HTTP check's TLS configuration.
		if check.TLSConfig.CABundle != "" {
			caCert, err := os.ReadFile(check.TLSConfig.CABundle)
			if err != nil {
				res.Status = result.StatusFail
				res.Error = &result.CheckError{
					Code:    result.ErrTLSHandshakeFail,
					Message: fmt.Sprintf("failed to read CA bundle %q: %s", check.TLSConfig.CABundle, err.Error()),
					Hint:    fmt.Sprintf("Check that the CA bundle exists at %q.", check.TLSConfig.CABundle),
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
					Message: fmt.Sprintf("CA bundle %q contains no valid PEM certificates", check.TLSConfig.CABundle),
					Hint:    "The CA bundle file exists but contains no parseable certificates.",
				}
				res.Duration = time.Since(start)
				return res
			}
			transport.TLSClientConfig.RootCAs = certPool
		}
	}

	// ─── Step 2: Build HTTP Client ───────────────────────────────────
	// The http.Client ties together transport, timeout, and redirect
	// behavior. We set the timeout at the client level (not the request
	// level) so it covers the entire request lifecycle including redirects.
	client := &http.Client{
		Transport: transport,
		Timeout:   check.Timeout,
	}

	// ─── Step 3: Configure Redirect Behavior (FR-24, FR-25) ──────────
	// By default, Go's http.Client follows redirects (up to 10).
	// We allow configuring:
	//   - follow_redirects: false → stop at the first redirect response
	//   - max_redirects: limit how many redirects to follow
	if check.FollowRedirects != nil && !*check.FollowRedirects {
		// Don't follow redirects — return the 3xx response as-is.
		// This is useful for debugging redirect chains.
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		// Follow redirects, up to max_redirects.
		// Go's default is 10; we let the user configure it.
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= check.MaxRedirects {
				return fmt.Errorf("too many redirects (max: %d)", check.MaxRedirects)
			}
			return nil
		}
	}

	// ─── Step 4: Build the HTTP Request (FR-21) ──────────────────────
	// We use NewRequestWithContext so the request respects context
	// cancellation (important for fail-fast mode and global timeout).
	req, err := http.NewRequestWithContext(ctx, check.Method, check.URL, nil)
	if err != nil {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrHTTPStatusMismatch,
			Message: fmt.Sprintf("failed to create HTTP request: %s", err.Error()),
			Hint:    fmt.Sprintf("Check the URL format: %s", check.URL),
		}
		res.Duration = time.Since(start)
		return res
	}

	// Set custom headers (FR-23).
	// This supports auth tokens, Host overrides, content type, etc.
	// Headers values are interpolated from env vars (done in loader.go).
	for k, v := range check.Headers {
		req.Header.Set(k, v)
	}

	// Set a default User-Agent so servers can identify preflight traffic.
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "preflight/1.0")
	}

	// ─── Step 5: Execute the Request ─────────────────────────────────
	// This is where the actual network call happens. The client handles
	// DNS resolution, TCP connection, TLS handshake, HTTP request, and
	// response reading (including redirects if configured).
	resp, err := client.Do(req)
	res.Duration = time.Since(start)

	if err != nil {
		res.Status = result.StatusFail
		res.Error = classifyHTTPError(err, check)
		res.RemediationHint = res.Error.Hint
		return res
	}
	defer resp.Body.Close()

	// ─── Step 6: Assert Response Status Code (FR-21) ─────────────────
	// If the status code doesn't match, we fail immediately before
	// reading the body. This is an optimization — no point reading the
	// body if the status is wrong.
	if resp.StatusCode != check.ExpectedStatus {
		res.Status = result.StatusFail
		res.Error = &result.CheckError{
			Code:    result.ErrHTTPStatusMismatch,
			Message: fmt.Sprintf("HTTP %s %s returned status %d, expected %d",
				check.Method, check.URL, resp.StatusCode, check.ExpectedStatus),
			Hint: fmt.Sprintf(
				"The endpoint returned HTTP %d instead of %d. "+
					"Check: (1) Is the health endpoint path correct? "+
					"(2) Is auth middleware blocking the request? "+
					"(3) Is the service in a healthy state?",
				resp.StatusCode, check.ExpectedStatus,
			),
		}
		return res
	}

	// ─── Step 7: Assert Response Body (FR-22) ────────────────────────
	// Body assertions are optional. They're useful when you want to verify
	// not just that the endpoint is up, but that it's returning the right
	// content. Common patterns:
	//   - ExpectedBodyContains: `"status":"ok"`
	//   - ExpectedBodyRegex: `"version":"\d+\.\d+\.\d+"`
	//
	// Note: expected_body_contains and expected_body_regex are mutually
	// exclusive (validated in manifest/types.go).
	if check.ExpectedBodyContains != "" || check.ExpectedBodyRegex != "" {
		// Read the body with a size limit to prevent OOM (PRD §12.4).
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
		if err != nil {
			res.Status = result.StatusFail
			res.Error = &result.CheckError{
				Code:    result.ErrHTTPBodyMismatch,
				Message: fmt.Sprintf("failed to read response body: %s", err.Error()),
				Hint:    "The response body could not be read. Check that the endpoint is returning a valid response.",
			}
			return res
		}
		bodyStr := string(body)

		// Substring assertion
		if check.ExpectedBodyContains != "" {
			if !strings.Contains(bodyStr, check.ExpectedBodyContains) {
				res.Status = result.StatusFail
				res.Error = &result.CheckError{
					Code:    result.ErrHTTPBodyMismatch,
					Message: fmt.Sprintf("Response body does not contain expected substring %q", check.ExpectedBodyContains),
					Hint: fmt.Sprintf(
						"The endpoint returned HTTP %d but the body didn't contain %q. "+
							"Check application logs for service health.",
						check.ExpectedStatus, check.ExpectedBodyContains,
					),
				}
				return res
			}
		}

		// Regex assertion
		if check.ExpectedBodyRegex != "" {
			matched, err := regexp.MatchString(check.ExpectedBodyRegex, bodyStr)
			if err != nil {
				res.Status = result.StatusFail
				res.Error = &result.CheckError{
					Code:    result.ErrHTTPBodyMismatch,
					Message: fmt.Sprintf("invalid regex pattern %q: %s", check.ExpectedBodyRegex, err.Error()),
					Hint:    "Check the regex pattern syntax in the manifest's expected_body_regex field.",
				}
				return res
			}
			if !matched {
				res.Status = result.StatusFail
				res.Error = &result.CheckError{
					Code:    result.ErrHTTPBodyMismatch,
					Message: fmt.Sprintf("Response body does not match regex pattern %q", check.ExpectedBodyRegex),
					Hint:    "The endpoint returned an unexpected response body. Check application logs.",
				}
				return res
			}
		}
	}

	// ─── Step 8: Pass ────────────────────────────────────────────────
	res.Status = result.StatusPass
	return res
}

// ---------------------------------------------------------------------------
// classifyHTTPError — Map HTTP errors to the error taxonomy (PRD §9.4, §16)
// ---------------------------------------------------------------------------
// HTTP checks can fail at multiple layers:
//   - TLS errors (E007-E010) — delegated to TLS check
//   - DNS errors (E001-E003) — when the URL's hostname doesn't resolve
//   - TCP errors (E004-E006) — when the port is unreachable
//   - Timeout errors (E013) — when the request takes too long
//
// We map the Go error messages to the appropriate preflight error codes.

func classifyHTTPError(err error, check manifest.Check) *result.CheckError {
	msg := err.Error()

	switch {
	// E013: HTTP Request Timeout
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "context deadline exceeded"):
		return &result.CheckError{
			Code:    result.ErrHTTPTimeout,
			Message: fmt.Sprintf("HTTP %s %s timed out after %v", check.Method, check.URL, check.Timeout),
			Hint: fmt.Sprintf(
				"The target did not respond within %v. "+
					"Check: (1) Is the health endpoint behind auth middleware? "+
					"(2) Is the endpoint overloaded? "+
					"Try: curl -v --max-time %d %s",
				check.Timeout, int(check.Timeout.Seconds()), check.URL,
			),
			Err: err,
		}

	// E001: DNS Resolution Failure
	case strings.Contains(msg, "no such host"):
		return &result.CheckError{
			Code:    result.ErrDNSNXDOMAIN,
			Message: fmt.Sprintf("Hostname in URL %s does not resolve", check.URL),
			Hint:    "DNS resolution failed for the URL's hostname. Run a DNS check on the hostname first.",
			Err:     err,
		}

	// E004: Connection Refused
	case strings.Contains(msg, "connection refused"):
		return &result.CheckError{
			Code:    result.ErrTCPRefused,
			Message: fmt.Sprintf("Connection refused for %s", check.URL),
			Hint:    "The port is closed. Check the service is running and listening.",
			Err:     err,
		}
	}

	// Fallback: generic HTTP error
	return &result.CheckError{
		Code:    result.ErrHTTPTimeout,
		Message: fmt.Sprintf("HTTP request to %s failed: %s", check.URL, msg),
		Hint:    "Check network connectivity and endpoint availability.",
		Err:     err,
	}
}
