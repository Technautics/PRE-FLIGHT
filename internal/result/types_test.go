// =============================================================================
// File: types_test.go — Result Types Tests
//
// WHAT THIS FILE DOES:
// Tests for the core data model types — CheckResult, Status, CheckError,
// Report, Summary, and TLSResult. These are pure logic tests (no network
// calls) that verify the integration between result types and the error
// taxonomy.
// =============================================================================

package result

import (
	"testing"
	"time"
)

// ── Status Tests ──────────────────────────────────────────────────────────

func TestStatus_String(t *testing.T) {
	tests := []struct {
		status Status
		want   string
	}{
		{StatusPass, "pass"},
		{StatusWarn, "warn"},
		{StatusFail, "fail"},
		{Status(99), "unknown"}, // Unknown status should return "unknown"
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.status.String(); got != tt.want {
				t.Errorf("Status.String() = %q, want %q", got, tt.want)
			}
		})
	}
}

// ── CheckError Tests ──────────────────────────────────────────────────────

func TestCheckError_Error(t *testing.T) {
	tests := []struct {
		name  string
		err   *CheckError
		want  string
	}{
		{
			name: "TCP refused error",
			err: &CheckError{
				Code:    ErrTCPRefused,
				Message: "connection refused on port 5432",
				Hint:    "Check the service is running and firewall rules",
			},
			want: "[E004] connection refused on port 5432",
		},
		{
			name: "TLS expired error",
			err: &CheckError{
				Code:    ErrTLSExpired,
				Message: "TLS certificate expired 3 days ago",
				Hint:    "Renew the certificate immediately",
			},
			want: "[E007] TLS certificate expired 3 days ago",
		},
		{
			name: "DNS timeout error",
			err: &CheckError{
				Code:    ErrDNSTimeout,
				Message: "DNS resolution timed out",
				Hint:    "Check DNS server reachability",
			},
			want: "[E002] DNS resolution timed out",
		},
		{
			name: "HTTP status mismatch",
			err: &CheckError{
				Code:    ErrHTTPStatusMismatch,
				Message: "expected 200, got 503",
				Hint:    "Check the health endpoint",
			},
			want: "[E011] expected 200, got 503",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("CheckError.Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckError_Unwrap(t *testing.T) {
	// Verify that Unwrap returns the original error
	original := "underlying error"
	err := &CheckError{
		Code:    ErrTCPRefused,
		Message: "connection failed",
		Hint:    "check the service",
		Err:     &testError{msg: original},
	}

	unwrapped := err.Unwrap()
	if unwrapped == nil {
		t.Fatal("Unwrap() returned nil, expected underlying error")
	}
	if unwrapped.Error() != original {
		t.Errorf("Unwrap() = %q, want %q", unwrapped.Error(), original)
	}
}

// testError is a simple error type for testing error wrapping.
type testError struct {
	msg string
}

func (e *testError) Error() string {
	return e.msg
}

// ── Report Tests ──────────────────────────────────────────────────────────

func TestReport_Fields(t *testing.T) {
	report := &Report{
		Version:    "1.0.0",
		Manifest:   "test.yaml",
		Env:        "prod",
		StartedAt:  "2026-06-23T00:00:00Z",
		DurationMs: 1234,
		Summary: Summary{
			Total:  3,
			Passed: 2,
			Warned: 0,
			Failed: 1,
		},
		Checks: []CheckResult{
			{
				Name:     "pass-check",
				Type:     "tcp",
				Target:   "example.com:443",
				Status:   StatusPass,
				Duration: 100 * time.Millisecond,
			},
			{
				Name:     "fail-check",
				Type:     "http",
				Target:   "https://example.com/health",
				Status:   StatusFail,
				Duration: 5 * time.Second,
				Error: &CheckError{
					Code:    ErrHTTPTimeout,
					Message: "request timed out",
					Hint:    "check the endpoint",
				},
			},
		},
		ExitCode: 1,
	}

	if report.Summary.Total != 3 {
		t.Errorf("expected Total=3, got %d", report.Summary.Total)
	}
	if report.Summary.Passed != 2 {
		t.Errorf("expected Passed=2, got %d", report.Summary.Passed)
	}
	if report.Summary.Failed != 1 {
		t.Errorf("expected Failed=1, got %d", report.Summary.Failed)
	}
	if report.ExitCode != 1 {
		t.Errorf("expected ExitCode=1, got %d", report.ExitCode)
	}
	if len(report.Checks) != 2 {
		t.Errorf("expected 2 checks, got %d", len(report.Checks))
	}
}

// ── TLSResult Tests ───────────────────────────────────────────────────────

func TestTLSResult_Fields(t *testing.T) {
	result := &TLSResult{
		Subject:          "CN=example.com, O=Example Corp",
		Issuer:           "CN=Internal CA",
		ExpiryUTC:        "2026-12-23T00:00:00Z",
		DaysUntilExpiry:  183,
		SkipVerifyActive: false,
	}

	if result.DaysUntilExpiry != 183 {
		t.Errorf("expected 183 days, got %d", result.DaysUntilExpiry)
	}
	if result.SkipVerifyActive {
		t.Error("expected SkipVerifyActive false")
	}
}
