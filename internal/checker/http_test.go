// =============================================================================
// File: http_test.go — HTTP Check Unit Tests
//
// WHAT THIS FILE DOES:
// Tests the HTTP health check implementation using Go's httptest package.
// httptest.NewServer creates a real HTTP server on a random port that we
// can control — returning specific status codes, headers, and body content.
// This lets us test all HTTP check scenarios without real network calls.
//
// TEST SCENARIOS:
// 1. Healthy endpoint → check passes
// 2. Wrong status code → check fails with E011
// 3. Body substring match → check passes when body contains expected text
// 4. Body substring mismatch → check fails with E012
// 5. Custom headers → check succeeds when server validates auth header
// =============================================================================

package checker

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/technautics/preflight/internal/manifest"
)

func TestRunHTTP(t *testing.T) {
	tests := []struct {
		name       string
		setupServer func() *httptest.Server
		check      manifest.Check
		wantPass   bool
	}{
		{
			name: "healthy endpoint passes",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `{"status":"ok"}`)
				}))
			},
			check: manifest.Check{
				Name:           "health-check",
				Type:           manifest.CheckHTTP,
				Method:         "GET",
				ExpectedStatus: http.StatusOK,
				Timeout:        5 * time.Second,
			},
			wantPass: true,
		},
		{
			name: "wrong status code fails",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusServiceUnavailable) // 503
				}))
			},
			check: manifest.Check{
				Name:           "status-check",
				Type:           manifest.CheckHTTP,
				Method:         "GET",
				ExpectedStatus: http.StatusOK, // Expect 200, get 503
				Timeout:        5 * time.Second,
			},
			wantPass: false,
		},
		{
			name: "body contains assertion passes",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `{"status":"healthy","version":"1.0"}`)
				}))
			},
			check: manifest.Check{
				Name:                 "body-check",
				Type:                 manifest.CheckHTTP,
				Method:               "GET",
				ExpectedStatus:       http.StatusOK,
				ExpectedBodyContains: "healthy",
				Timeout:              5 * time.Second,
			},
			wantPass: true,
		},
		{
			name: "body contains assertion fails on mismatch",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `{"status":"degraded"}`) // Body doesn't contain "healthy"
				}))
			},
			check: manifest.Check{
				Name:                 "body-fail",
				Type:                 manifest.CheckHTTP,
				Method:               "GET",
				ExpectedStatus:       http.StatusOK,
				ExpectedBodyContains: "healthy",
				Timeout:              5 * time.Second,
			},
			wantPass: false,
		},
		{
			name: "custom auth header works",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Only return 200 if the Authorization header is correct
					if r.Header.Get("Authorization") == "Bearer test-token" {
						w.WriteHeader(http.StatusOK)
					} else {
						w.WriteHeader(http.StatusUnauthorized)
					}
				}))
			},
			check: manifest.Check{
				Name:           "header-check",
				Type:           manifest.CheckHTTP,
				Method:         "GET",
				ExpectedStatus: http.StatusOK,
				Timeout:        5 * time.Second,
				Headers: map[string]string{
					"Authorization": "Bearer test-token",
				},
			},
			wantPass: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Start a test HTTP server for this test case.
			// Each test gets its own server with controlled behavior.
			server := tt.setupServer()
			defer server.Close()

			// Set the check URL to the test server's address.
			// The httptest server runs on a random local port.
			tt.check.URL = server.URL

			ctx := context.Background()
			result := RunHTTP(ctx, tt.check)

			// Verify pass/fail status
			if tt.wantPass && result.Status != 0 { // StatusPass = 0
				t.Errorf("RunHTTP() expected pass, got status=%v error=%v", result.Status, result.Error)
			}
			if !tt.wantPass && result.Status != 2 { // StatusFail = 2
				t.Errorf("RunHTTP() expected fail, got status=%v error=%v", result.Status, result.Error)
			}

			// Verify duration is set (should be > 0ms for any real HTTP call)
			if result.Duration <= 0 {
				t.Errorf("RunHTTP() expected positive duration, got %v", result.Duration)
			}

			// For failed checks, verify error details exist
			if !tt.wantPass && result.Error == nil {
				t.Error("RunHTTP() expected non-nil error for failed check")
			}
		})
	}
}
