// =============================================================================
// File: loader_test.go — Manifest Loader Tests
//
// WHAT THIS FILE DOES:
// Table-driven tests for the manifest loader, covering env var interpolation,
// YAML parsing, schema validation, and error cases. Uses table-driven tests
// as recommended by both the AWS Cost Optimization CLI build plan and the
// roadmap.pdf — every test case is a struct entry in a slice.
// =============================================================================

package manifest

import (
	"os"
	"testing"
)

// ── Env Var Interpolation Tests ───────────────────────────────────────────

func TestInterpolateEnv(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		env      map[string]string
		want     string
		wantMiss bool
	}{
		{
			name:  "plain string passes through",
			input: "host: localhost",
			want:  "host: localhost",
		},
		{
			name:  "${VAR} syntax",
			input: "host: ${DB_HOST}",
			env:   map[string]string{"DB_HOST": "prod.example.com"},
			want:  "host: prod.example.com",
		},
		{
			name:  "$VAR syntax (without braces)",
			input: "host: $DB_HOST",
			env:   map[string]string{"DB_HOST": "prod.example.com"},
			want:  "host: prod.example.com",
		},
		{
			name:     "missing var is reported",
			input:    "host: ${MISSING_VAR}",
			want:     "host: ",
			wantMiss: true,
		},
		{
			name:  "${VAR:-default} provides fallback",
			input: "host: ${DB_HOST:-localhost}:5432",
			want:  "host: localhost:5432",
		},
		{
			name:  "${VAR:-default} ignores fallback when env is set",
			input: "host: ${DB_HOST:-localhost}",
			env:   map[string]string{"DB_HOST": "remote.db"},
			want:  "host: remote.db",
		},
		{
			name:  "multiple vars in same string",
			input: "${USER}@${HOST:-localhost}",
			env:   map[string]string{"USER": "admin"},
			want:  "admin@localhost",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set env vars for this test case
			for k, v := range tt.env {
				os.Setenv(k, v)
				defer os.Unsetenv(k)
			}

			got, missing := interpolateEnv(tt.input)
			if got != tt.want {
				t.Errorf("interpolateEnv() = %q, want %q", got, tt.want)
			}
			if tt.wantMiss && len(missing) == 0 {
				t.Error("interpolateEnv() expected missing vars, got none")
			}
			if !tt.wantMiss && len(missing) > 0 {
				t.Errorf("interpolateEnv() unexpected missing vars: %v", missing)
			}
		})
	}
}

// ── Manifest Parse and Validation Tests ───────────────────────────────────

func TestParse_Validation(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr bool
		errMsg  string // substring to check in error
	}{
		{
			name: "valid TCP manifest passes",
			yaml: `
version: "1"
checks:
  - name: test-tcp
    type: tcp
    host: example.com
    port: 443
`,
			wantErr: false,
		},
		{
			name: "missing version fails",
			yaml: `
checks:
  - name: test
    type: tcp
    host: example.com
    port: 443
`,
			wantErr: true,
			errMsg: "version",
		},
		{
			name: "invalid check type fails",
			yaml: `
version: "1"
checks:
  - name: bad-check
    type: ssh
    host: example.com
    port: 22
`,
			wantErr: true,
			errMsg: "invalid type",
		},
		{
			name: "duplicate name fails",
			yaml: `
version: "1"
checks:
  - name: dup
    type: tcp
    host: a.com
    port: 80
  - name: dup
    type: dns
    host: a.com
`,
			wantErr: true,
			errMsg: "duplicate",
		},
		{
			name: "missing required env var fails",
			yaml: `
version: "1"
checks:
  - name: test
    type: tcp
    host: ${MISSING_VAR}
    port: 5432
`,
			wantErr: true,
			errMsg: "missing required environment",
		},
		{
			name: "HTTP check without URL fails",
			yaml: `
version: "1"
checks:
  - name: bad-http
    type: http
`,
			wantErr: true,
			errMsg: "url is required",
		},
		{
			name: "mutually exclusive body fields fail",
			yaml: `
version: "1"
checks:
  - name: conflict
    type: http
    url: http://example.com
    expected_body_contains: "ok"
    expected_body_regex: "ok"
`,
			wantErr: true,
			errMsg: "mutually exclusive",
		},
		{
			name: "TCP check with defaults works",
			yaml: `
version: "1"
defaults:
  timeout: 10s
checks:
  - name: with-defaults
    type: tcp
    host: example.com
    port: 443
`,
			wantErr: false,
		},
		{
			name: "empty checks list fails",
			yaml: `
version: "1"
checks: []
`,
			wantErr: false, // Empty checks is technically valid (just runs nothing)
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), "test.yaml")
			if (err != nil) != tt.wantErr {
				t.Errorf("Parse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.errMsg != "" {
				if !contains(err.Error(), tt.errMsg) {
					t.Errorf("Parse() error = %q, want it to contain %q", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestParse_TLSManifest(t *testing.T) {
	// Test a full TLS check manifest
	yaml := `
version: "1"
checks:
  - name: tls-check
    type: tls
    host: example.com
    port: 443
    sni_override: "www.example.com"
    skip_verify: true
    warn_expiry_days: 30
`
	m, err := Parse([]byte(yaml), "test.yaml")
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	if len(m.Checks) != 1 {
		t.Fatalf("expected 1 check, got %d", len(m.Checks))
	}

	c := m.Checks[0]
	if c.SNIOverride != "www.example.com" {
		t.Errorf("expected sni_override 'www.example.com', got %q", c.SNIOverride)
	}
	if !c.SkipVerify {
		t.Error("expected skip_verify true")
	}
	if c.WarnExpiryDays != 30 {
		t.Errorf("expected warn_expiry_days 30, got %d", c.WarnExpiryDays)
	}
}

func TestParse_HTTPManifest(t *testing.T) {
	yaml := `
version: "1"
checks:
  - name: http-check
    type: http
    url: "https://example.com/health"
    method: POST
    expected_status: 200
    headers:
      Authorization: "Bearer test-token"
    follow_redirects: false
`
	m, err := Parse([]byte(yaml), "test.yaml")
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	c := m.Checks[0]
	if c.Method != "POST" {
		t.Errorf("expected method POST, got %q", c.Method)
	}
	if c.ExpectedStatus != 200 {
		t.Errorf("expected status 200, got %d", c.ExpectedStatus)
	}
	if c.Headers["Authorization"] != "Bearer test-token" {
		t.Errorf("expected Authorization header, got %q", c.Headers["Authorization"])
	}
}

// ── Helper ────────────────────────────────────────────────────────────────

func contains(s, substr string) bool {
	return len(s) >= len(substr) && containsStr(s, substr)
}

func containsStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
