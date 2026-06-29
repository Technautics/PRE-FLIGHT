// =============================================================================
// Package: manifest
//
// WHAT THIS FILE IS:
// The type definitions for preflight's declarative YAML manifest format.
// This is the "schema" — it defines what a valid preflight.yaml looks like,
// what fields are available for each check type, and how defaults cascade
// from the top-level defaults block down to individual checks.
//
// WHY IT EXISTS:
// The manifest is the user-facing API of preflight. Everything the tool does
// is driven by the checks defined in this YAML file. By defining Go structs
// with YAML struct tags, we get automatic YAML deserialization AND JSON
// serialization (for the --output json format) from the same structs.
//
// ARCHITECTURAL ROLE:
// The types defined here are used by:
//  - manifest/loader.go — which parses YAML into these structs
//  - checker/runner.go — which reads []Check to know what to run
//  - checker/tcp.go, tls.go, dns.go, http.go — which read Check fields
//
// The data flow is:
//   YAML file → loader.Parse() → Manifest → runner.RunAll() → []CheckResult
//
// DESIGN PHILOSOPHY:
// - Every exported field has both yaml and json tags for dual serialization
// - Optional fields use omitempty so output isn't cluttered with empty values
// - Struct tags match the PRD §7.1 schema specification exactly
// - Validation logic lives in Validate() method, not in UnmarshalYAML,
//   so we can return multiple validation errors at once
// =============================================================================

package manifest

import (
	"fmt"
	"time"
)

// ---------------------------------------------------------------------------
// Version — Manifest schema version identifier
// ---------------------------------------------------------------------------
// The version field in the YAML manifest lets us evolve the schema over time
// without breaking existing manifests. v1 is the only supported version for now.
// When we add new features (like gRPC checks in v1.2), we can increment this.

// Version identifies which revision of the manifest schema is being used.
type Version string

// CurrentVersion is the only supported manifest schema version.
const CurrentVersion Version = "1"

// ---------------------------------------------------------------------------
// CheckType — Enumeration of supported connectivity check types
// ---------------------------------------------------------------------------
// Each CheckType maps to a specific implementation in the checker package:
//   tcp  → checker.RunTCP()
//   tls  → checker.RunTLS()
//   dns  → checker.RunDNS()
//   http → checker.RunHTTP()
//
// Using a custom string type (not iota) means the YAML values ARE the
// constant values — you write "tcp" in YAML and it maps to CheckTCP directly.
// This is the idiomatic Go approach for string-backed enums.

// CheckType is the type of connectivity check to perform.
type CheckType string

const (
	CheckTCP  CheckType = "tcp"  // Verify TCP connection to host:port
	CheckTLS  CheckType = "tls"  // Perform TLS handshake + cert validation
	CheckDNS  CheckType = "dns"  // Resolve hostname and assert record details
	CheckHTTP CheckType = "http" // Execute HTTP request and assert response
)

// Valid returns true if the CheckType is one of the supported types.
// This is used during manifest validation (PRD §7.2).
func (ct CheckType) Valid() bool {
	switch ct {
	case CheckTCP, CheckTLS, CheckDNS, CheckHTTP:
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// Defaults — Global defaults applied to every check (PRD §7.1)
// ---------------------------------------------------------------------------
// The defaults block in the manifest lets you set once and reuse everywhere.
// For example, if most of your services have a 5-second timeout, you set it
// once in defaults and override only the exceptions per-check.
//
// The applyDefaults() method in loader.go copies these values to each check
// that hasn't explicitly set its own value. This is the "prototypal
// inheritance" pattern — check values override defaults, defaults fill in
// what checks don't specify.

// Defaults apply globally to all checks unless explicitly overridden.
type Defaults struct {
	Timeout          time.Duration `yaml:"timeout"`              // Per-check timeout (default: 5s)
	Retries          int           `yaml:"retries"`              // Number of retries on failure (default: 0)
	RetryDelay       time.Duration `yaml:"retry_delay"`          // Delay between retries (default: 1s)
	TLSWarnExpiryDays int          `yaml:"tls_warn_expiry_days"` // Warn if cert expires within N days (default: 14)
	Tags             []string      `yaml:"tags"`                 // Default tags for env filtering
}

// ---------------------------------------------------------------------------
// Check — A single connectivity check definition (PRD §7.1)
// ---------------------------------------------------------------------------
// This is the most important struct in the entire application. Every line
// in a preflight.yaml checks array becomes one Check instance. The Check
// struct holds ALL configuration for ANY check type — fields that don't
// apply to the current type (e.g., ExpectedBodyContains for a TCP check)
// are simply ignored.
//
// The YAML struct tags control how the YAML is deserialized. Fields with
// ",omitempty" are optional — they won't cause errors if missing from YAML.
// Fields without ",omitempty" but with a reasonable default (like Method
// defaulting to "GET") are applied in applyDefaults().

// Check defines a single connectivity check with all its configuration.
type Check struct {
	// ── Common Fields (present for all check types) ─────────────────────
	// These fields exist in every check regardless of type.

	// Name is a human-readable identifier for this check. Must be unique
	// within a manifest. Displayed in terminal output and JSON.
	// Example: "postgres-primary"
	Name string `yaml:"name" json:"name"`

	// Type determines what kind of check to run: tcp, tls, dns, or http.
	Type CheckType `yaml:"type" json:"type"`

	// Host is the hostname or IP address to check.
	// Required for: tcp, tls, dns
	// Not used for: http (use URL instead)
	// Supports env var interpolation: ${DB_HOST}
	Host string `yaml:"host,omitempty" json:"host,omitempty"`

	// Port is the TCP port number to connect to.
	// Required for: tcp, tls
	// Parsed from URL for: http
	Port int `yaml:"port,omitempty" json:"port,omitempty"`

	// URL is the full URL for HTTP checks.
	// Required for: http
	// Not used for: tcp, tls, dns
	// Example: "https://${AUTH_HOST}/health"
	URL string `yaml:"url,omitempty" json:"url,omitempty"`

	// Timeout is the maximum time to wait for this check.
	// Overrides the global defaults.timeout if set.
	// Format: Go duration string — "5s", "500ms", "1m30s"
	Timeout time.Duration `yaml:"timeout" json:"timeout"`

	// Retries is the number of times to retry on failure.
	// Default: 0 (no retries)
	Retries int `yaml:"retries" json:"retries"`

	// RetryDelay is the time to wait between retries.
	// Format: Go duration string — "1s", "500ms"
	RetryDelay time.Duration `yaml:"retry_delay" json:"retry_delay"`

	// Tags are used for environment filtering with the --env flag.
	// Only checks whose tags match the --env value will run.
	// Untagged checks always run regardless of --env.
	// Example: [staging, prod]
	Tags []string `yaml:"tags" json:"tags"`

	// ── TLS-Specific Fields ────────────────────────────────────────────
	// These fields only apply when type: tls or when http has an inline tls: block.

	// SNIOverride overrides the Server Name Indication (SNI) in the TLS handshake.
	// Required when the certificate's Common Name differs from the hostname
	// being connected to. Example: connecting to "internal.ip:443" but the
	// cert says "payments.example.com".
	SNIOverride string `yaml:"sni_override,omitempty" json:"sni_override,omitempty"`

	// CABundle is a path to a custom CA certificate bundle file.
	// The file must be PEM-encoded. If not set, the system trust store is used.
	CABundle string `yaml:"ca_bundle,omitempty" json:"ca_bundle,omitempty"`

	// SkipVerify disables TLS certificate verification entirely.
	// DANGER: This defeats TLS security. Use only for dev/test environments
	// where you have self-signed certificates. A warning is always emitted.
	SkipVerify bool `yaml:"skip_verify" json:"skip_verify"`

	// WarnExpiryDays overrides the global tls_warn_expiry_days for this check.
	// If the cert expires within this many days, the check warns (doesn't fail).
	WarnExpiryDays int `yaml:"warn_expiry_days,omitempty" json:"warn_expiry_days,omitempty"`

	// ── DNS-Specific Fields ────────────────────────────────────────────
	// These fields only apply when type: dns.

	// RecordType specifies which DNS record type to query.
	// Supported: A, AAAA, CNAME, TXT. Default: A.
	RecordType string `yaml:"record_type,omitempty" json:"record_type,omitempty"`

	// Resolver specifies a custom DNS resolver to use instead of the system default.
	// Format: "host:port" — e.g., "8.8.8.8:53" or "169.254.169.253:53".
	Resolver string `yaml:"resolver,omitempty" json:"resolver,omitempty"`

	// ExpectedIPs is a list of CIDR ranges that the resolved IP must fall within.
	// At least one resolved IP must match at least one CIDR for the check to pass.
	// Example: ["10.0.0.0/8", "172.16.0.0/12"]
	ExpectedIPs []string `yaml:"expected_ips,omitempty" json:"expected_ips,omitempty"`

	// ExpectedCNAME asserts that the CNAME chain terminates at this target.
	// Only applies when record_type: CNAME.
	ExpectedCNAME string `yaml:"expected_cname,omitempty" json:"expected_cname,omitempty"`

	// ── HTTP-Specific Fields ───────────────────────────────────────────
	// These fields only apply when type: http.

	// Method is the HTTP method to use. Default: GET.
	// Security restriction: only GET, HEAD, and POST are allowed (no side-effect methods).
	Method string `yaml:"method,omitempty" json:"method,omitempty"`

	// ExpectedStatus is the HTTP status code the endpoint should return.
	// Default: 200. Set to 0 to skip status assertion (not recommended).
	ExpectedStatus int `yaml:"expected_status" json:"expected_status"`

	// ExpectedBodyContains asserts the response body contains this substring.
	// Mutually exclusive with ExpectedBodyRegex.
	// Example: `"status":"ok"`
	ExpectedBodyContains string `yaml:"expected_body_contains,omitempty" json:"expected_body_contains,omitempty"`

	// ExpectedBodyRegex asserts the response body matches this regex pattern.
	// Mutually exclusive with ExpectedBodyContains.
	ExpectedBodyRegex string `yaml:"expected_body_regex,omitempty" json:"expected_body_regex,omitempty"`

	// Headers is a map of custom HTTP headers to include in the request.
	// Useful for Authorization tokens, Host overrides, etc.
	// Header values support env var interpolation.
	// Example: Authorization: "Bearer ${AUTH_TOKEN}"
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`

	// FollowRedirects controls whether to follow HTTP redirects.
	// Default: true. Set to false to inspect redirect responses directly.
	FollowRedirects *bool `yaml:"follow_redirects,omitempty" json:"follow_redirects,omitempty"`

	// MaxRedirects limits how many redirects to follow (default: 5).
	MaxRedirects int `yaml:"max_redirects" json:"max_redirects"`

	// TLSConfig is an inline TLS configuration block for HTTP checks.
	// This mirrors the TLS check's configuration for HTTPS endpoints.
	TLSConfig *TLSCheckConfig `yaml:"tls,omitempty" json:"tls,omitempty"`
}

// ---------------------------------------------------------------------------
// TLSCheckConfig — Inline TLS configuration for HTTP checks (PRD §7.1)
// ---------------------------------------------------------------------------
// When you have an HTTPS health check, you might need to configure TLS
// settings (skip_verify, custom CA) just for that HTTP check. This struct
// is embedded in the Check struct under the `tls` key.

// TLSCheckConfig provides TLS configuration for HTTP checks.
type TLSCheckConfig struct {
	SkipVerify bool   `yaml:"skip_verify" json:"skip_verify"`
	CABundle   string `yaml:"ca_bundle,omitempty" json:"ca_bundle,omitempty"`
}

// ---------------------------------------------------------------------------
// Manifest — The top-level YAML document (PRD §7.1)
// ---------------------------------------------------------------------------
// This is the root structure that every preflight.yaml deserializes into.
// It has three parts:
// 1. Version — schema version for forward compatibility
// 2. Defaults — global configuration inherited by all checks
// 3. Checks — the list of connectivity checks to execute

// Manifest is the root document parsed from a preflight.yaml file.
type Manifest struct {
	Version  Version   `yaml:"version"`            // Schema version (required)
	Defaults Defaults  `yaml:"defaults"`            // Global defaults (optional)
	Checks   []Check   `yaml:"checks"`              // Check definitions (required, at least 1)
}

// ---------------------------------------------------------------------------
// Validate — Schema validation (PRD §7.2)
// ---------------------------------------------------------------------------
// This method is called AFTER YAML parsing and env var interpolation.
// It checks everything that can't be expressed in YAML struct tags alone:
//   - Version is supported
//   - Check names are unique
//   - Check types are valid
//   - Required fields are present per type
//   - Mutually exclusive fields aren't both set
//
// Each validation error includes the check name so the user knows exactly
// which line of their YAML file to look at.

// Validate performs comprehensive schema validation on the manifest.
// Returns nil if valid, or an error describing the first issue found.
func (m *Manifest) Validate() error {
	// Step 1: Schema version check
	// We only support v1 for now. When v2 ships, this is where we branch.
	if m.Version != CurrentVersion {
		return fmt.Errorf(
			"unsupported manifest version: %q (expected %q). "+
				"Check the version field at the top of your preflight.yaml",
			m.Version, CurrentVersion,
		)
	}

	// Step 2: Check-level validation
	// We use a map to detect duplicate names (PRD M003).
	names := make(map[string]bool)

	for i := range m.Checks {
		c := &m.Checks[i] // Take a pointer so we can reference the original

		// ── Name Validation ──────────────────────────────────────────
		// Every check must have a name. Names are used in output display
		// and must be unique for unambiguous identification.
		if c.Name == "" {
			return fmt.Errorf("check #%d: name is required (every check needs a unique name)", i+1)
		}
		if names[c.Name] {
			return fmt.Errorf(
				"duplicate check name: %q (check names must be unique within a manifest)",
				c.Name,
			)
		}
		names[c.Name] = true

		// ── Type Validation ──────────────────────────────────────────
		// Must be one of: tcp, tls, dns, http. Everything else is a typo.
		if !c.Type.Valid() {
			return fmt.Errorf(
				"check %q: invalid type %q (must be one of: tcp, tls, dns, http)",
				c.Name, c.Type,
			)
		}

		// ── Required Fields Per Type ─────────────────────────────────
		// TCP, TLS, and DNS checks need a host. HTTP checks need a URL.
		// TCP and TLS checks need a port.
		switch c.Type {
		case CheckTCP, CheckTLS, CheckDNS:
			if c.Host == "" {
				return fmt.Errorf(
					"check %q: host is required for %s checks (specify the hostname or IP to connect to)",
					c.Name, c.Type,
				)
			}
		}

		switch c.Type {
		case CheckTCP, CheckTLS:
			if c.Port == 0 {
				return fmt.Errorf(
					"check %q: port is required for %s checks (specify the TCP port number)",
					c.Name, c.Type,
				)
			}
		}

		if c.Type == CheckHTTP && c.URL == "" {
			return fmt.Errorf(
				"check %q: url is required for http checks (specify the full URL to request)",
				c.Name,
			)
		}

		// ── Mutual Exclusivity ──────────────────────────────────────
		// expected_body_contains and expected_body_regex can't both be set
		// because they define two different assertion strategies.
		// Only one can be active at a time (PRD §7.2).
		if c.ExpectedBodyContains != "" && c.ExpectedBodyRegex != "" {
			return fmt.Errorf(
				"check %q: expected_body_contains and expected_body_regex are mutually exclusive "+
					"(use one or the other, not both)",
				c.Name,
			)
		}
	}

	return nil
}
