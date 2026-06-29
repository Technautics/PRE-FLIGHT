// =============================================================================
// File: loader.go — Manifest YAML Loader with Env Var Interpolation
//
// WHAT THIS FILE DOES:
// Takes a preflight.yaml file from disk, processes it through a 4-stage
// pipeline, and produces a validated Manifest struct ready for execution:
//
//   Stage 1: Read raw bytes from disk
//   Stage 2: Interpolate environment variables (${VAR}, $VAR, ${VAR:-default})
//   Stage 3: Unmarshal YAML into Manifest struct (with strict schema checking)
//   Stage 4: Apply defaults to fill in unspecified fields
//   Stage 5: Validate the manifest against all schema rules
//
// WHY ENV INTERPOLATION HAPPENS BEFORE YAML UNMARSHALING:
// If we unmarshaled YAML first and THEN interpolated env vars, we'd need
// to handle the case where a YAML value like "${DB_HOST}" is a valid string
// but not a valid hostname. By interpolating first, we ensure the YAML
// parser sees the final values. This also means env var interpolation
// errors are caught before YAML errors, giving users clearer error messages.
//
// SECURITY CONSIDERATION:
// Interpolated env var values are NEVER logged or included in any output.
// The tool substitutes values at parse time but the original ${VAR} syntax
// is what appears in logs and error messages — never the actual value.
// This prevents accidental credential leakage in CI pipeline logs.
// =============================================================================

package manifest

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Load — Entry point for reading a manifest file from disk
// ---------------------------------------------------------------------------
// This is what cmd/preflight/check.go calls. It's a convenience wrapper
// around Parse() that handles file I/O. We separate Load (file I/O) from
// Parse (in-memory processing) so that Parse can be unit-tested without
// real files on disk.

// Load reads a YAML manifest file from disk (or stdin), processes it
// through the parsing pipeline, and returns a validated Manifest.
//
// Special path value "-" means read from stdin. This enables pipe usage:
//   echo "..." | preflight check -f -
//   cat preflight.yaml | preflight check -f -
//
// Parameters:
//   - path: filesystem path, or "-" for stdin
//
// Returns:
//   - *Manifest: the parsed and validated manifest
//   - error: if the file can't be read, YAML is invalid, or validation fails
//
// Example:
//
//	m, err := manifest.Load("./preflight.yaml")
//	if err != nil {
//	    log.Fatal(err)
//	}
func Load(path string) (*Manifest, error) {
	// ── Special case: read from stdin ───────────────────────────────
	// When path is "-", we read from os.Stdin instead of a file.
	// This enables pipe-based usage patterns like:
	//   echo "..." | preflight check -f -
	//   kubectl get configmap preflight-manifest -o yaml | preflight check -f -
	//
	// We read ALL of stdin before parsing. For large manifests, this could
	// use memory, but manifests are typically < 100KB.
	if path == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf(
				"reading manifest from stdin: %w. "+
					"Make sure you're piping valid YAML to preflight.",
				err,
			)
		}
		return Parse(data, "stdin")
	}

	// ── Normal case: read from file ─────────────────────────────────
	// Read the raw YAML bytes from the specified file path.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"reading manifest %q: %w. "+
				"Make sure the file exists and is readable.",
			path, err,
		)
	}

	return Parse(data, path)
}

// ---------------------------------------------------------------------------
// Parse — The core parsing pipeline (4 stages)
// ---------------------------------------------------------------------------
// This function implements the entire manifest processing pipeline.
// Each stage has a specific responsibility and can fail independently.

// Parse processes raw YAML bytes through the 4-stage pipeline and returns
// a validated Manifest.
//
// Parameters:
//   - data: raw YAML bytes (from file or test fixture)
//   - source: a human-readable name for error messages (file path or "test")
//
// Returns:
//   - *Manifest: the parsed and validated manifest
//   - error: description of what failed and at which stage
func Parse(data []byte, source string) (*Manifest, error) {
	// ─── Stage 1: Environment Variable Interpolation ────────────────
	// Replace ${VAR}, $VAR, and ${VAR:-default} patterns with actual values.
	// If any required variables are missing, we collect ALL of them and report
	// them together so the user can fix them in one go (PRD §7.3, FR-09).
	interpolated, missingVars := interpolateEnv(string(data))
	if len(missingVars) > 0 {
		return nil, fmt.Errorf(
			"manifest %q: missing required environment variables: %s. "+
				"Set these variables before running preflight, or use "+
				"${VAR:-default} syntax to provide fallback values.",
			source,
			strings.Join(missingVars, ", "),
		)
	}

	// ─── Stage 2: YAML Unmarshaling ─────────────────────────────────
	// Use yaml.Decoder with KnownFields(true) to reject unknown YAML keys.
	// This catches typos like "tiemout: 5s" instead of "timeout: 5s".
	// Without KnownFields, yaml.v3 silently ignores unknown keys, which
	// leads to frustrating debugging sessions (PRD §12.5).
	decoder := yaml.NewDecoder(strings.NewReader(interpolated))
	decoder.KnownFields(true)

	var m Manifest
	if err := decoder.Decode(&m); err != nil {
		return nil, fmt.Errorf(
			"%s: invalid YAML: %w. "+
				"Check the YAML syntax, especially indentation and field names.",
			source, err,
		)
	}

	// ─── Stage 3: Apply Defaults ─────────────────────────────────────
	// Fill in any values that weren't explicitly set with global defaults.
	// This implements the "prototypal inheritance" pattern described in the
	// PRD §7.1 — check-level values override defaults when both are present.
	m.applyDefaults()

	// ─── Stage 4: Schema Validation ──────────────────────────────────
	// Run through all validation rules and return the first error found.
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}

	return &m, nil
}

// ---------------------------------------------------------------------------
// interpolateEnv — Expand environment variables in a string
// ---------------------------------------------------------------------------
// Uses Go's built-in os.Expand function which already handles the $VAR and
// ${VAR} syntax. We extend it with support for ${VAR:-default} which provides
// a fallback value when the variable is not set.
//
// The expansion function is called for every ${...} pattern found in the input.
// We classify each reference as:
//   - ${VAR} — required, error if missing
//   - ${VAR:-default} — optional, use default if missing
//   - $VAR — required, error if missing (short form)
//
// Missing variables are COLLECTED, not returned immediately. This lets the
// error message list ALL missing variables at once.

// interpolateEnv expands environment variable references in the input string.
// Returns the expanded string and a list of any missing variable names.
func interpolateEnv(input string) (string, []string) {
	var missing []string

	// os.Expand calls this function for every ${...} or $VAR it finds.
	// We return the env var value or track it as missing.
	result := os.Expand(input, func(key string) string {
		// ─── Handle ${VAR:-default} Syntax ─────────────────────────
		// If the key contains ":-", split on it. The left side is the var
		// name, the right side is the default value.
		if idx := strings.Index(key, ":-"); idx != -1 {
			varName := key[:idx]
			defaultVal := key[idx+2:]
			if val, ok := os.LookupEnv(varName); ok {
				return val
			}
			return defaultVal
		}

		// ─── Handle Plain ${VAR} or $VAR ────────────────────────────
		// No default value — the variable MUST be set. If it's not, track it.
		val, ok := os.LookupEnv(key)
		if !ok {
			missing = append(missing, key)
			return "" // Placeholder — will cause an error after expansion
		}
		return val
	})

	return result, missing
}

// ---------------------------------------------------------------------------
// applyDefaults — Inherit global defaults into individual checks (PRD §6.2, FR-10)
// ---------------------------------------------------------------------------
// This implements the "defaults cascade" pattern:
// 1. If a check doesn't specify a value, it inherits from the global defaults.
// 2. If the global defaults don't specify a value, Go's zero value is used
//    (which is then caught by Validate() if it's a required field).
// 3. If a check DOES specify a value, it keeps its own.
//
// The zero-value check works because Go's zero values (0, "", false, nil)
// are distinct from any meaningful configuration value. A timeout of 0 means
// "not set, use default" — never "timeout immediately."
//
// This method is called BEFORE Validate() so that validation sees the final
// values after defaults have been applied.

// applyDefaults copies global default values to checks that haven't set them.
func (m *Manifest) applyDefaults() {
	d := &m.Defaults

	// ── Set Global Defaults (if not already set) ───────────────────
	// We use time.Duration constants (not raw integers) for readability.
	// time.Second is the base unit — multiplying by N gives N seconds.
	if d.Timeout == 0 {
		d.Timeout = 5 * time.Second // 5 seconds (PRD FR-02, default check timeout)
	}
	if d.TLSWarnExpiryDays == 0 {
		d.TLSWarnExpiryDays = 14 // Warn 2 weeks before expiry (PRD FR-15)
	}
	if d.RetryDelay == 0 {
		d.RetryDelay = 1 * time.Second // 1 second between retries (PRD FR-06)
	}

	// ── Cascade to Each Check ──────────────────────────────────────
	for i := range m.Checks {
		c := &m.Checks[i]

		// Time-based fields: zero means "use the default"
		if c.Timeout == 0 {
			c.Timeout = d.Timeout
		}
		if c.RetryDelay == 0 {
			c.RetryDelay = d.RetryDelay
		}

		// Numeric fields: zero means "use the default"
		if c.WarnExpiryDays == 0 {
			c.WarnExpiryDays = d.TLSWarnExpiryDays
		}
		if c.ExpectedStatus == 0 {
			c.ExpectedStatus = 200 // HTTP 200 OK is the standard health check response
		}
		if c.MaxRedirects == 0 {
			c.MaxRedirects = 5 // Follow up to 5 redirects by default
		}

		// String fields: empty means "use the default"
		if c.Method == "" {
			c.Method = "GET" // GET is idempotent and safe for health checks
		}
		if c.RecordType == "" {
			c.RecordType = "A" // A records (IPv4) are the most common DNS query
		}

		// Slice fields: nil means "use the default"
		if c.Tags == nil {
			c.Tags = d.Tags
		}
	}
}
