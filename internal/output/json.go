// =============================================================================
// File: json.go — JSON Output Renderer
//
// WHAT THIS FILE DOES:
// Renders the preflight Report as a machine-parseable JSON document (PRD §8.3).
// This output format is designed for CI/CD systems, SIEM integration, and
// custom dashboards that need to programmatically consume check results.
//
// WHY JSON OUTPUT MATTERS (PRD §8.3):
// CI/CD systems don't read terminal colors — they parse structured data.
// JSON output enables:
//   - Jenkins/GitLab to display per-check results in test report widgets
//   - SIEM systems to ingest preflight results as structured events
//   - Custom scripts to alert on specific error codes
//   - Historical trend analysis of connectivity health
//
// JSON SCHEMA (PRD §8.3):
// {
//   "preflight_version": "1.0.0",
//   "manifest": "preflight.yaml",
//   "env": "prod",
//   "started_at": "2026-06-23T02:14:00Z",
//   "duration_ms": 5014,
//   "summary": { "total": 4, "passed": 3, "warned": 0, "failed": 1 },
//   "checks": [
//     {
//       "name": "postgres-primary",
//       "type": "tcp",
//       "target": "db.internal:5432",
//       "status": "pass",
//       "duration_ms": 12
//     }
//   ],
//   "exit_code": 0
// }
//
// OUTPUT BEST PRACTICE:
// JSON goes to stdout. Diagnostic log messages (--verbose) go to stderr.
// This allows `preflight check --output json | jq '.summary'` to work
// without interference from log messages (PRD §10).
// =============================================================================

package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// JSONRenderer — Renders results as indented JSON (PRD §8.3)
// ---------------------------------------------------------------------------

// JSONRenderer serializes the Report as a JSON document.
type JSONRenderer struct {
	Writer io.Writer // Where to write the JSON output (stdout by default)
}

// NewJSONRenderer creates a JSON renderer that writes to stdout.
func NewJSONRenderer() *JSONRenderer {
	return &JSONRenderer{
		Writer: os.Stdout,
	}
}

// Render serializes the Report as indented JSON and writes it to stdout.
// Uses json.NewEncoder with SetIndent for pretty-printed output.
// The indentation uses 2 spaces (standard Go JSON style).
func (r *JSONRenderer) Render(report *result.Report) error {
	encoder := json.NewEncoder(r.Writer)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("failed to encode JSON output: %w", err)
	}
	return nil
}
