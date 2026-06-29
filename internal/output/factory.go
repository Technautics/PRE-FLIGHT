// =============================================================================
// File: factory.go — Output Renderer Factory
//
// WHAT THIS FILE DOES:
// Provides a factory function that creates the appropriate output renderer
// based on the --output flag value. This is the single point of control
// for all output formats.
//
// WHY A FACTORY PATTERN:
// The Go interface type (Renderer) allows us to add new output formats
// without changing any code that uses the renderer. To add a new format:
//   1. Create a new file (e.g., gitlab.go)
//   2. Implement the Renderer interface
//   3. Add a case in NewRenderer()
//
// This pattern is used throughout Go standard library (e.g., io.Writer,
// http.Handler, encoding/Serializer).
// =============================================================================

package output

import (
	"fmt"

	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// Format — Typed string for output format selection
// ---------------------------------------------------------------------------

// Format represents an output format choice.
type Format string

const (
	FormatText   Format = "text"   // Human-readable terminal output (default)
	FormatJSON   Format = "json"   // Machine-parseable JSON
	FormatJUnit  Format = "junit"  // JUnit XML for CI dashboards
	FormatGitHub Format = "github" // GitHub Actions workflow commands
)

// ---------------------------------------------------------------------------
// Renderer — Interface that all output renderers implement
// ---------------------------------------------------------------------------
// Each output format (text, JSON, JUnit, GitHub) implements this interface.
// The checker.RunAll() function produces a Report, and the selected renderer
// converts it to the desired format.

// Renderer converts a preflight Report into a specific output format.
type Renderer interface {
	Render(*result.Report) error
}

// ---------------------------------------------------------------------------
// NewRenderer — Factory function that creates the right renderer
// ---------------------------------------------------------------------------
// Given a format string and configuration flags, returns the appropriate
// Renderer implementation. Returns an error for unsupported formats.

// NewRenderer creates the appropriate output renderer for the given format.
func NewRenderer(format Format, noColor bool, summaryOnly bool) (Renderer, error) {
	switch format {
	case FormatText:
		return NewTextRenderer(noColor, summaryOnly), nil
	case FormatJSON:
		return NewJSONRenderer(), nil
	case FormatJUnit:
		return NewJUnitRenderer(), nil
	case FormatGitHub:
		return NewGitHubRenderer(), nil
	default:
		return nil, fmt.Errorf(
			"unsupported output format: %q (supported formats: text, json, junit, github)",
			format,
		)
	}
}
