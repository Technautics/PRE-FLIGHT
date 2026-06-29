// =============================================================================
// File: text.go — Terminal Text Output Renderer
//
// WHAT THIS FILE DOES:
// Renders the preflight Report into a human-readable, colored terminal display
// (PRD §8.2). This is the default output format that users see when they run
// `preflight check` without any --output flag.
//
// OUTPUT STRUCTURE:
//   ┌────────────────────────────────────────────────────────────┐
//   │  preflight v1.0.0 — 4 checks | env: prod                   │
//   │                                                             │
//   │  ✓  postgres-primary     tcp    db.internal:5432   12ms    │
//   │  ✓  payments-api-tls     tls    api:443            87ms    │
//   │  ✗  auth-service-health  http   auth/health        5001ms  │
//   │                                                             │
//   │  ────────────────────────────────────────────────────────   │
//   │  FAILED (1 error, 0 warnings, 3 passed)                     │
//   │                                                             │
//   │  ✗ auth-service-health                                      │
//   │    Type:    HTTP GET https://auth.prod/health               │
//   │    Error:   context deadline exceeded after 5s              │
//   │    Hint:    Check that the target responds within timeout   │
//   └────────────────────────────────────────────────────────────┘
//
// WHY USE fatih/color INSTEAD OF ANSI ESCAPE CODES:
// The fatih/color library handles cross-platform color support, respects
// the NO_COLOR environment variable (for non-TTY environments), and
// degrades gracefully on terminals that don't support ANSI colors.
// It's also 2 dependencies and under 1,000 lines of code.
//
// STYLE GUIDE:
//   ✓ (green) = passed checks
//   ⚠ (yellow) = warnings (expiring certs, skip_verify)
//   ✗ (red) = failed checks
//   Bold = headings and check names
//   ── separator line = visual distinction between summary and details
// =============================================================================

package output

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
	"github.com/technautics/preflight/internal/result"
)

// ── Color helpers ─────────────────────────────────────────────────────────
// These are package-level variables so they're initialized once. fatih/color's
// SprintFunc() returns a function that wraps text in the ANSI escape sequences.
// We assign them to short variable names for convenience.
var (
	green   = color.New(color.FgGreen).SprintFunc()
	red     = color.New(color.FgRed).SprintFunc()
	yellow  = color.New(color.FgYellow).SprintFunc()
	bold    = color.New(color.Bold).SprintFunc()
)

// ---------------------------------------------------------------------------
// TextRenderer — Renders results in human-readable terminal format (PRD §8.2)
// ---------------------------------------------------------------------------
// The TextRenderer is the default output format. It implements the Renderer
// interface defined in factory.go.

// TextRenderer renders check results in colored terminal format.
type TextRenderer struct {
	NoColor     bool     // Disable ANSI colors (for non-TTY or --no-color flag)
	SummaryOnly bool     // Only print the summary line (for quick feedback)
	Writer      io.Writer // Where to write output (stdout by default)
}

// NewTextRenderer creates a TextRenderer with the given configuration.
func NewTextRenderer(noColor bool, summaryOnly bool) *TextRenderer {
	if noColor {
		// Disable all color output. fatih/color respects this globally.
		color.NoColor = true
	}

	return &TextRenderer{
		NoColor:     noColor,
		SummaryOnly: summaryOnly,
		Writer:      os.Stdout,
	}
}

// ---------------------------------------------------------------------------
// Render — Print the full report to the terminal (PRD §8.2)
// ---------------------------------------------------------------------------
// The rendering has three sections:
//   1. Header: version, check count, environment
//   2. Table: per-check results with status icons, names, targets, durations
//   3. Summary: aggregate pass/fail/warn counts
//   4. Details: failure details with error messages and remediation hints

func (r *TextRenderer) Render(report *result.Report) error {
	// ── Summary-Only Mode (FR-31) ──────────────────────────────────
	// When --summary-only is set, we skip the table and just print the
	// final pass/fail/warn counts. Useful for quick CI feedback.
	if r.SummaryOnly {
		r.renderSummaryLine(report)
		return nil
	}

	// ── Section 1: Header ───────────────────────────────────────────
	envInfo := ""
	if report.Env != "" {
		envInfo = fmt.Sprintf(" | env: %s", report.Env)
	}
	fmt.Fprintf(r.Writer, "\n%s %s — %d checks%s\n\n",
		bold("preflight"), report.Version, report.Summary.Total, envInfo)

	// ── Section 2: Check Results Table ──────────────────────────────
	// We use Go's text/tabwriter to align columns. It handles padding
	// and alignment automatically based on tab-separated fields.
	// The DiscardEmptyColumns flag prevents trailing whitespace.
	tw := tabwriter.NewWriter(r.Writer, 0, 0, 3, ' ', tabwriter.DiscardEmptyColumns)

	for _, check := range report.Checks {
		icon := statusIcon(check.Status)
		duration := formatDuration(check.Duration)
		target := check.Target

		// Build the line with: icon name type target duration
		line := fmt.Sprintf("  %s  %s\t%s\t%s\t%s",
			icon,
			check.Name,
			check.Type,
			target,
			duration,
		)

		// Append TLS warning for cert expiry
		if check.TLSDetails != nil && check.Status == result.StatusWarn {
			line += yellow(fmt.Sprintf("\t⚠ cert expires in %d days",
				check.TLSDetails.DaysUntilExpiry))
		}

		// Append any warning message
		if check.Warning != "" {
			line += yellow(fmt.Sprintf("\t%s", check.Warning))
		}

		fmt.Fprintln(tw, line)
	}
	tw.Flush()

	// ── Section 3: Separator & Summary ──────────────────────────────
	fmt.Fprintf(r.Writer, "\n%s\n", strings.Repeat("─", 56))
	r.renderSummaryLine(report)

	// ── Section 4: Failure Details ──────────────────────────────────
	// Print detailed error information for each failed check.
	hasFailures := false
	hasWarnings := false

	// First pass: count failure/warning types for the section heading
	for _, check := range report.Checks {
		if check.Status == result.StatusFail {
			hasFailures = true
		}
		if check.Status == result.StatusWarn {
			hasWarnings = true
		}
	}

	// Print failure details
	if hasFailures {
		for _, check := range report.Checks {
			if check.Status == result.StatusFail {
				fmt.Fprintf(r.Writer, "\n  %s %s\n", red("✗"), bold(check.Name))
				fmt.Fprintf(r.Writer, "    Type:    %s %s\n", strings.ToUpper(check.Type), check.Target)
				if check.Error != nil {
					fmt.Fprintf(r.Writer, "    Error:   %s\n", check.Error.Message)
					if check.RemediationHint != "" {
						fmt.Fprintf(r.Writer, "    Hint:    %s\n", check.RemediationHint)
					}
				}
			}
		}
	}

	// Print warning details
	if hasWarnings {
		for _, check := range report.Checks {
			if check.Status == result.StatusWarn {
				fmt.Fprintf(r.Writer, "\n  %s %s\n", yellow("⚠"), bold(check.Name))
				fmt.Fprintf(r.Writer, "    Type:    %s %s\n", strings.ToUpper(check.Type), check.Target)
				if check.Error != nil {
					fmt.Fprintf(r.Writer, "    Warning: %s\n", check.Error.Message)
				}
			}
		}
	}

	if hasFailures || hasWarnings {
		fmt.Fprintf(r.Writer, "\n")
	}

	// ── Exit Code Line ──────────────────────────────────────────────
	fmt.Fprintf(r.Writer, "Exit: %d\n", report.ExitCode)
	return nil
}

// ---------------------------------------------------------------------------
// renderSummaryLine — Print the aggregate summary (PRD §8.2)
// ---------------------------------------------------------------------------
// Summary format: "SUMMARY (3 passed, 1 warned, 1 failed, 5 total)"
// Warnings and failures are color-coded (yellow/red) when colors are enabled.

func (r *TextRenderer) renderSummaryLine(report *result.Report) {
	total := report.Summary.Total
	passed := report.Summary.Passed
	warned := report.Summary.Warned
	failed := report.Summary.Failed

	// Determine the "verdict" based on exit code
	var verdict string
	switch report.ExitCode {
	case 0:
		verdict = bold("ALL CHECKS PASSED")
	case 2:
		verdict = yellow(bold("PASSED WITH WARNINGS"))
	default:
		verdict = red(bold("FAILED"))
	}

	// Build the summary string with color-coded counts
	summary := fmt.Sprintf("  %s (%d passed", verdict, passed)
	if warned > 0 {
		summary += yellow(fmt.Sprintf(", %d warned", warned))
	}
	if failed > 0 {
		summary += red(fmt.Sprintf(", %d failed", failed))
	}
	summary += fmt.Sprintf(", %d total)", total)

	fmt.Fprintf(r.Writer, "%s\n", summary)
}

// ---------------------------------------------------------------------------
// statusIcon — Return the appropriate icon for a check status
// ---------------------------------------------------------------------------
// ✓ (green) = pass, ⚠ (yellow) = warn, ✗ (red) = fail, ? = unknown

func statusIcon(status result.Status) string {
	switch status {
	case result.StatusPass:
		return green("✓")
	case result.StatusWarn:
		return yellow("⚠")
	case result.StatusFail:
		return red("✗")
	default:
		return "?"
	}
}

// ---------------------------------------------------------------------------
// formatDuration — Format a Go duration for human-friendly display
// ---------------------------------------------------------------------------
// Converts time.Duration into a readable string:
//   - < 1ms → "123µs"
//   - < 1s  → "123ms"
//   - >= 1s → "1.23s"

func formatDuration(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}
