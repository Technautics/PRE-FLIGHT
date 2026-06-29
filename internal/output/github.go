// =============================================================================
// File: github.go — GitHub Actions Workflow Command Output
//
// WHAT THIS FILE DOES:
// Renders the preflight Report as GitHub Actions workflow commands (PRD §10).
// This produces ::error:: and ::warning:: annotations that appear inline in
// GitHub pull requests and Actions logs, making it immediately visible which
// checks failed and why.
//
// HOW GITHUB ACTIONS WORKFLOW COMMANDS WORK:
// GitHub Actions parses special ::error:: and ::warning:: lines from stdout
// or stderr and displays them as annotations in:
//   - The pull request "Checks" tab
//   - Inline annotations next to the relevant code
//   - The Actions workflow run log
//
// COMMAND FORMAT:
//   ::error title=preflight check-name::[E004] Connection refused on host:port
//   ::warning title=preflight check-name::[W001] Certificate expires in 5 days
//   ::notice title=preflight summary::3 passed, 1 failed, 5 total
//
// WHY SEPARATE FORMAT:
// GitHub Actions output provides a better developer experience than raw
// terminal output. Errors appear as inline PR annotations rather than buried
// in CI logs. Developers see check failures directly in their PR without
// needing to open the Actions log.
// =============================================================================

package output

import (
	"fmt"
	"io"
	"os"

	"github.com/technautics/preflight/internal/result"
)

// ---------------------------------------------------------------------------
// GitHubRenderer — Emits GitHub Actions workflow commands (PRD §10, FR-29)
// ---------------------------------------------------------------------------
// GitHubRenderer writes ::error:: and ::warning:: annotations that GitHub
// Actions displays as inline PR comments and workflow annotations.

// GitHubRenderer emits GitHub Actions workflow command annotations.
type GitHubRenderer struct {
	Writer io.Writer // Where to write annotations (stderr by default)
}

// NewGitHubRenderer creates a GitHub Actions renderer.
// GitHub recommends writing ::error:: and ::warning:: to stderr, but
// stdout also works. We use stderr to avoid polluting JSON/JUnit output.
func NewGitHubRenderer() *GitHubRenderer {
	return &GitHubRenderer{Writer: os.Stderr}
}

// Render emits GitHub Actions workflow commands for each check result.
// Failed checks → ::error:: annotation
// Warning checks → ::warning:: annotation
// Summary → ::notice:: or ::error:: based on exit code
func (r *GitHubRenderer) Render(report *result.Report) error {
	// Emit per-check annotations
	for _, check := range report.Checks {
		switch check.Status {
		case result.StatusFail:
			if check.Error != nil {
				fmt.Fprintf(r.Writer,
					"::error title=preflight %s,file=%s,line=1::%s [%s] %s\n",
					check.Name, report.Manifest, check.Error.Code, check.Target, check.Error.Message,
				)
			}
		case result.StatusWarn:
			if check.Error != nil {
				fmt.Fprintf(r.Writer,
					"::warning title=preflight %s,file=%s,line=1::%s [%s] %s\n",
					check.Name, report.Manifest, check.Error.Code, check.Target, check.Error.Message,
				)
			}
		}
	}

	// Emit a summary annotation
	summary := fmt.Sprintf("%d passed, %d failed, %d warned (exit: %d)",
		report.Summary.Passed, report.Summary.Failed, report.Summary.Warned, report.ExitCode)

	switch {
	case report.ExitCode == 0:
		fmt.Fprintf(r.Writer, "::notice title=preflight summary::%s\n", summary)
	case report.ExitCode == 2:
		fmt.Fprintf(r.Writer, "::warning title=preflight summary::%s\n", summary)
	default:
		fmt.Fprintf(r.Writer, "::error title=preflight summary::%s\n", summary)
	}

	return nil
}
