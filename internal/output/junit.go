// =============================================================================
// File: junit.go — JUnit XML Output Renderer
//
// WHAT THIS FILE DOES:
// Renders the preflight Report as a JUnit-compatible XML document (PRD §10).
// JUnit XML is the de-facto standard for CI/CD test reporting. Jenkins,
// GitLab CI, and CircleCI all natively parse JUnit XML to display test
// results in their dashboards.
//
// WHY JUNIT XML:
// CI systems don't understand ad-hoc terminal output — they need structured
// test result formats. JUnit XML is the most widely supported format. By
// emitting JUnit XML, preflight integrates seamlessly into existing CI
// pipelines without custom parsing logic.
//
// HOW CHECKS MAP TO JUNIT:
//   Each CheckResult → a <testcase> element
//   A failed check → <testcase> with a <failure> child
//   The full run  → a <testsuite> containing all testcases
//
// JUNIT XML STRUCTURE:
//   <?xml version="1.0" encoding="UTF-8"?>
//   <testsuites>
//     <testsuite name="preflight" tests="4" failures="1" time="5.014">
//       <testcase name="postgres-primary" classname="preflight.tcp" time="0.012"/>
//       <testcase name="auth-service-health" classname="preflight.http" time="5.001">
//         <failure message="context deadline exceeded" type="E013">
//           Check that the target responds within the timeout...
//         </failure>
//       </testcase>
//     </testsuite>
//   </testsuites>
// =============================================================================

package output

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"

	"github.com/technautics/preflight/internal/result"
)

// ── JUnit XML Data Structures ─────────────────────────────────────────────
// These structs map directly to the JUnit XML schema. The xml:"..." tags
// control how Go structs are serialized to XML elements and attributes.

// TestSuites is the root XML element (JUnit supports multiple suites).
type TestSuites struct {
	XMLName xml.Name    `xml:"testsuites"`
	Suites  []TestSuite `xml:"testsuite"`
}

// TestSuite represents one execution of preflight (a single run).
type TestSuite struct {
	Name     string     `xml:"name,attr"`
	Tests    int        `xml:"tests,attr"`
	Failures int        `xml:"failures,attr"`
	Errors   int        `xml:"errors,attr"`
	Time     string     `xml:"time,attr"`
	Cases    []TestCase `xml:"testcase"`
}

// TestCase represents a single connectivity check.
type TestCase struct {
	Name      string   `xml:"name,attr"`
	ClassName string   `xml:"classname,attr"`
	Time      string   `xml:"time,attr"`
	Failure   *Failure `xml:"failure,omitempty"`
}

// Failure represents a failed check in JUnit format.
type Failure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

// ---------------------------------------------------------------------------
// JUnitRenderer — Renders results as JUnit XML (PRD §10, US-09)
// ---------------------------------------------------------------------------

// JUnitRenderer serializes the Report as a JUnit-compatible XML document.
type JUnitRenderer struct {
	Writer io.Writer
}

// NewJUnitRenderer creates a JUnit XML renderer.
func NewJUnitRenderer() *JUnitRenderer {
	return &JUnitRenderer{Writer: os.Stdout}
}

// Render converts the preflight Report into JUnit XML and writes it to stdout.
// Each check becomes a testcase, and failed checks get a failure element.
func (r *JUnitRenderer) Render(report *result.Report) error {
	// Build the test suite from the report
	suite := TestSuite{
		Name:     "preflight",
		Tests:    report.Summary.Total,
		Failures: report.Summary.Failed,
		Errors:   0,
		Time:     fmt.Sprintf("%.3f", float64(report.DurationMs)/1000.0),
		Cases:    make([]TestCase, 0, len(report.Checks)),
	}

	// Convert each CheckResult into a TestCase
	for _, check := range report.Checks {
		tc := TestCase{
			Name:      check.Name,
			ClassName: fmt.Sprintf("preflight.%s", check.Type),
			Time:      fmt.Sprintf("%.3f", check.Duration.Seconds()),
		}

		// Add failure element for failed checks
		if check.Status == result.StatusFail && check.Error != nil {
			tc.Failure = &Failure{
				Message: check.Error.Message,
				Type:    string(check.Error.Code),
				Body:    check.RemediationHint,
			}
		}

		suite.Cases = append(suite.Cases, tc)
	}

	suites := TestSuites{
		Suites: []TestSuite{suite},
	}

	// Encode to XML with indentation
	encoder := xml.NewEncoder(r.Writer)
	encoder.Indent("", "  ")
	if err := encoder.Encode(suites); err != nil {
		return fmt.Errorf("failed to encode JUnit XML: %w", err)
	}
	fmt.Fprintln(r.Writer) // Trailing newline
	return nil
}
