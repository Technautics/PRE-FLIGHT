// =============================================================================
// File: validate.go — The `preflight validate` Command
//
// WHAT THIS FILE DOES:
// Implements the `preflight validate` subcommand (PRD US-08). This command
// parses the YAML manifest, interpolates environment variables, and validates
// the schema — WITHOUT making any network calls.
//
// WHY A SEPARATE VALIDATE COMMAND:
// The `check` command does validation + execution. But sometimes you want to
// validate the manifest WITHOUT running checks:
//   - In CI, as a fast pre-check before the full pipeline
//   - In editors, as a YAML manifest linter
//   - During development, to catch typos before running real checks
//
// EXIT CODE 3 (PRD §11):
// Manifest validation errors always produce exit code 3, which CI pipelines
// should treat as a blocking failure.
// =============================================================================

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/technautics/preflight/internal/manifest"
)

// ---------------------------------------------------------------------------
// validateCmd — The `preflight validate` subcommand
// ---------------------------------------------------------------------------

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate manifest schema and env vars without network calls",
	Long: `Parse and validate a preflight YAML manifest file.

Checks the manifest for:
  - Valid YAML syntax
  - Correct schema version
  - Valid check types (tcp, tls, dns, http)
  - Required fields per check type
  - Unique check names
  - All required environment variables are set
  - No mutually exclusive fields

This command does NOT execute any network checks. Use 'preflight check'
to actually run the connectivity checks defined in the manifest.`,
	Example: `  preflight validate -f preflight.yaml
  preflight validate`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Determine manifest path
		manifestPath := flagFile
		if manifestPath == "" {
			manifestPath = "preflight.yaml"
		}

		// Load and validate the manifest
		m, err := manifest.Load(manifestPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "❌ VALIDATION FAILED: %v\n", err)
			os.Exit(3) // Exit code 3 = manifest validation error (PRD §11)
		}

		// Print success summary
		fmt.Printf("✅ manifest %q is valid\n", manifestPath)
		fmt.Printf("   version: %s\n", m.Version)
		fmt.Printf("   checks:  %d\n", len(m.Checks))
		for i, c := range m.Checks {
			fmt.Printf("   %d. %s (%s)\n", i+1, c.Name, c.Type)
		}
		return nil
	},
}
