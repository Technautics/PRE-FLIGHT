// =============================================================================
// File: check.go — The `preflight check` Command
//
// WHAT THIS FILE DOES:
// Implements the `preflight check` subcommand — the MAIN command that users
// run to execute connectivity checks. It:
//   1. Loads the YAML manifest (with env var interpolation)
//   2. Applies CLI flag overrides (global timeout, env filter, fail-fast)
//   3. Runs all checks concurrently via the checker.RunAll() engine
//   4. Renders the report in the requested output format
//   5. Exits with the appropriate exit code for CI pipeline gating
//
// WHY THIS IS THE CORE COMMAND:
// The check command is what gets run in CI pipelines. It's the "production"
// path that goes through the entire pipeline: manifest → parse → execute →
// report → exit. Everything else (validate, version, help) is supporting
// infrastructure.
//
// DRY-RUN MODE (PRD G9):
// The --dry-run flag parses and validates the manifest WITHOUT making any
// network calls. This is useful for CI pre-checks and editor integration.
//
// FLOW:
//   cobra.RunE → manifest.Load() → checker.RunAll() → Render() → os.Exit()
// =============================================================================

package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/technautics/preflight/internal/checker"
	"github.com/technautics/preflight/internal/manifest"
	"github.com/technautics/preflight/internal/output"
)

// ---------------------------------------------------------------------------
// checkCmd — The `preflight check` subcommand
// ---------------------------------------------------------------------------
// This command is registered in main.go's init() function. It has its own
// set of flags in addition to the global flags from rootCmd.

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Run all connectivity checks from a manifest",
	Long: `Execute all connectivity checks defined in a YAML manifest file.

Runs TCP, TLS, DNS, and HTTP checks concurrently and reports the results
in the specified output format. Exits with code 0 on success, 1 on failure,
2 on warnings, or 3+ on configuration errors.`,
	Example: `  preflight check -f preflight.yaml
  preflight check -f preflight.yaml --env prod --output json
  preflight check -f preflight.yaml --fail-fast --timeout 60
  preflight check --dry-run -f preflight.yaml`,

	RunE: func(cmd *cobra.Command, args []string) error {
		// ── Step 1: Determine Manifest Path ─────────────────────────
		// Default to ./preflight.yaml if --file is not specified.
		manifestPath := flagFile
		if manifestPath == "" {
			manifestPath = "preflight.yaml"
		}

		// ── Step 2: Handle Dry-Run Mode (PRD G9) ────────────────────
		// Dry-run parses and validates the manifest without executing
		// any network checks. This is useful for CI pre-checks.
		if flagDryRun {
			return dryRunManifest(manifestPath)
		}

		// ── Step 3: Load and Parse the Manifest ──────────────────────
		// manifest.Load() handles:
		//   - Reading the YAML file
		//   - Environment variable interpolation
		//   - Schema validation
		// It returns early (exit code 3) on validation errors.
		m, err := manifest.Load(manifestPath)
		if err != nil {
			return fmt.Errorf("manifest error: %w", err)
		}

		// ── Step 4: Build Runner Configuration ───────────────────────
		// The RunConfig controls how checks are executed. We map CLI flags
		// to the config fields. Note that warn-tls-expiry-days is passed
		// separately from the runner (it's applied to each check during
		// manifest loading via applyDefaults()). The CLI flag serves as
		// a global override that takes precedence over the manifest value.
		cfg := &checker.RunConfig{
			Manifest:      m,
			GlobalTimeout: time.Duration(flagTimeout) * time.Second,
			FailFast:      flagFailFast,
			Env:           flagEnv,
		}

		// Apply the --warn-tls-expiry-days override to each check.
		// If the CLI flag is set (even to the default 14), it overrides
		// both the per-check value and the global default in the manifest.
		// This lets CI pipelines enforce a uniform TLS warning policy.
		for i := range m.Checks {
			m.Checks[i].WarnExpiryDays = flagWarnTLSDays
		}

		// ── Step 5: Execute All Checks ──────────────────────────────
		// This is where all the networking happens. The runner dispatches
		// checks to goroutines, collects results, and builds the Report.
		// We pass cmd.Context() so Cobra's context cancellation propagates.
		report, err := checker.RunAll(cmd.Context(), cfg)
		if err != nil && !flagFailFast {
			// In non-fail-fast mode, individual check errors don't
			// propagate here (they're collected in CheckResult.Error).
			// This would only print if there's an infrastructure error.
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		}

		// ── Step 6: Set Report Metadata ─────────────────────────────
		report.Version = version
		report.Manifest = manifestPath
		report.Env = flagEnv

		// ── Step 7: Render the Report ───────────────────────────────
		// Select the output format and create the appropriate renderer.
		// If --quiet is set, we override the output format to suppress
		// all non-error output. Only errors and the exit code are shown.
		format := output.Format(flagOutput)
		if flagQuiet {
			// Quiet mode: skip all normal output, only show errors.
			// We achieve this by setting summary-only and suppressing
			// the detail output in the text renderer. The exit code
			// still propagates correctly for CI pipeline gating.
			format = output.FormatText
		}
		renderer, err := output.NewRenderer(format, flagNoColor, flagSummaryOnly || flagQuiet)
		if err != nil {
			return err
		}

		if err := renderer.Render(report); err != nil {
			return fmt.Errorf("output error: %w", err)
		}

		// ── Step 8: Exit with Appropriate Code (PRD §11) ────────────
		// The exit code determines the CI pipeline behavior:
		//   0 = proceed with deploy
		//   1 = block deploy (hard failure)
		//   2 = may block (warning only)
		//   3+ = configuration/runtime error
		os.Exit(report.ExitCode)
		return nil
	},
}

// ---------------------------------------------------------------------------
// init — Register check command flags
// ---------------------------------------------------------------------------
// These flags are specific to the check command. They're in addition to
// the global flags defined in main.go.

func init() {
	// Flags specific to the `check` subcommand
	checkCmd.Flags().BoolVar(&flagDryRun, "dry-run", false,
		"Parse and validate manifest without executing checks (PRD G9)")
	checkCmd.Flags().BoolVar(&flagSummaryOnly, "summary-only", false,
		"Print only the pass/fail summary line (PRD FR-31)")
	checkCmd.Flags().IntVar(&flagWarnTLSDays, "warn-tls-expiry-days", 14,
		"Warn if TLS certificate expires within N days (default: 14)")
}

// ---------------------------------------------------------------------------
// dryRunManifest — Validate a manifest without executing checks (PRD G9)
// ---------------------------------------------------------------------------
// This is a standalone function (not a method) because it doesn't need
// any state. It just loads and validates a manifest, then prints a summary.

func dryRunManifest(path string) error {
	m, err := manifest.Load(path)
	if err != nil {
		return fmt.Errorf("manifest validation FAILED: %w", err)
	}

	fmt.Printf("✅ manifest %q is valid (%d checks)\n", path, len(m.Checks))
	for _, c := range m.Checks {
		envInfo := ""
		if len(c.Tags) > 0 {
			envInfo = fmt.Sprintf(" [tags: %v]", c.Tags)
		}
		fmt.Printf("  ✓ %s (%s → ", c.Name, c.Type)

		// Show target based on check type
		switch c.Type {
		case manifest.CheckTCP, manifest.CheckTLS:
			fmt.Printf("%s:%d", c.Host, c.Port)
		case manifest.CheckDNS:
			fmt.Printf("%s", c.Host)
		case manifest.CheckHTTP:
			fmt.Printf("%s", c.URL)
		}
		fmt.Printf("%s)\n", envInfo)
	}
	return nil
}
