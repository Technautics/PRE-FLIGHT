// =============================================================================
// File: main.go — Application Entry Point
//
// WHAT THIS FILE DOES:
// This is where the preflight binary starts executing. It sets up the root
// Cobra command, defines global flags, and registers all subcommands.
// When preflight is run without a subcommand, it displays the help text.
//
// WHY COBRA:
// Cobra is the de-facto standard CLI framework for Go applications. It
// provides:
//   - Automatic --help generation
//   - Subcommand routing (check, validate, version, help)
//   - Persistent flags that apply to all subcommands
//   - Bash/Zsh/Fish completion scripts
//   - Man page generation
//
// BUILD VERSION INJECTION:
// The version, commit, and date variables are set at build time via ldflags.
// The Makefile passes these values during compilation:
//
//	go build -ldflags="-X main.version=v1.0.0 -X main.commit=abc123 -X main.date=2026-06-23"
//
// This is the standard Go pattern for build-time variable injection.
// =============================================================================

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// ── Build-time variables (set via ldflags in Makefile) ─────────────────────
// These are set at compile time, not runtime. They're populated by the
// Makefile's LDFLAGS variable during `go build` or `make build`.
var (
	// version is the semantic version of this binary.
	// Example: "v1.0.0", "dev" (if built without a tag)
	version = "dev"

	// commit is the git commit SHA from which this binary was built.
	commit = "none"

	// date is the UTC build timestamp.
	date = "unknown"
)

// ── Global Flag Variables ──────────────────────────────────────────────────
// These are declared at package level so they can be accessed by all
// subcommands (check.go, validate.go). They're bound to flags in init().
var (
	flagFile        string // Manifest file path (--file, -f)
	flagEnv         string // Environment tag filter (--env, -e)
	flagOutput      string // Output format (--output, -o)
	flagNoColor     bool   // Disable ANSI colors (--no-color)
	flagTimeout     int    // Global timeout in seconds (--timeout)
	flagFailFast    bool   // Exit on first failure (--fail-fast)
	flagVerbose     bool   // Verbose/debug output (--verbose)
	flagQuiet       bool   // Suppress non-error output (--quiet)
	flagDryRun      bool   // Validate only, no network (--dry-run)
	flagSummaryOnly bool   // Summary line only (--summary-only)
	flagWarnTLSDays int    // TLS expiry warning threshold (--warn-tls-expiry-days)
)

// ── Root Command ──────────────────────────────────────────────────────────
// The root command is the top-level "preflight" command. When invoked without
// a subcommand, it displays help text describing the available commands.
// rootCmd is the base command shown when `preflight` is run without args.
var rootCmd = &cobra.Command{
	Use:   "preflight",
	Short: "Pre-flight connectivity checker for deployments",
	Long: `🔍 preflight — Pre-flight connectivity checker

A zero-dependency CLI that validates network connectivity and service
reachability BEFORE a deployment runs. Executes TCP, TLS, DNS, and HTTP
checks from a declarative YAML manifest.

Usage:
  preflight [global flags] <command> [command flags]

Commands:
  check      Run all connectivity checks from a manifest
  validate   Validate manifest schema and env vars without network calls
  version    Print version, commit SHA, and build date
  help       Show help for any command

Examples:
  preflight check -f preflight.yaml --env prod
  preflight validate -f preflight.yaml
  preflight check --output json | jq '.summary'
  preflight check --fail-fast --timeout 30`,
	// When no subcommand is given, show help
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// ── Version Command ───────────────────────────────────────────────────────
// The version subcommand prints build information. This is useful for
// debugging and CI pipeline identification.

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version, commit SHA, and build date",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("preflight %s (commit: %s, built: %s)\n", version, commit, date)
	},
}

// ---------------------------------------------------------------------------
// init — Register flags and subcommands (called before main())
// ---------------------------------------------------------------------------
// Go's init() functions run automatically before main(). We use them to
// set up the CLI structure.

func init() {
	// ── Global Persistent Flags ─────────────────────────────────────
	// These flags apply to ALL subcommands (check, validate, etc.)
	rootCmd.PersistentFlags().StringVarP(&flagFile, "file", "f", "",
		"Manifest file path (default: ./preflight.yaml)")
	rootCmd.PersistentFlags().StringVarP(&flagEnv, "env", "e", "",
		"Filter checks by environment tag (e.g., prod, staging)")
	rootCmd.PersistentFlags().StringVarP(&flagOutput, "output", "o", "text",
		"Output format: text | json | junit | github")
	rootCmd.PersistentFlags().BoolVar(&flagNoColor, "no-color", false,
		"Disable ANSI color output (useful for non-TTY environments)")
	rootCmd.PersistentFlags().IntVar(&flagTimeout, "timeout", 30,
		"Global timeout in seconds for all checks")
	rootCmd.PersistentFlags().BoolVar(&flagFailFast, "fail-fast", false,
		"Exit immediately on the first check failure")
	rootCmd.PersistentFlags().BoolVar(&flagVerbose, "verbose", false,
		"Show per-check debug information")
	rootCmd.PersistentFlags().BoolVarP(&flagQuiet, "quiet", "q", false,
		"Suppress all output except errors and final exit code")

	// ── Register Subcommands ────────────────────────────────────────
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(checkCmd)
	rootCmd.AddCommand(validateCmd)
}

// ---------------------------------------------------------------------------
// main — The actual entry point
// ---------------------------------------------------------------------------
// This is where Go starts executing our binary. All we do is execute the
// root Cobra command. Cobra handles all the flag parsing, help generation,
// and subcommand routing.

func main() {
	if err := rootCmd.Execute(); err != nil {
		// Cobra has already printed the error.
		// We exit with code 1 for CLI parsing errors.
		os.Exit(1)
	}
}
