// =============================================================================
// File: runner.go — Concurrent Check Execution Engine
//
// WHAT THIS FILE DOES:
// This is the orchestrator — the "brain" of the entire preflight tool.
// It takes a parsed Manifest and executes ALL checks concurrently using
// goroutines, collects results, and produces a Report. It handles:
//
//   1. Parallel execution via goroutines with two completion strategies
//   2. Context-based cancellation for fail-fast and global timeout
//   3. OS signal handling for graceful shutdown (SIGINT/SIGTERM)
//   4. Environment-based check filtering
//   5. Concurrency limiting to prevent resource exhaustion
//   6. Result aggregation into a Summary with exit code determination
//
// TWO EXECUTION MODES (PRD §13.3):
//
//   Fail-Fast Mode (--fail-fast):
//   Uses errgroup.WithContext. The FIRST check failure cancels ALL
//   in-flight checks via context propagation. The pipeline exits as
//   soon as the first failure is detected. Best for CI/CD where you
//   want to fail fast and get feedback quickly.
//
//   Full-Completion Mode (default):
//   Uses sync.WaitGroup. ALL checks run to completion (or their
//   individual timeout). Results from ALL checks are collected. Best
//   for local development and debugging where you want to see the
//   full picture of what's working and what's broken.
//
// CONCURRENCY MODEL (PRD §13.3):
//   - Unlimited by default (most manifests have < 50 checks)
//   - Configurable via --concurrency flag with channel-based semaphore
//   - Each check runs in its own goroutine with its own timeout context
//   - Panics within a single check are recovered (don't crash the process)
// =============================================================================

package checker

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/technautics/preflight/internal/manifest"
	"github.com/technautics/preflight/internal/result"
	"golang.org/x/sync/errgroup"
)

// ---------------------------------------------------------------------------
// RunConfig — Controls the execution behavior of all checks (PRD §13.2)
// ---------------------------------------------------------------------------
// This struct collects all the CLI flags that affect how checks are run.
// It's constructed in cmd/preflight/check.go from the Cobra flags and
// passed to RunAll().

// RunConfig controls the execution of all connectivity checks.
type RunConfig struct {
	// Manifest is the parsed manifest containing all checks to run.
	Manifest *manifest.Manifest

	// GlobalTimeout is the ceiling for the entire run.
	// No check can exceed this, regardless of its per-check timeout.
	// Default: 30 seconds (PRD FR-03).
	GlobalTimeout time.Duration

	// FailFast, when true, cancels all in-flight checks on the first failure.
	// Default: false (run all checks to completion).
	FailFast bool

	// Env filters checks by their tags. Only checks tagged with this
	// environment value will run. Untagged checks always run.
	Env string

	// Concurrency limits how many checks run simultaneously.
	// 0 means unlimited (default for most manifests).
	Concurrency int
}

// ---------------------------------------------------------------------------
// RunAll — Execute all checks concurrently and return aggregated results
// ---------------------------------------------------------------------------
// This is the main entry point for the checker package. It:
//   1. Sets up signal handling for graceful shutdown
//   2. Applies the global timeout ceiling
//   3. Filters checks by environment tag
//   4. Launches all checks concurrently
//   5. Collects results from all goroutines
//   6. Aggregates into a Report with summary and exit code
//
// The function is designed to be called ONCE per run. The context passed
// in should be the top-level context from main().

func RunAll(ctx context.Context, cfg *RunConfig) (*result.Report, error) {
	startedAt := time.Now()

	// ─── Step 1: Signal Handling (PRD §12.2) ─────────────────────────
	// We use signal.NotifyContext to create a context that is cancelled
	// when the user presses Ctrl+C (SIGINT) or the system sends SIGTERM.
	// This ensures all in-flight checks are properly cancelled and we
	// can flush output before exiting.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// ─── Step 2: Global Timeout Ceiling (PRD §6.1, FR-03) ───────────
	// The global timeout acts as a safety net. Even if individual checks
	// have longer timeouts, the global timeout will cancel everything.
	// This prevents a misconfigured manifest from hanging forever.
	if cfg.GlobalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.GlobalTimeout)
		defer cancel()
	}

	// Log the cancellation reason (for debugging)
	go func() {
		<-ctx.Done()
		if ctx.Err() == context.Canceled {
			return // Normal cancellation (not an error)
		}
		fmt.Fprintln(os.Stderr, "\n[preflight] received signal, cancelling in-flight checks...")
	}()

	// ─── Step 3: Filter Checks by Environment (PRD §6.2, FR-11) ─────
	// Only checks whose tags match the --env value will execute.
	// Checks without tags are always included (they're considered
	// environment-agnostic).
	checks := filterByEnv(cfg.Manifest.Checks, cfg.Env)

	// ─── Step 4: Set Up Result Collection ────────────────────────────
	// We use a channel to collect results from goroutines. The channel
	// is buffered so senders don't block on receivers. Each result is
	// tagged with its index so we can reconstruct the original order.
	type checkResult struct {
		index int
		result *result.CheckResult
	}

	results := make([]*result.CheckResult, len(checks))
	resultCh := make(chan checkResult, len(checks))
	var wg sync.WaitGroup

	// ─── Step 5: Concurrency Limiting (PRD §13.3) ───────────────────
	// A channel-based semaphore limits how many goroutines run at once.
	// Each goroutine must acquire a "slot" by sending to the semaphore
	// channel before starting, and releases it by receiving when done.
	var sem chan struct{}
	if cfg.Concurrency > 0 {
		sem = make(chan struct{}, cfg.Concurrency)
	}

	// ─── Step 6: Launch Checks ───────────────────────────────────────
	// Two modes:
	//   FailFast: use errgroup — first failure cancels all others
	//   FullCompletion: use WaitGroup — all run to completion
	g, gctx := errgroup.WithContext(ctx)

	for i, check := range checks {
		i, check := i, check // Capture range variables (Go closure gotcha)

		if cfg.FailFast {
			// ─── Fail-Fast Mode (PRD §6.1, FR-04) ──────────────────
			// errgroup cancels the group context when any goroutine
			// returns a non-nil error. This propagates to all in-flight
			// checks via ctx.Done().
			g.Go(func() error {
				// Acquire concurrency slot if limited
				if sem != nil {
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-gctx.Done():
						return gctx.Err()
					}
				}

				res := runCheck(gctx, check)
				resultCh <- checkResult{i, res}

				if res.Status == result.StatusFail && res.Error != nil {
					// Return the error to trigger errgroup cancellation
					return fmt.Errorf("check %q failed: %s", check.Name, res.Error.Message)
				}
				return nil
			})
		} else {
			// ─── Full-Completion Mode (PRD §13.3) ─────────────────
			// All checks run to completion. Results from failed checks
			// are still collected and displayed.
			wg.Add(1)
			go func() {
				defer wg.Done()

				// Acquire concurrency slot if limited
				if sem != nil {
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-ctx.Done():
						return
					}
				}

				res := runCheck(ctx, check)
				resultCh <- checkResult{i, res}
			}()
		}
	}

	// ─── Step 7: Wait for Completion ─────────────────────────────────
	// IMPORTANT: For fail-fast mode, we MUST wait for the errgroup even though
	// we collect results from the channel. The errgroup's Wait() call blocks
	// until ALL goroutines have finished — either by completing normally or
	// by being cancelled via context propagation when the first failure occurs.
	//
	// The errgroup error is intentionally NOT returned to the caller because
	// we already capture individual check failures in CheckResult.Error.
	// The errgroup's job is only to coordinate cancellation, not to report errors.
	// Returning it would cause redundant error messages in the CLI output.
	if cfg.FailFast {
		// Wait for all goroutines to finish (they will be cancelled by errgroup
		// context on first failure). We discard the errgroup error because
		// individual check failures are captured in CheckResult objects.
		_ = g.Wait() // Blocks until all goroutines complete or are cancelled
	} else {
		wg.Wait()
	}
	close(resultCh)

	// ─── Step 8: Collect Results ─────────────────────────────────────
	// Read all results from the channel and place them in the correct
	// position (by index) to preserve the original order.
	for cr := range resultCh {
		results[cr.index] = cr.result
	}

	// ─── Step 9: Build Report ────────────────────────────────────────
	report := buildReport(results, cfg, startedAt)
	return report, nil
}

// ---------------------------------------------------------------------------
// runCheck — Dispatch a single check to the appropriate implementation
// ---------------------------------------------------------------------------
// This is the factory method that routes each check to its implementation
// based on the CheckType. It creates a per-check timeout context so that
// one slow check doesn't affect others.
//
// PANIC SAFETY: If a check panics (e.g., nil pointer dereference), this
// function recovers and returns a failed CheckResult instead of crashing
// the entire process (PRD §12.2).

func runCheck(ctx context.Context, check manifest.Check) (res *result.CheckResult) {
	// ── Panic Recovery ──────────────────────────────────────────────
	// Any panic within a check is caught here and converted to a failure.
	// This prevents a single misbehaving check from taking down the
	// entire preflight run (PRD §12.2).
	defer func() {
		if r := recover(); r != nil {
			res = &result.CheckResult{
				Name:   check.Name,
				Type:   string(check.Type),
				Status: result.StatusFail,
				Error: &result.CheckError{
					Code:    result.ErrManifestInvalid,
					Message: fmt.Sprintf("check panicked: %v", r),
					Hint:    "This is a bug in preflight. Please report it with the check configuration.",
				},
			}
		}
	}()

	// ── Per-Check Timeout ───────────────────────────────────────────
	// Each check gets its own timeout context derived from the parent.
	// This ensures one check's timeout doesn't affect others.
	ctx, cancel := context.WithTimeout(ctx, check.Timeout)
	defer cancel()

	// ── Dispatch by Type ───────────────────────────────────────────
	switch check.Type {
	case manifest.CheckTCP:
		return RunTCP(ctx, check.Host, check.Port, check.Timeout)
	case manifest.CheckTLS:
		return RunTLS(ctx, check)
	case manifest.CheckDNS:
		return RunDNS(ctx, check)
	case manifest.CheckHTTP:
		return RunHTTP(ctx, check)
	default:
		return &result.CheckResult{
			Name:   check.Name,
			Type:   string(check.Type),
			Status: result.StatusFail,
			Error: &result.CheckError{
				Code:    result.ErrManifestInvalid,
				Message: fmt.Sprintf("unsupported check type: %s", check.Type),
				Hint:    "Supported check types: tcp, tls, dns, http.",
			},
		}
	}
}

// ---------------------------------------------------------------------------
// filterByEnv — Filter checks by environment tag (PRD §6.2, US-10)
// ---------------------------------------------------------------------------
// When --env is specified, only checks with a matching tag are executed.
// Checks without any tags are always included (they're considered
// environment-agnostic).
//
// This enables a SINGLE manifest to serve MULTIPLE environments:
//
//	checks:
//	  - name: prod-db
//	    tags: [prod]
//	  - name: staging-db
//	    tags: [staging]
//	  - name: shared-cache   # Always runs, regardless of --env
//	    tags: []

func filterByEnv(checks []manifest.Check, env string) []manifest.Check {
	if env == "" {
		// No filter — return all checks
		return checks
	}

	var filtered []manifest.Check
	for _, c := range checks {
		if len(c.Tags) == 0 {
			// Untagged checks always run
			filtered = append(filtered, c)
			continue
		}
		for _, tag := range c.Tags {
			if tag == env {
				filtered = append(filtered, c)
				break
			}
		}
	}
	return filtered
}

// ---------------------------------------------------------------------------
// buildReport — Aggregate check results into a Report (PRD §8.3, §11)
// ---------------------------------------------------------------------------
// Takes the individual check results and produces a Report with:
//   - Summary statistics (total, passed, warned, failed)
//   - Duration tracking (both per-check and total)
//   - Exit code determination based on worst status
//
// EXIT CODE LOGIC (PRD §11):
//   Failed > 0 → exit 1 (block the deploy)
//   Only warnings → exit 2 (non-blocking warning)
//   All passed → exit 0 (proceed with deploy)

func buildReport(results []*result.CheckResult, cfg *RunConfig, startedAt time.Time) *result.Report {
	report := &result.Report{
		Version:   "dev",
		StartedAt: startedAt.UTC().Format(time.RFC3339),
		DurationMs: time.Since(startedAt).Milliseconds(),
		Checks:    make([]result.CheckResult, 0),
	}

	// Aggregate results, skipping nil entries (shouldn't happen, but be safe)
	for _, r := range results {
		if r == nil {
			continue
		}
		report.Checks = append(report.Checks, *r)
		report.Summary.Total++
		switch r.Status {
		case result.StatusPass:
			report.Summary.Passed++
		case result.StatusWarn:
			report.Summary.Warned++
		case result.StatusFail:
			report.Summary.Failed++
		}
	}

	// Determine exit code (PRD §11)
	switch {
	case report.Summary.Failed > 0:
		report.ExitCode = 1 // Hard failure — block deploy
	case report.Summary.Warned > 0:
		report.ExitCode = 2 // Warning — may block depending on policy
	default:
		report.ExitCode = 0 // All passed — proceed
	}

	return report
}
