// =============================================================================
// File: tcp_test.go — TCP Check Unit Tests
//
// WHAT THIS FILE DOES:
// Tests the TCP dial check implementation using a local TCP listener.
// Instead of testing against real external services (which would make
// tests flaky and network-dependent), we start a local TCP server and
// test against it. This makes the tests fast, reliable, and hermetic.
//
// TEST STRATEGY:
// 1. Start a local TCP listener on a random port
// 2. Accept one connection in a background goroutine (simulates a real service)
// 3. Test that RunTCP succeeds against the listening port
// 4. Test that RunTCP fails against a closed port
//
// This pattern is better than mocking because it tests the actual TCP
// dial code path, not a mocked version of it.
// =============================================================================

package checker

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRunTCP(t *testing.T) {
	// ── Start a local TCP listener ──────────────────────────────────
	// We use net.Listen on "127.0.0.1:0" which tells the OS to assign
	// a random available port. This avoids port conflicts between tests.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start test TCP listener: %v", err)
	}
	defer listener.Close()

	// Extract the dynamically assigned port number
	port := listener.Addr().(*net.TCPAddr).Port

	// ── Accept one connection in background ─────────────────────────
	// When RunTCP dials this port, the listener will accept the connection
	// and immediately close it. This simulates a real service.
	done := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err == nil && conn != nil {
			conn.Close()
		}
		close(done)
	}()

	tests := []struct {
		name    string
		host    string
		port    int
		timeout time.Duration
		wantPass bool // true = expect pass, false = expect fail
	}{
		{
			name:     "reachable port passes",
			host:     "127.0.0.1",
			port:     port,
			timeout: 5 * time.Second,
			wantPass: true,
		},
		{
			name:     "closed port fails",
			host:     "127.0.0.1",
			port:     1, // Port 1 is reserved and always closed
			timeout:  2 * time.Second,
			wantPass: false,
		},
		{
			name:     "unreachable host fails",
			host:     "192.0.2.1", // TEST-NET-1, guaranteed non-routable
			port:     80,
			timeout:  1 * time.Second, // Short timeout so test doesn't hang
			wantPass: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			result := RunTCP(ctx, tt.host, tt.port, tt.timeout)

			if tt.wantPass && result.Status != 0 { // StatusPass = 0
				t.Errorf("RunTCP() expected pass, got status=%v error=%v", result.Status, result.Error)
			}
			if !tt.wantPass && result.Status != 2 { // StatusFail = 2
				t.Errorf("RunTCP() expected fail, got status=%v", result.Status)
			}

			// Verify duration is set (should be > 0 for any real operation)
			if result.Duration <= 0 {
				t.Errorf("RunTCP() expected positive duration, got %v", result.Duration)
			}

			// Verify error details for failed checks
			if !tt.wantPass && result.Error == nil {
				t.Error("RunTCP() expected non-nil error for failed check")
			}
		})
	}

	// Wait for the background goroutine to finish
	<-done
}
