// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// init lets the test binary act as the guard program: launchd runs
// `<exe> launcher-guard`, which records its uid beside the executable, then
// holds for a while if a hold file sits beside it. It is an init, not a
// TestMain, because the package already has one (build_helpers_test.go).
func init() {
	if len(os.Args) == 2 && os.Args[1] == GuardSubcommand {
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		dir := filepath.Dir(exe)
		if err := os.WriteFile(filepath.Join(dir, "ran.txt"), []byte(strconv.Itoa(os.Getuid())), 0o600); err != nil {
			os.Exit(3)
		}
		if _, err := os.Stat(filepath.Join(dir, "hold")); err == nil {
			time.Sleep(60 * time.Second)
		}
		os.Exit(0)
	}
}

func TestRealLaunchdOneShotGuard(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("bootstrapping a system LaunchDaemon requires root; run with sudo on macOS")
	}
	root := realMechanismRoot(t)
	// launchd needs the plist and its path to be root-owned and not group/other writable.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	verDir := filepath.Join(root, "versions", "test")
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Spawn requires launchers/ and launchers/previous to be root-owned and
	// not group/other writable.
	if err := os.MkdirAll(filepath.Join(root, "launchers", "previous"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(verDir, "cfgms-steward")
	if _, err := copyExecutable(self, exe); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(verDir, "hold"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g := launchdGuard{root: root, label: fmt.Sprintf("com.cfgms.test-guard-%d", time.Now().UnixNano())}
	t.Cleanup(func() { _, _ = launchctlRun(context.Background(), "bootout", "system/"+g.label) })

	ctx := context.Background()
	if err := g.Spawn(ctx, exe); err != nil {
		t.Fatalf("first spawn: %v", err)
	}
	ran := filepath.Join(verDir, "ran.txt")
	deadline := time.Now().Add(20 * time.Second)
	for {
		if b, err := os.ReadFile(ran); err == nil && len(b) > 0 {
			if string(b) != "0" {
				t.Fatalf("guard ran as uid %s, want 0", b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("guard job did not run")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := g.Spawn(ctx, exe); !errors.Is(err, ErrGuardRunning) {
		t.Fatalf("second spawn while running = %v, want ErrGuardRunning", err)
	}
	fi, err := os.Stat(guardPlistPath(root))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("plist stat = %v, %v; want mode 0644", fi, err)
	}
}

func TestRealLaunchdFinishedGuardIsReplaced(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("bootstrapping a system LaunchDaemon requires root; run with sudo on macOS")
	}
	root := realMechanismRoot(t)
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	verDir := filepath.Join(root, "versions", "test")
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Spawn requires launchers/ and launchers/previous to be root-owned and
	// not group/other writable.
	if err := os.MkdirAll(filepath.Join(root, "launchers", "previous"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(verDir, "cfgms-steward")
	if _, err := copyExecutable(self, exe); err != nil {
		t.Fatal(err)
	}
	g := launchdGuard{root: root, label: fmt.Sprintf("com.cfgms.test-guard-%d", time.Now().UnixNano())}
	t.Cleanup(func() { _, _ = launchctlRun(context.Background(), "bootout", "system/"+g.label) })

	ctx := context.Background()
	if err := g.Spawn(ctx, exe); err != nil {
		t.Fatalf("first spawn: %v", err)
	}
	ran := filepath.Join(verDir, "ran.txt")
	for i := 0; ; i++ {
		if _, err := os.Stat(ran); err == nil {
			break
		}
		if i > 100 {
			t.Fatal("guard job did not run")
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(time.Second) // the helper exits right after writing
	if err := os.Remove(ran); err != nil {
		t.Fatal(err)
	}
	if err := g.Spawn(ctx, exe); err != nil {
		t.Fatalf("spawn after a finished guard: %v", err)
	}
	for i := 0; ; i++ {
		if _, err := os.Stat(ran); err == nil {
			return
		}
		if i > 100 {
			t.Fatal("second guard job did not run")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
