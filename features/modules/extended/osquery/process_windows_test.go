// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package osquery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRun_JobAllowsNoSecondProcess lets the stand-in start a child. A direct
// start proves that this works without the job.
func TestRun_JobAllowsNoSecondProcess(t *testing.T) {
	root := t.TempDir()
	cmd := exec.Command(writeStandin(t, root)) // #nosec G204 -- program built by this test
	cmd.Dir = filepath.Join(root, "work")
	if err := os.Mkdir(cmd.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd.Stdin = strings.NewReader("SELECT quietchild FROM os_version ;\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("direct start: %v: %s", err, out)
	}
	endChild(t, filepath.Join(root, "child.pid"))

	r := standinRunner(t)
	_, err := r.Run(context.Background(), standinQuery("quietchild"))
	if !errors.Is(err, ErrOsqueryFailed) {
		t.Errorf("Run = %v, want ErrOsqueryFailed: the child must not start", err)
	}
	pidFile := filepath.Join(r.install.WorkRoot, "child.pid")
	if _, err := os.Stat(pidFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stand-in started a child (%v)", err)
		endChild(t, pidFile)
	}
	assertNothingLeft(t, r)
}

// TestGuardProcess_CloseEndsTheProcess closes the only handle of the job, which
// is what Windows does when the steward dies.
func TestGuardProcess_CloseEndsTheProcess(t *testing.T) {
	cmd := exec.Command(writeStandin(t, t.TempDir()), "sleeper") // #nosec G204 -- program built by this test
	configureProcess(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait() // it was killed
	}()
	g, err := guardProcess(cmd.Process, DefaultLimits())
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("guardProcess: %v", err)
	}
	if g.exited() {
		t.Error("the process ended before the job was closed; this test proves nothing")
	}
	g.close()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Error("the process outlived its job")
		_ = cmd.Process.Kill()
		<-done
	}
}

func writeStandin(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "bin", binaryFileName())
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, standinBinary(t), 0o700); err != nil { // #nosec G306 -- a program
		t.Fatal(err)
	}
	return path
}

// endChild ends the process that the stand-in left behind and waits for it, so
// that its program file can be removed.
func endChild(t *testing.T, pidFile string) {
	t.Helper()
	data, err := os.ReadFile(pidFile) // #nosec G304 -- folder of this test
	if err != nil {
		t.Fatal(err)
	}
	var parent, child int
	if _, err := fmt.Sscanf(string(data), "%d %d\n", &parent, &child); err != nil {
		t.Fatal(err)
	}
	p, err := os.FindProcess(child)
	if err != nil {
		t.Fatalf("the child does not run: %v", err)
	}
	if err := p.Kill(); err != nil {
		t.Errorf("the child does not run: %v", err)
	}
	_, _ = p.Wait()
}
