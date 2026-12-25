// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/version"
)

// keptLog reads the launcher's log the way the steward does.
func keptLog(t *testing.T, dir string) []logoutbox.Entry {
	t.Helper()
	reader, err := logoutbox.OpenReader(dir, logoutbox.ReaderOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	batch, err := reader.Next(1000)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	var entries []logoutbox.Entry
	for _, item := range batch.Items {
		if item.Entry == nil {
			t.Fatalf("the log has a gap: %+v", item.Gap)
		}
		entries = append(entries, *item.Entry)
	}
	return entries
}

// A failed upgrade is in the log the steward sends: which version was started, how it
// ended and the rollback. The steward is told where the log is.
func TestSupervise_LogsAFailedUpgradeForTheController(t *testing.T) {
	l := newLayout(t)
	for _, v := range []string{"v1", "v2"} {
		installFakeSteward(t, l, v)
		if err := l.WriteCurrent(v); err != nil {
			t.Fatalf("WriteCurrent %s: %v", v, err)
		}
	}
	told := filepath.Join(t.TempDir(), "log-dir")
	envForChild(t, map[string]string{"FAKE_STEWARD_EXIT_CODE": "7", "FAKE_STEWARD_RECORD_LOG_DIR_FILE": told})
	log, err := logoutbox.OpenWriter(l.LogDir(), launcherLogLimits)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer func() { _ = log.Close() }()

	stderr := &bytes.Buffer{}
	s := &Supervisor{
		Layout:            l,
		StartupWindow:     50 * time.Millisecond,
		MaxRollbackCycles: 1,
		clock:             &fakeClock{sinceResult: 0},
		Stdout:            &bytes.Buffer{},
		Stderr:            stderr,
		ExtraArgs:         []string{"-test.run=TestHelperProcess"},
		Log:               log,
	}
	if err := runSupervisor(t, s, 10*time.Second); err != nil {
		t.Fatalf("Supervise: %v", err)
	}

	entries := keptLog(t, l.LogDir())
	var lines []string
	for _, e := range entries {
		if e.Component != "launcher" || e.Time.IsZero() {
			t.Errorf("entry without component or time: %+v", e)
		}
		lines = append(lines, e.Level+" "+e.Message)
	}
	kept := strings.Join(lines, "\n")
	for _, want := range []string{
		"INFO launcher " + version.Short() + " started",
		`INFO starting steward version "v2"`,
		`INFO steward version "v2" ended after 0s: exit status 7`,
		`WARN rolled back to version "v1"`,
		`INFO starting steward version "v1"`,
		"ERROR child failed",
		"INFO launcher stopped",
	} {
		if !strings.Contains(kept, want) {
			t.Errorf("the log lacks %q:\n%s", want, kept)
		}
	}
	if strings.Contains(stderr.String(), "starting steward") {
		t.Errorf("normal operation must not be written to stderr:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), `launcher: rolled back to version "v1"`) {
		t.Errorf("a fault must still be written to stderr:\n%s", stderr.String())
	}
	got, err := os.ReadFile(told) //nolint:gosec // test temp path
	if err != nil || string(got) != l.LogDir() {
		t.Errorf("the steward was told %q (%v), want %q", got, err, l.LogDir())
	}
}

// Without a log the launcher works as before, and the steward is told of none.
func TestExecOnce_WithoutALogTellsNoDirectory(t *testing.T) {
	told := filepath.Join(t.TempDir(), "log-dir")
	envForChild(t, map[string]string{"FAKE_STEWARD_EXIT_CODE": "0", "FAKE_STEWARD_RECORD_LOG_DIR_FILE": told})
	stderr := &bytes.Buffer{}
	s := &Supervisor{
		Layout: newLayout(t), Stdout: &bytes.Buffer{}, Stderr: stderr,
		ExtraArgs: []string{"-test.run=TestHelperProcess"}, clock: &scriptedClock{},
	}
	if err := s.execOnce(t.Context(), "v1", helperExe(t)); err != nil {
		t.Fatalf("execOnce: %v", err)
	}
	if got, err := os.ReadFile(told); err != nil || len(got) != 0 { //nolint:gosec // test temp path
		t.Errorf("the steward was told %q (%v), want nothing", got, err)
	}
	s.logf(levelWarn, "still %s", "logged")
	if stderr.String() != "launcher: still logged\n" {
		t.Errorf("stderr = %q", stderr.String())
	}
}

// The service self-repair writes to an io.Writer; its lines are kept too.
func TestWarnWriter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	log, err := logoutbox.OpenWriter(dir, launcherLogLimits)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer func() { _ = log.Close() }()
	const line = "launcher: WARN service registration was deleted\n"
	stderr := &bytes.Buffer{}

	if n, err := (warnWriter{&Supervisor{Stderr: stderr, Log: log}}).Write([]byte(line)); n != len(line) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if stderr.String() != line {
		t.Errorf("stderr = %q, want it unchanged", stderr.String())
	}
	entries := keptLog(t, dir)
	if len(entries) != 1 || entries[0].Level != levelWarn || entries[0].Message != "WARN service registration was deleted" {
		t.Errorf("kept %+v", entries)
	}
}

// hangingWriter is a store on a disk that hangs until released.
type hangingWriter struct {
	*logoutbox.Writer
	released chan struct{}
}

func (w hangingWriter) Append(e logoutbox.Entry) error {
	<-w.released
	return w.Writer.Append(e)
}

// A disk that hangs keeps the launcher neither from starting the steward nor from
// stopping.
func TestSupervise_ADiskThatHangsDoesNotHoldItUp(t *testing.T) {
	l := newLayout(t)
	installFakeSteward(t, l, "v1")
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent: %v", err)
	}
	started := filepath.Join(t.TempDir(), "started")
	envForChild(t, map[string]string{"FAKE_STEWARD_EXIT_CODE": "0", "FAKE_STEWARD_RECORD_LOG_DIR_FILE": started})
	w, err := openLauncherStore(l.LogDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	hanging := hangingWriter{w, make(chan struct{})}
	log := logoutbox.NewQueue(hanging, nil, 10*time.Millisecond)
	s := &Supervisor{
		Layout: l, StartupWindow: 50 * time.Millisecond, clock: &fakeClock{sinceResult: 0},
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
		ExtraArgs: []string{"-test.run=TestHelperProcess"}, Log: log,
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Supervise(ctx) }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the steward was not started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Supervise: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the launcher did not stop")
	}
	close(hanging.released)
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
