//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file_test

import (
	"context"
	"errors"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/stdlib/file"
	"github.com/cfgis/cfgms/features/steward/execution"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/security"
)

// setUmask also refreshes the module's last known umask, which is the module's
// only source of the umask where /proc is unavailable (macOS).
func setUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	file.RefreshUmaskForTest()
	t.Cleanup(func() {
		syscall.Umask(old)
		file.RefreshUmaskForTest()
	})
}

// desiredState builds the desired state the steward executor builds; perm 0 means
// the resource declares no permissions.
func desiredState(base, content string, perm int) modules.ConfigState {
	data := map[string]interface{}{
		"state":             "present",
		"content":           content,
		"allowed_base_path": base,
	}
	if perm != 0 {
		data["permissions"] = perm
	}
	return execution.NewConfigState(data)
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode = %#o, want %#o", got, want)
	}
}

func createWithMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// compare reports drift exactly as Executor.verifyChanges does.
func compare(t *testing.T, m modules.Module, path string, desired modules.ConfigState) (bool, stewardtesting.StateDiff) {
	t.Helper()
	current, err := m.Get(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return stewardtesting.NewStateComparator().CompareStates(current, desired)
}

func requireNoDrift(t *testing.T, m modules.Module, path string, desired modules.ConfigState) {
	t.Helper()
	if drift, diff := compare(t, m, path, desired); drift {
		t.Fatalf("unexpected drift: %+v", diff)
	}
}

func applyAndCheck(t *testing.T, path string, desired modules.ConfigState, want os.FileMode) modules.Module {
	t.Helper()
	m := file.New()
	if err := m.Set(context.Background(), path, desired); err != nil {
		t.Fatalf("Set: %v", err)
	}
	requireMode(t, path, want)
	requireNoDrift(t, m, path, desired)
	return m
}

func TestSetFileAppliesPermissionsUnderUmask(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	path := filepath.Join(base, "app.conf")
	applyAndCheck(t, path, desiredState(base, "content", 0o644), 0o644)
}

func TestSetFileChangesModeOfExistingFile(t *testing.T) {
	setUmask(t, 0o077)

	t.Run("opened up", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		createWithMode(t, path, "old", 0o600)
		applyAndCheck(t, path, desiredState(base, "new", 0o640), 0o640)
	})

	t.Run("tightened", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		createWithMode(t, path, "old", 0o644)
		applyAndCheck(t, path, desiredState(base, "new", 0o600), 0o600)
	})

	t.Run("out-of-band change is drift and is repaired", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		desired := desiredState(base, "content", 0o640)
		m := applyAndCheck(t, path, desired, 0o640)

		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
		drift, diff := compare(t, m, path, desired)
		if !drift {
			t.Fatal("an out-of-band mode change must be reported as drift")
		}
		if _, ok := diff.ChangedFields["permissions"]; !ok {
			t.Fatalf("drift must name permissions, got %+v", diff)
		}

		if err := m.Set(context.Background(), path, desired); err != nil {
			t.Fatalf("Set: %v", err)
		}
		requireMode(t, path, 0o640)
		requireNoDrift(t, m, path, desired)
	})

	t.Run("mode alias", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		createWithMode(t, path, "old", 0o600)
		desired := execution.NewConfigState(map[string]interface{}{
			"state":             "present",
			"content":           "new",
			"allowed_base_path": base,
			"mode":              "0640",
		})
		applyAndCheck(t, path, desired, 0o640)
	})
}

func TestSetFileWithoutPermissionsKeepsUmaskReducedMode(t *testing.T) {
	t.Run("new file under umask 077", func(t *testing.T) {
		setUmask(t, 0o077)
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		applyAndCheck(t, path, desiredState(base, "content", 0), 0o600)
	})

	t.Run("existing file modes are left alone", func(t *testing.T) {
		setUmask(t, 0o022)
		for _, mode := range []os.FileMode{0o600, 0o640} {
			base := t.TempDir()
			path := filepath.Join(base, "app.conf")
			createWithMode(t, path, "old", mode)
			applyAndCheck(t, path, desiredState(base, "new", 0), mode)
		}
	})
}

func TestSetFileWithPermissionsRefusesLeafSymlink(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	target := filepath.Join(base, "target.conf")
	createWithMode(t, target, "original", 0o600)
	link := filepath.Join(base, "link.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := file.New().Set(context.Background(), link, desiredState(base, "changed", 0o644)); err == nil {
		t.Fatal("Set through a leaf symlink must fail")
	}
	requireMode(t, target, 0o600)
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("link target content changed to %q", got)
	}
}

// hardLinkedFile creates a 0600 file in base with a second hard link beside it.
func hardLinkedFile(t *testing.T, base string) (path, second string) {
	t.Helper()
	path = filepath.Join(base, "app.conf")
	second = filepath.Join(base, "second.conf")
	createWithMode(t, path, "original", 0o600)
	if err := os.Link(path, second); err != nil {
		t.Fatalf("hard link: %v", err)
	}
	return path, second
}

func requireOriginal(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		requireMode(t, name, 0o600)
		got, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "original" {
			t.Fatalf("%s content changed to %q", filepath.Base(name), got)
		}
	}
}

func TestSetFileWithPermissionsRefusesHardLinkedFile(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	path, second := hardLinkedFile(t, base)

	err := file.New().Set(context.Background(), path, desiredState(base, "changed", 0o644))
	if !errors.Is(err, security.ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	requireOriginal(t, path, second)
}

func TestSetFileWithoutPermissionsRefusesHardLinkedFile(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	path, second := hardLinkedFile(t, base)

	err := file.New().Set(context.Background(), path, desiredState(base, "changed", 0))
	if !errors.Is(err, security.ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	requireOriginal(t, path, second)
}

// directoryState declares a directory; perm 0 means no permissions key.
func directoryState(base string, perm int, extra map[string]interface{}) modules.ConfigState {
	data := map[string]interface{}{"type": "directory", "state": "present", "allowed_base_path": base}
	if perm != 0 {
		data["permissions"] = perm
	}
	maps.Copy(data, extra)
	return execution.NewConfigState(data)
}

func TestSetDirectoryModeOfExistingDirectory(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		perm     int
		extra    map[string]interface{}
		want     os.FileMode
		wantText string
	}{
		{"no mode", 0, nil, 0o700, "0700"},
		{"no mode, recursive", 0, map[string]interface{}{"recursive": true}, 0o700, "0700"},
		{"no mode, owner applied", 0, map[string]interface{}{"owner": account.Username}, 0o700, "0700"},
		{"zero permissions", 0, map[string]interface{}{"permissions": 0}, 0o700, "0700"},
		{"zero mode", 0, map[string]interface{}{"mode": "0000"}, 0o700, "0700"},
		{"declared mode", 0o750, nil, 0o750, "0750"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setUmask(t, 0o022)
			base := t.TempDir()
			path := filepath.Join(base, "dir")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			m, logger := moduleWithLogger(t)
			if err := m.Set(context.Background(), path, directoryState(base, tc.perm, tc.extra)); err != nil {
				t.Fatalf("Set: %v", err)
			}
			requireMode(t, path, tc.want)
			requireDirectoryCompletion(t, logger, tc.wantText)
		})
	}
}

func TestSetNewDirectoryIsNotReducedByUmask(t *testing.T) {
	for _, tc := range []struct {
		name     string
		perm     int
		relative string
		extra    map[string]interface{}
		want     os.FileMode
		wantText string
	}{
		{"no mode", 0, "dir", nil, 0o755, "0755"},
		{"no mode, missing parent", 0, "parent/dir", map[string]interface{}{"recursive": true}, 0o755, "0755"},
		{"declared mode", 0o775, "dir", nil, 0o775, "0775"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setUmask(t, 0o077)
			base := t.TempDir()
			path := filepath.Join(base, tc.relative)
			m, logger := moduleWithLogger(t)
			if err := m.Set(context.Background(), path, directoryState(base, tc.perm, tc.extra)); err != nil {
				t.Fatalf("Set: %v", err)
			}
			requireMode(t, path, tc.want)
			requireDirectoryCompletion(t, logger, tc.wantText)
			if parent := filepath.Dir(path); parent != base {
				requireMode(t, parent, 0o700)
			}
		})
	}
}

func requireDirectoryCompletion(t *testing.T, logger *logging.CapturingLogger, permissions string) {
	t.Helper()
	done, ok := logger.FindInfo("Directory configuration completed successfully")
	if !ok {
		t.Fatal("completion line missing")
	}
	if done["permissions"] != permissions {
		t.Fatalf("completion must report the mode on disk %s, got %v", permissions, done)
	}
}

const completionMessage = "File configuration completed successfully"

func moduleWithLogger(t *testing.T) (modules.Module, *logging.CapturingLogger) {
	t.Helper()
	m := file.New()
	logger := logging.NewCapturingLogger()
	injectable, ok := m.(modules.LoggingInjectable)
	if !ok {
		t.Fatal("file module must accept an injected logger")
	}
	if err := injectable.SetLogger(logger); err != nil {
		t.Fatal(err)
	}
	return m, logger
}

func umaskDebugEntries(logger *logging.CapturingLogger) []logging.LogEntry {
	var found []logging.LogEntry
	for _, entry := range logger.DebugEntries {
		if _, ok := entry["umask"]; ok {
			found = append(found, entry)
		}
	}
	return found
}

func TestUmaskAwareExpectedMode(t *testing.T) {
	cases := []struct {
		umask    int
		umaskStr string
		expected os.FileMode
		expStr   string
	}{
		{0o077, "0077", 0o600, "0600"},
		{0o022, "0022", 0o644, "0644"},
	}
	for _, tc := range cases {
		t.Run("new file under umask "+tc.umaskStr, func(t *testing.T) {
			setUmask(t, tc.umask)
			base := t.TempDir()
			path := filepath.Join(base, "app.conf")
			m, logger := moduleWithLogger(t)

			if err := m.Set(context.Background(), path, desiredState(base, "content", 0)); err != nil {
				t.Fatalf("Set: %v", err)
			}
			requireMode(t, path, tc.expected)

			debug := umaskDebugEntries(logger)
			if len(debug) != 1 {
				t.Fatalf("want exactly one umask debug entry, got %d: %v", len(debug), logger.DebugEntries)
			}
			if debug[0]["umask"] != tc.umaskStr || debug[0]["expected_mode"] != tc.expStr ||
				debug[0]["default_mode"] != "0644" || debug[0]["file_exists"] != false {
				t.Fatalf("debug entry = %v", debug[0])
			}

			done, ok := logger.FindInfo(completionMessage)
			if !ok {
				t.Fatal("completion line missing")
			}
			if done["permissions"] != tc.expStr || done["umask"] != tc.umaskStr || done["expected_mode"] != tc.expStr {
				t.Fatalf("completion entry = %v", done)
			}

			if now := syscall.Umask(tc.umask); now != tc.umask {
				t.Fatalf("process umask changed to %#o, want %#o", now, tc.umask)
			}
		})
	}

	t.Run("existing file is not checked", func(t *testing.T) {
		setUmask(t, 0o077)
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		createWithMode(t, path, "old", 0o640)
		m, logger := moduleWithLogger(t)

		if err := m.Set(context.Background(), path, desiredState(base, "new", 0)); err != nil {
			t.Fatalf("Set: %v", err)
		}
		requireMode(t, path, 0o640)
		debug := umaskDebugEntries(logger)
		if len(debug) != 1 || debug[0]["file_exists"] != true {
			t.Fatalf("debug entries = %v", logger.DebugEntries)
		}
		done, ok := logger.FindInfo(completionMessage)
		if !ok {
			t.Fatal("completion line missing")
		}
		if done["permissions"] != "0640" {
			t.Fatalf("completion must report the real mode, got %v", done)
		}
		for _, key := range []string{"umask", "expected_mode"} {
			if _, present := done[key]; present {
				t.Fatalf("completion for an existing file must not carry %s, got %v", key, done)
			}
		}
	})

	t.Run("declared permissions are unaffected", func(t *testing.T) {
		setUmask(t, 0o077)
		base := t.TempDir()
		path := filepath.Join(base, "app.conf")
		m, logger := moduleWithLogger(t)

		if err := m.Set(context.Background(), path, desiredState(base, "content", 0o644)); err != nil {
			t.Fatalf("Set: %v", err)
		}
		requireMode(t, path, 0o644)
		if debug := umaskDebugEntries(logger); len(debug) != 0 {
			t.Fatalf("a declared mode must not log the umask expectation: %v", debug)
		}
		done, ok := logger.FindInfo(completionMessage)
		if !ok {
			t.Fatal("completion line missing")
		}
		want := logging.LogEntry{
			"operation":   "file_set",
			"resource_id": logging.SanitizeLogValue(path),
			"file_size":   len("content"),
			"permissions": "0644",
			"status":      "completed",
		}
		if len(done) != len(want) {
			t.Fatalf("completion entry = %v, want %v", done, want)
		}
		for k, v := range want {
			if done[k] != v {
				t.Fatalf("completion entry = %v, want %v", done, want)
			}
		}
	})
}
