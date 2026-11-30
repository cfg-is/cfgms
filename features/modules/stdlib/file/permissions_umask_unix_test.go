//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/stdlib/file"
	"github.com/cfgis/cfgms/features/steward/execution"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	"github.com/cfgis/cfgms/pkg/security"
)

func setUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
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

func TestSetFileWithPermissionsRefusesHardLinkedFile(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	path := filepath.Join(base, "app.conf")
	second := filepath.Join(base, "second.conf")
	createWithMode(t, path, "original", 0o600)
	if err := os.Link(path, second); err != nil {
		t.Fatalf("hard link: %v", err)
	}

	err := file.New().Set(context.Background(), path, desiredState(base, "changed", 0o644))
	if !errors.Is(err, security.ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	for _, name := range []string{path, second} {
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
