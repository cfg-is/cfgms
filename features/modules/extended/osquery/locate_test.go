// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// locatedStandin returns a Runner that looks for the bundle in a module folder,
// as the steward does, and a function that installs the stand-in there.
func locatedStandin(t *testing.T) (r *Runner, modulesRoot string, installBundle func()) {
	t.Helper()
	content := standinBinary(t)
	modulesRoot, workRoot := t.TempDir(), t.TempDir()
	// On Windows a bundle inherits the rights of the module folder, which the
	// steward protects before it installs.
	for _, dir := range []string{modulesRoot, workRoot} {
		if err := install.EnsureProtectedDir(dir); err != nil {
			t.Fatal(err)
		}
	}
	r = NewLocatedRunner(func() (Installation, error) {
		b, root, err := FindInstalled(modulesRoot)
		return Installation{
			Bundle: b, Root: root, TrustMode: stewardtypes.ModuleTrustModeController,
			CheckTree: install.CheckProtectedTree, WorkRoot: workRoot, CheckParents: anyParents,
		}, err
	})
	r.pin = sha256Hex(content)
	r.limits.Timeout = time.Minute // as in standinRunner
	return r, modulesRoot, func() {
		source := filepath.Join(t.TempDir(), binaryFileName())
		if err := os.WriteFile(source, content, 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := bundle.Assemble(bundle.AssembleSpec{
			ManifestPath: "module.yaml",
			Binaries:     map[string]bundle.PlatformBinary{platformKey(): {FileName: binaryFileName(), SourcePath: source}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := bundle.WriteInstalled(b, filepath.Join(modulesRoot, moduleName), bundle.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

// whenClosed runs change until it succeeds: on Windows a binary can stay open for a
// moment after its process ended (runDir.remove).
func whenClosed(t *testing.T, change func() error) {
	t.Helper()
	var err error
	for range 100 {
		if err = change(); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(err)
}

// replaceBinary puts content at path by a rename. A write into a program that has
// run can fail with "text file busy". The new file is made in a folder of its own,
// outside the bundle and on the same file system.
func replaceBinary(t *testing.T, path string, content []byte) {
	t.Helper()
	folder := t.TempDir()
	// A moved file keeps its rights on Windows: these are the ones of the bundle.
	if err := install.EnsureProtectedDir(folder); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(folder, binaryFileName())
	if err := os.WriteFile(next, content, 0o700); err != nil { // #nosec G306 -- must stay executable
		t.Fatal(err)
	}
	whenClosed(t, func() error { return os.Rename(next, path) })
}

// TestLocatedRunner_LooksBeforeEachRun covers an install after the start of the
// steward, a changed binary and a removed bundle, all with one Runner.
func TestLocatedRunner_LooksBeforeEachRun(t *testing.T) {
	r, modulesRoot, installBundle := locatedStandin(t)
	run := func() error {
		_, err := r.Run(context.Background(), standinQuery("rows3"))
		return err
	}
	if err := run(); !errors.Is(err, ErrNoVerifiedInstallation) {
		t.Fatalf("without a bundle = %v, want ErrNoVerifiedInstallation", err)
	}
	installBundle()
	if err := run(); err != nil {
		t.Fatalf("after the install = %v", err)
	}
	root := filepath.Join(modulesRoot, moduleName)
	bin := filepath.Join(root, binaryFileName())
	replaceBinary(t, bin, []byte("changed"))
	if err := run(); !errors.Is(err, ErrBinaryRefused) {
		t.Fatalf("with a changed binary = %v, want ErrBinaryRefused", err)
	}
	whenClosed(t, func() error { return os.RemoveAll(root) })
	if err := run(); !errors.Is(err, ErrNoVerifiedInstallation) {
		t.Fatalf("after the removal = %v, want ErrNoVerifiedInstallation", err)
	}
}

func TestFindInstalled_RefusesABrokenFolder(t *testing.T) {
	modulesRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(modulesRoot, moduleName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := FindInstalled(modulesRoot); !errors.Is(err, ErrBinaryRefused) {
		t.Errorf("FindInstalled = %v, want ErrBinaryRefused", err)
	}
}
