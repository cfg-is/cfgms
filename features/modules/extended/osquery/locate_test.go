// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
	if err := install.EnsureProtectedDir(workRoot); err != nil {
		t.Fatal(err)
	}
	r = NewLocatedRunner(func() (Installation, error) {
		b, root, err := FindInstalled(modulesRoot)
		return Installation{
			Bundle: b, Root: root, TrustMode: stewardtypes.ModuleTrustModeController,
			CheckTree: install.CheckProtectedTree, WorkRoot: workRoot, CheckParents: anyParents,
		}, err
	})
	r.pin = sha256Hex(content)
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
	if err := os.WriteFile(bin, []byte("changed"), 0o700); err != nil { // #nosec G302 G306 -- a binary
		t.Fatal(err)
	}
	if err := run(); !errors.Is(err, ErrBinaryRefused) {
		t.Fatalf("with a changed binary = %v, want ErrBinaryRefused", err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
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
