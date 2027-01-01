// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// The tests start a small program (testdata/standin) in place of the third-party
// binary. It is built once, without the race detector: that one reserves so much
// memory that no memory limit could be tested.

var (
	standinOnce  sync.Once
	standinBytes []byte
	standinErr   error
)

func standinBinary(t *testing.T) []byte {
	t.Helper()
	standinOnce.Do(func() {
		if standinErr = buildinputs.Track("./testdata/standin"); standinErr != nil {
			return
		}
		out := filepath.Join(t.TempDir(), binaryFileName())
		cmd := exec.Command("go", "build", "-race=false", "-o", out, "./testdata/standin")
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Logf("build stand-in: %s", msg)
			standinErr = err
			return
		}
		standinBytes, standinErr = os.ReadFile(out) // #nosec G304 -- file built above
	})
	if standinErr != nil {
		t.Fatalf("build stand-in: %v", standinErr)
	}
	return standinBytes
}

// binaryFileName is the name the osquery binary has in a bundle.
func binaryFileName() string {
	if goruntime.GOOS == "windows" {
		return "cfgms-module-osquery.exe"
	}
	return "cfgms-module-osquery"
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// checkedQuery builds a CheckedQuery the way CheckQuery would.
func checkedQuery(sql string, tables ...string) *CheckedQuery {
	return &CheckedQuery{sql: sql, tables: tables}
}

// standinQuery is a query that makes the stand-in run mode.
func standinQuery(mode string) *CheckedQuery {
	return checkedQuery("SELECT "+mode+" FROM os_version", "os_version")
}

// newForTesting returns a module over the given verifier and installation.
func newForTesting(verifier *PreExecVerifier, install Installation) *osqueryModule {
	return &osqueryModule{runner: newRunner(verifier, install)}
}

// signedInstallation installs content as the osquery binary of a bundle signed
// with a test key, in strict trust mode and with the steward's real tree check.
func signedInstallation(t *testing.T, content []byte) (*PreExecVerifier, Installation) {
	t.Helper()
	root, b, enforcer := installOsqueryBundleAs(t, binaryFileName(), content, 0o700)
	workRoot := t.TempDir()
	if err := install.EnsureProtectedDir(workRoot); err != nil {
		t.Fatalf("protect the work folder: %v", err)
	}
	return NewPreExecVerifierWithEnforcer(enforcer), Installation{
		Bundle:    b,
		Root:      root,
		TrustMode: stewardtypes.ModuleTrustModeStrict,
		CheckTree: install.CheckProtectedTree,
		WorkRoot:  workRoot,
		// The folders of the tests lie below one that everyone can write to.
		CheckParents: anyParents,
	}
}

func anyParents(string) error { return nil }

// standinRunner returns a Runner that starts the stand-in. Only the pin and the
// time limit differ from production: a loaded test machine can need seconds to
// start a process. Tests of the time limit set their own.
func standinRunner(t *testing.T) *Runner {
	t.Helper()
	content := standinBinary(t)
	r := newRunner(signedInstallation(t, content))
	r.pin = sha256Hex(content)
	r.limits.Timeout = time.Minute
	return r
}

// moduleReturning returns a module whose osquery binary prints jsonRows.
func moduleReturning(t *testing.T, jsonRows string) *osqueryModule {
	t.Helper()
	r := standinRunner(t)
	if err := os.WriteFile(filepath.Join(r.install.Root, "response.json"), []byte(jsonRows+"\n"), 0o600); err != nil {
		t.Fatalf("write response: %v", err)
	}
	return &osqueryModule{runner: r}
}

// assertNothingLeft fails when a run left its private folder behind.
func assertNothingLeft(t *testing.T, r *Runner) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(r.install.WorkRoot, "run-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("private folders left behind: %v", left)
	}
}
