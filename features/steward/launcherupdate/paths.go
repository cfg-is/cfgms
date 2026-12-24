// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cfgis/cfgms/pkg/version"
)

// Paths names every file the launcher change uses. Production code uses
// DefaultPaths; tests point Root and LauncherPath into t.TempDir().
type Paths struct {
	// Root is the launcher install root that also holds versions/ and
	// state.json (/opt/cfgms on Linux and macOS, C:\Program Files\CFGMS on
	// Windows).
	Root string
	// LauncherPath is the fixed path the OS service executes.
	LauncherPath string
	// LauncherName is the launcher's file name inside launchers/<version>/ and
	// launchers/previous/.
	LauncherName string
}

// DefaultPaths returns the fixed production paths for the running OS. They
// match cmd/steward/service (install) and cmd/cfgms-steward-launcher
// (defaultRoot); the controller never supplies a path.
func DefaultPaths() Paths {
	if runtime.GOOS == "windows" {
		return Paths{
			Root:         `C:\Program Files\CFGMS`,
			LauncherPath: `C:\Program Files\CFGMS\cfgms-steward-launcher.exe`,
			LauncherName: "cfgms-steward-launcher.exe",
		}
	}
	return Paths{
		Root:         "/opt/cfgms",
		LauncherPath: "/usr/local/bin/cfgms-launcher",
		LauncherName: "cfgms-steward-launcher",
	}
}

// ErrInvalidVersion is returned for a version that cannot name a directory.
var ErrInvalidVersion = errors.New("launcherupdate: invalid launcher version")

// Dir is <Root>/launchers.
func (p Paths) Dir() string { return filepath.Join(p.Root, "launchers") }

// LogDir holds the launcher's log until the steward has sent it. It lies in the
// install root, which only an administrator can write, and not in the log
// directory: the launcher runs before the steward has checked its data directory.
func (p Paths) LogDir() string { return filepath.Join(p.Root, "launcher-log") }

// VersionDir is <Root>/launchers/<version>. The version must be a semantic
// version (pkg/version.IsSemantic, a leading v allowed) and must not contain a
// path separator or "..". That rules out every fixed name under launchers/
// (previous, aside, the marker files) and names with spaces, trailing dots or
// control characters.
func (p Paths) VersionDir(v string) (string, error) {
	if !version.IsSemantic(v) || strings.Contains(v, "..") || strings.ContainsAny(v, `/\`) {
		return "", fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	return filepath.Join(p.Dir(), v), nil
}

// StagedPath is <Root>/launchers/<version>/<LauncherName>.
func (p Paths) StagedPath(version string) (string, error) {
	dir, err := p.VersionDir(version)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, p.LauncherName), nil
}

// PreviousPath is <Root>/launchers/previous/<LauncherName>.
func (p Paths) PreviousPath() string {
	return filepath.Join(p.Dir(), "previous", p.LauncherName)
}

// PendingPath is <Root>/launchers/pending.json.
func (p Paths) PendingPath() string { return filepath.Join(p.Dir(), "pending.json") }

// CommitPath is <Root>/launchers/commit.json.
func (p Paths) CommitPath() string { return filepath.Join(p.Dir(), "commit.json") }

// ResultPath is <Root>/launchers/result.json.
func (p Paths) ResultPath() string { return filepath.Join(p.Dir(), "result.json") }

// GuardLockPath is <Root>/launchers/guard.lock.
func (p Paths) GuardLockPath() string { return filepath.Join(p.Dir(), "guard.lock") }

// IncomingPath is the temporary file next to the fixed path that a launcher
// is copied to before it is renamed into place, so the final rename stays on
// one volume.
func (p Paths) IncomingPath() string {
	return filepath.Join(filepath.Dir(p.LauncherPath), "."+filepath.Base(p.LauncherPath)+".incoming")
}

// IncomingTempPrefix is the name prefix of the temp files in the fixed path's
// directory that become IncomingPath; a purge removes leftovers by it.
func (p Paths) IncomingTempPrefix() string { return tempPrefix(p.IncomingPath()) }

// AsideDir is <Root>/launchers/aside. On Windows a running launcher is
// renamed into it before the new one is renamed into the fixed path.
func (p Paths) AsideDir() string { return filepath.Join(p.Dir(), "aside") }
