// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// The floor release's launcher: the launcher of the oldest steward release
// the controller still serves (`floor:` in test/compat/steward-support.yaml).
// It predates the launcher rollout: it never puts version.EnvLauncherVersion
// in its steward's environment and never writes a launcher commit marker. It
// does set CFGMS_STEWARD_LAUNCHER_MANAGED=1, and it reads the same
// <root>/state.json and <root>/versions/<version>/ layout and the same
// `run --root --startup-window --cert-store-dir` flags. The rollout tests that
// start from it (the FromFloorLauncher variants in rollout_e2e_<os>_test.go)
// show that a steward installed with that launcher runs the launcher an admin
// rolls out.

const (
	// floorLauncherEnv names a prebuilt floor launcher for the host. The Linux
	// and macOS CI jobs that run the real-mechanism tests as root set it: root
	// may not run git on the runner-owned checkout, so they build it as the
	// runner user with scripts/compat/build-tag-steward.sh.
	floorLauncherEnv = "CFGMS_FLOOR_LAUNCHER"
	// repoRoot is the repository's top directory, relative to this package.
	// git archive run from a subdirectory archives only that subdirectory, so
	// the git commands run there.
	repoRoot = "../../.."
	// supportManifest is test/compat/steward-support.yaml, relative to this
	// package.
	supportManifest = repoRoot + "/test/compat/steward-support.yaml"
)

// releaseTagRE is the characters a tag may have before it reaches a git ref
// or a linker flag: letters, digits, '.', '_' and '-', not leading '-' (the
// rule scripts/compat/build-tag-steward.sh applies).
var releaseTagRE = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

// floorBuild is the floor launcher built from its tag, once per test binary.
var floorBuild struct {
	once sync.Once
	path string
	out  []byte
	err  error
}

// floorLauncher returns the path of the floor release's launcher for the
// host: floorLauncherEnv when it is set, otherwise the launcher built from the
// floor tag in this repository (buildFloorLauncher). Without either it skips,
// or fails under CFGMS_REQUIRE_REAL_MECHANISM=1 (skipRealMechanism).
func floorLauncher(t *testing.T) string {
	t.Helper()
	if path := os.Getenv(floorLauncherEnv); path != "" {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s=%s is not a launcher program: %v", floorLauncherEnv, path, err)
		}
		return path
	}
	tag := floorTag(t)
	if err := gitHasTag(tag); err != nil {
		skipRealMechanism(t, fmt.Sprintf("skipping: no floor launcher: %s is not set and the floor tag %s is not in this repository "+
			"(git fetch --no-tags --depth=1 origin +refs/tags/%s:refs/tags/%s): %v", floorLauncherEnv, tag, tag, tag, err))
	}
	floorBuild.once.Do(func() { floorBuild.path, floorBuild.out, floorBuild.err = buildFloorLauncher(tag, testBinDir) })
	if floorBuild.err != nil {
		t.Fatalf("build the floor launcher %s: %v\n%s", tag, floorBuild.err, floorBuild.out)
	}
	return floorBuild.path
}

// floorTag reads the floor release tag from the support manifest and checks
// it has release-tag characters only. Only the floor key is read: the
// manifest as a whole is validated by its loader's own tests
// (test/e2e/compat, manifest_test.go).
func floorTag(t *testing.T) string {
	t.Helper()
	data := readFile(t, supportManifest)
	var m struct {
		Floor string `yaml:"floor"`
	}
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("parse %s: %v", supportManifest, err)
	}
	if !releaseTagRE.MatchString(m.Floor) {
		t.Fatalf("floor tag %q in %s has a character a release tag may not hold", m.Floor, supportManifest)
	}
	return m.Floor
}

// gitHasTag reports, as an error, why refs/tags/<tag> is not a commit in the
// repository this package is in.
func gitHasTag(tag string) error {
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	// #nosec G204 -- the git tool; tag has release-tag characters only (floorTag).
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--verify", "--quiet", "refs/tags/"+tag+"^{commit}")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git rev-parse refs/tags/%s: %w: %s", tag, err, bytes.TrimSpace(out))
	}
	return nil
}

// buildFloorLauncher extracts the tree of tag (git archive, read with
// archive/tar so no shell or tar program is needed) into a directory under
// dir and builds its cmd/cfgms-steward-launcher there, stamped with tag, as
// dir/floor-<tag>/cfgms-steward-launcher (.exe on Windows). It returns the
// program's path and the build output. The source tree is removed after.
func buildFloorLauncher(tag, dir string) (string, []byte, error) {
	src, err := os.MkdirTemp(dir, "floor-src-")
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = os.RemoveAll(src) }()
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	if err := extractTag(ctx, tag, src); err != nil {
		return "", nil, err
	}
	outDir := filepath.Join(dir, "floor-"+tag)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", nil, err
	}
	out := filepath.Join(outDir, "cfgms-steward-launcher")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	// No -trimpath (which the release recipe uses): without it the build reuses
	// the standard library packages the other helper builds compiled.
	// #nosec G204 -- the go tool with fixed arguments; tag has release-tag characters only (floorTag).
	//buildinputs:not-needed -- it builds the floor tag's own tree, which the tag name fixes; the test reads the manifest that names the tag itself, so the test cache keys on it
	cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", out,
		"-ldflags", "-X github.com/cfgis/cfgms/pkg/version.Version="+tag, "./cmd/cfgms-steward-launcher")
	cmd.Dir = src
	// The extracted tree is its own module; no go.work outside it applies.
	cmd.Env = append(os.Environ(), "GOWORK=off")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("%w (bound %s): %w", ctx.Err(), buildTimeout, err)
	}
	if err != nil {
		return "", output, fmt.Errorf("go build ./cmd/cfgms-steward-launcher at %s: %w", tag, err)
	}
	return out, output, nil
}

// extractTag writes the tree of refs/tags/<tag> into dir.
func extractTag(ctx context.Context, tag, dir string) error {
	// #nosec G204 -- the git tool; tag has release-tag characters only (floorTag).
	// core.autocrlf=false: the tree as committed, whatever the runner's git
	// configuration converts on checkout.
	cmd := exec.CommandContext(ctx, "git", "-c", "core.autocrlf=false", "archive", "--format=tar", "refs/tags/"+tag)
	cmd.Dir = repoRoot
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("git archive %s: %w", tag, err)
	}
	extractErr := extractTar(stdout, dir)
	if extractErr != nil {
		// Unblock git if it is still writing, then reap it.
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()
	if extractErr != nil {
		return fmt.Errorf("extract %s: %w", tag, extractErr)
	}
	if waitErr != nil {
		return fmt.Errorf("git archive %s: %w: %s", tag, waitErr, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}

// extractTar writes the directories and regular files of the tar stream r
// into dir. Every name must be local to dir. The pax global header git
// archive starts with (the commit ID) is skipped, and so are symbolic links:
// the launcher's build reads none, and Windows creates them only with a
// privilege.
func extractTar(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := filepath.FromSlash(hdr.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("archive entry %q is not local to the tree", hdr.Name)
		}
		target := filepath.Join(dir, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := writeTarFile(tr, target, hdr); err != nil {
				return err
			}
		}
	}
}

// writeTarFile writes the current entry of tr to target, executable when the
// entry is.
func writeTarFile(tr *tar.Reader, target string, hdr *tar.Header) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if hdr.Mode&0o111 != 0 {
		mode = 0o755
	}
	// #nosec G304 -- target is a local name (filepath.IsLocal) joined to the extraction directory.
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	// The entry's size bounds the copy; git archive of a tag is not untrusted input.
	if _, err := io.CopyN(f, tr, hdr.Size); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// TestFloorLauncherRuns: floorLauncher yields the floor release's launcher
// for the host, built from the floor tag when floorLauncherEnv is not set,
// and it runs: its usage names the run subcommand the rollout tests' services
// pass. It needs no root, so the unit legs exercise the in-test build where
// the tag is fetched; without the tag it skips (or fails under
// CFGMS_REQUIRE_REAL_MECHANISM=1).
func TestFloorLauncherRuns(t *testing.T) {
	path := floorLauncher(t)
	// #nosec G204 -- the floor launcher program floorLauncher returned.
	help, _ := exec.Command(path, "--help").CombinedOutput()
	if !bytes.Contains(help, []byte("run|swap|rollback|status")) {
		t.Fatalf("%s --help = %q; want the launcher's usage", path, help)
	}
}

// TestExtractTarRejectsNonLocalNames: an archive entry that would land outside
// the extraction directory fails the extraction and writes nothing there.
func TestExtractTarRejectsNonLocalNames(t *testing.T) {
	for _, name := range []string{"../escape.txt", "a/../../escape.txt", "/abs.txt"} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		parent := t.TempDir()
		dir := filepath.Join(parent, "tree")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := extractTar(&buf, dir); err == nil {
			t.Errorf("entry %q: extracted, want an error", name)
		}
		if !fileGone(filepath.Join(parent, "escape.txt")) {
			t.Errorf("entry %q: a file was written outside the tree", name)
		}
	}
}
