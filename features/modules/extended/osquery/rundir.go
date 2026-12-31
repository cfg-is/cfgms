// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// verifiedBinPath returns the path of the osquery binary of install after every check that
// must pass before a start, or an error and no path. It runs before each query,
// so a binary changed on disk is refused by the next one.
//
//  1. The bundle passes the trust gate and matches its content hash.
//  2. Only administrators can write the install tree.
//  3. The folder of the binary holds nothing the bundle does not list. On Windows
//     a program loads a library from its own folder first.
//  4. The binary has the SHA-256 compiled in for the release, in every trust mode:
//     in the default mode check 1 compares the files only with an unsigned file
//     beside them. The pin covers the binary and no other file. It comes last, so
//     the bytes it reads are already out of reach of other users.
func (r *Runner) verifiedBinPath(install Installation) (string, error) {
	if r.verifier == nil || install.Bundle == nil || install.Root == "" {
		return "", ErrNoVerifiedInstallation
	}
	binPath, err := r.verifier.VerifyBeforeExec(
		install.Bundle, install.Root, install.TrustMode, install.AdditionalPublishers)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	if err := checkTree(install.CheckTree, install.Root); err != nil {
		return "", err
	}
	if err := checkFolder(install.Bundle, install.Root, filepath.Dir(binPath)); err != nil {
		return "", err
	}
	if err := checkPin(binPath, r.pin); err != nil {
		return "", err
	}
	return binPath, nil
}

func checkTree(check func(string) error, root string) error {
	if check == nil {
		return fmt.Errorf("%w: no check of the folder rights is configured", ErrBinaryRefused)
	}
	if err := check(root); err != nil {
		return fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	return nil
}

// checkFolder refuses a folder that holds anything but files of the bundle.
func checkFolder(b *bundle.Bundle, root, folder string) error {
	listed := map[string]bool{}
	for _, name := range slices.Concat([]string{bundle.ManifestFileName, bundle.BundleSidecarFileName}, slices.Collect(maps.Values(b.Binaries))) {
		path, err := bundle.InstalledBinaryPath(root, name)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrBinaryRefused, err)
		}
		listed[path] = true
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	for _, entry := range entries {
		if path := filepath.Join(folder, entry.Name()); !listed[path] {
			return fmt.Errorf("%w: the bundle does not list %s", ErrBinaryRefused, path)
		}
	}
	return nil
}

// checkPin refuses a binary whose SHA-256 is not pin.
func checkPin(binPath, pin string) error {
	if pin == "" {
		return fmt.Errorf("%w: osquery %s has no pinned binary for this platform", ErrBinaryRefused, pinnedVersion)
	}
	f, err := os.Open(binPath) // #nosec G304 -- path returned by VerifyBeforeExec
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != pin {
		return fmt.Errorf("%w: it is not the pinned osquery %s", ErrBinaryRefused, pinnedVersion)
	}
	return nil
}

// runDir is the private folder of one run. Everything osquery and its OpenSSL
// would read from a well-known place of the host is pointed here instead.
type runDir struct{ path string }

func (d runDir) join(name string) string { return filepath.Join(d.path, name) }

func (d runDir) flagFile() string       { return d.join("osquery.flags") }
func (d runDir) configFile() string     { return d.join("osquery.conf") }
func (d runDir) extensionsFile() string { return d.join("extensions.load") }
func (d runDir) opensslConf() string    { return d.join("openssl.cnf") }
func (d runDir) opensslModules() string { return d.join("modules") }
func (d runDir) opensslEngines() string { return d.join("engines") }
func (d runDir) home() string           { return d.join("home") }
func (d runDir) temp() string           { return d.join("tmp") }
func (d runDir) logs() string           { return d.join("log") }

// checkWorkPlace refuses a work folder that is a link, or that lies in a folder
// where another user can put another one in its place.
func checkWorkPlace(install Installation) error {
	info, err := os.Lstat(install.WorkRoot)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%w: it is a link or no folder", ErrWorkFolder)
	}
	if err := checkTree(install.CheckParents, install.WorkRoot); err != nil {
		return fmt.Errorf("%w: a folder above it: %w", ErrWorkFolder, err)
	}
	return nil
}

// checkWorkRoot refuses a work folder in the wrong place (checkWorkPlace) and one
// that another user can write to: that user could swap the private folder of a run.
func checkWorkRoot(install Installation) error {
	if err := checkWorkPlace(install); err != nil {
		return err
	}
	if err := checkTree(install.CheckTree, install.WorkRoot); err != nil {
		return fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	return nil
}

// newRunDir creates the private folder of one run below the work folder. The check
// of the folder rights proves that no other user can write in it: a planted flag
// file would be code.
func newRunDir(install Installation) (runDir, error) {
	// The process runs in another folder, where a relative path means nothing.
	if !filepath.IsAbs(install.WorkRoot) {
		return runDir{}, fmt.Errorf("%w: it has no absolute path", ErrWorkFolder)
	}
	if err := os.MkdirAll(install.WorkRoot, 0o700); err != nil {
		return runDir{}, fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	if err := checkWorkRoot(install); err != nil {
		return runDir{}, err
	}
	path, err := makePrivateDir(install.WorkRoot)
	if err != nil {
		return runDir{}, fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	d := runDir{path: path}
	err = d.fill()
	if err == nil {
		err = checkTree(install.CheckTree, d.path)
	}
	if err != nil {
		return runDir{}, errors.Join(err, d.remove())
	}
	return d, nil
}

// runDirPrefix starts the name of every private folder.
const runDirPrefix = "run-"

// runDirName matches the names that makePrivateDir gives.
var runDirName = regexp.MustCompile("^" + runDirPrefix + "[0-9A-Z]+$")

// RemoveLeftRuns removes the private folders that runs of a dead steward left in
// the work folder of install. Nothing may run while it does. It does not use
// CheckTree: that one also refuses a file kind that osquery itself left there, and
// the folder would then block every later query. Instead the work folder is checked
// like a parent of the folders in it. Links are left alone.
func RemoveLeftRuns(install Installation) error {
	if _, err := os.Lstat(install.WorkRoot); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := checkWorkPlace(install); err != nil {
		return err
	}
	if err := checkTree(install.CheckParents, filepath.Join(install.WorkRoot, runDirPrefix)); err != nil {
		return fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	entries, err := os.ReadDir(install.WorkRoot)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrWorkFolder, err)
	}
	var errs []error
	for _, entry := range entries {
		// IsDir is false for a link and for a junction.
		if entry.IsDir() && runDirName.MatchString(entry.Name()) {
			errs = append(errs, runDir{path: filepath.Join(install.WorkRoot, entry.Name())}.remove())
		}
	}
	return errors.Join(errs...)
}

func (d runDir) fill() error {
	for _, dir := range []string{d.opensslModules(), d.opensslEngines(), d.home(), d.temp(), d.logs()} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("%w: %w", ErrWorkFolder, err)
		}
	}
	files := map[string]string{d.flagFile(): "", d.configFile(): "{}", d.extensionsFile(): "", d.opensslConf(): ""}
	for file, content := range files {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			return fmt.Errorf("%w: %w", ErrWorkFolder, err)
		}
	}
	return nil
}

// remove deletes the folder. It tries again for a short time, because on Windows
// a file can stay open for a moment after its process ended.
func (d runDir) remove() error {
	var err error
	for range 10 {
		if err = os.RemoveAll(d.path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%w: remove the private folder: %w", ErrWorkFolder, err)
}

// args returns the whole argument list for the osquery of a platform (a GOOS value).
// osquery ends with an error at a flag it does not know. Only the tables of the query are
// switched on. Sources of flags, configuration, extensions and state are all
// pointed at the private folder, so files of an osquery that is installed on the
// host have no effect.
func (d runDir) args(goos string, tables []string) []string {
	args := []string{
		"-S",
		"--json",
		"--flagfile=" + d.flagFile(),
		"--config_plugin=filesystem",
		"--config_path=" + d.configFile(),
		"--disable_extensions",
		"--extensions_autoload=" + d.extensionsFile(),
		"--extensions_socket=" + d.join("osquery.em"),
		"--disable_events",
		"--disable_carver",
		"--carver_disable_function",
		"--disable_distributed",
		"--disable_enrollment",
		"--disable_database",
		"--database_path=" + d.join("osquery.db"),
		"--ephemeral",
		"--disable_logging",
		"--logger_path=" + d.logs(),
		"--disable_watchdog",
		"--enable_tables=" + strings.Join(tables, ","),
	}
	if goos != "windows" { // osquery has no audit publisher and no such flag there
		args = append(args, "--disable_audit")
	}
	return args
}

// FlagNames returns the names of the long flags the Runner passes to osquery on a
// platform (a GOOS value).
func FlagNames(goos string) []string {
	var names []string
	for _, arg := range (runDir{}).args(goos, nil) {
		if name, long := strings.CutPrefix(arg, "--"); long {
			name, _, _ = strings.Cut(name, "=")
			names = append(names, name)
		}
	}
	return names
}

// env returns the whole environment. It is built from nothing: the environment
// of the steward can hold secrets and settings that load code.
func (d runDir) env() []string {
	return append([]string{
		"OPENSSL_CONF=" + d.opensslConf(),
		"OPENSSL_MODULES=" + d.opensslModules(),
		"OPENSSL_ENGINES=" + d.opensslEngines(),
	}, platformEnv(d)...)
}
