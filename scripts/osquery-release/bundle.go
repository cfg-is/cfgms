// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

const (
	// maxArchiveBytes bounds a release file; the largest pinned one has 30 MB.
	maxArchiveBytes int64 = 128 << 20
	// downloadTimeout bounds the download of one release file.
	downloadTimeout = 15 * time.Minute

	defaultManifest = "features/modules/extended/osquery/module.yaml"
)

// builder turns pinned release files into one signed bundle root.
type builder struct {
	pins map[string]osquery.ReleasePin
	// flags returns the flags the module passes to osquery on a GOOS value.
	flags   func(goos string) []string
	baseURL string
	client  *http.Client
	stdin   io.Reader
	stdout  io.Writer
}

type bundleOptions struct {
	cache, out, manifest string
	platforms            []string
	seedStdin            bool
}

func runBundle(args []string, stdout io.Writer) error {
	b := builder{
		pins:    osquery.ReleasePins(),
		flags:   osquery.FlagNames,
		baseURL: osquery.ReleaseBaseURL,
		client:  &http.Client{Timeout: downloadTimeout, CheckRedirect: httpsRedirectsOnly},
		stdin:   os.Stdin,
		stdout:  stdout,
	}
	opts, err := b.parse(args)
	if err != nil {
		return err
	}
	return b.build(opts)
}

func (b builder) parse(args []string) (bundleOptions, error) {
	var opts bundleOptions
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.StringVar(&opts.cache, "cache", "", "folder for the downloaded release files")
	fs.StringVar(&opts.out, "out", "", "installation root to create (must not exist)")
	fs.StringVar(&opts.manifest, "manifest", defaultManifest, "path to the module.yaml of the osquery module")
	fs.BoolVar(&opts.seedStdin, "seed-stdin", false, "read the publisher seed from stdin instead of "+bundle.PublisherSeedEnv)
	fs.Func("platform", "platform to include as <os>-<arch> (repeatable, default: all)", func(p string) error {
		if _, ok := b.pins[p]; !ok {
			return errors.New("the release has no pin for it")
		}
		opts.platforms = append(opts.platforms, p)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() != 0 || opts.cache == "" || opts.out == "" {
		return opts, errors.New("bundle needs --cache and --out and takes no other arguments")
	}
	if len(opts.platforms) == 0 {
		opts.platforms = slices.Collect(maps.Keys(b.pins))
	}
	slices.Sort(opts.platforms)
	opts.platforms = slices.Compact(opts.platforms)
	return opts, nil
}

// build checks the inputs that need no download first.
func (b builder) build(opts bundleOptions) error {
	if _, err := os.Lstat(opts.out); err == nil {
		return fmt.Errorf("%w: %s", bundle.ErrRootExists, opts.out)
	}
	key, err := bundle.LoadPublisherKey(opts.seedStdin, b.stdin)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(opts.cache, 0o700); err != nil {
		return err
	}
	work, err := os.MkdirTemp(opts.cache, "work-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()

	binaries := make(map[string]bundle.PlatformBinary, len(opts.platforms))
	for _, platform := range opts.platforms {
		content, err := b.verifiedBinary(platform, opts.cache)
		if err != nil {
			return fmt.Errorf("%s: %w", platform, err)
		}
		name := binaryName(platform)
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			return err
		}
		binaries[platform] = bundle.PlatformBinary{FileName: name, SourcePath: path}
	}
	return b.sign(opts, binaries, key)
}

// binaryName is the file name of a platform's binary. It carries the platform,
// because one root holds all platforms and no two files may have the same name.
func binaryName(platform string) string {
	name := "cfgms-module-osquery-" + platform
	if strings.HasPrefix(platform, "windows-") {
		name += ".exe"
	}
	return name
}

func (b builder) sign(opts bundleOptions, binaries map[string]bundle.PlatformBinary, key ed25519.PrivateKey) error {
	built, err := bundle.Assemble(bundle.AssembleSpec{ManifestPath: opts.manifest, Binaries: binaries})
	if err != nil {
		return err
	}
	// The signature covers these digests, so they are what must match the pins.
	for platform, digest := range built.BinaryDigests {
		if digest != b.pins[platform].BinarySHA256 {
			return fmt.Errorf("%s: the assembled binary is not the pinned one", platform)
		}
	}
	if err := bundle.Sign(built, key); err != nil {
		return err
	}
	if err := bundle.WriteInstalled(built, opts.out, bundle.WriteOptions{}); err != nil {
		return err
	}
	// Prove the output with the strict reader before reporting success.
	if _, err := bundle.ReadInstalledPayload(opts.out, bundle.ReadOptions{}); err != nil {
		return fmt.Errorf("built bundle fails its own verification: %w", err)
	}
	for _, platform := range opts.platforms {
		if _, err := fmt.Fprintf(b.stdout, "binary: %s %s\n", platform, built.BinaryDigests[platform]); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(b.stdout, "publisher: %s\nmodule: %s@%s\ncontent hash: %s\npublic key fingerprint: %s\nwrote: %s\n",
		built.Manifest.Publisher, built.Manifest.Name, built.Manifest.Version, built.ContentHash,
		bundle.PublisherFingerprint(key.Public().(ed25519.PublicKey)), opts.out)
	return err
}

// verifiedBinary returns the osquery binary for platform. The archive is not
// opened before its hash matches.
func (b builder) verifiedBinary(platform, cache string) ([]byte, error) {
	pin := b.pins[platform]
	archive, err := b.archive(pin, cache)
	if err != nil {
		return nil, err
	}
	binary, err := extractMember(pin.Archive, archive, pin.Member)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pin.Archive, err)
	}
	if err := checkSHA256(binary, pin.BinarySHA256); err != nil {
		return nil, fmt.Errorf("binary in %s: %w", pin.Archive, err)
	}
	if err := checkFlags(binary, b.flags(goosOf(platform))); err != nil {
		return nil, fmt.Errorf("binary in %s: %w", pin.Archive, err)
	}
	return binary, nil
}

// goosOf returns the GOOS part of a platform.
func goosOf(platform string) string {
	goos, _, _ := strings.Cut(platform, "-")
	return goos
}

// checkFlags refuses a binary that does not hold the name of each flag. osquery registers
// a flag with its name as a C string, and ends with an error at a flag it does not know:
// a bundle with such a binary would answer no query.
func checkFlags(binary []byte, flags []string) error {
	var unknown []string
	for _, name := range flags {
		if !bytes.Contains(binary, []byte("\x00"+name+"\x00")) {
			unknown = append(unknown, "--"+name)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("the module passes flags this binary does not know: %s", strings.Join(unknown, ", "))
	}
	return nil
}

// archive returns the bytes of a release file from the cache, or downloads it
// into the cache. The returned bytes are the ones whose hash was checked.
func (b builder) archive(pin osquery.ReleasePin, cache string) ([]byte, error) {
	path := filepath.Join(cache, pin.Archive)
	f, err := os.Open(path) // #nosec G304 -- folder of the operator, file name from the pins
	if errors.Is(err, os.ErrNotExist) {
		return b.download(pin, path)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := readCapped(f, maxArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkSHA256(data, pin.ArchiveSHA256); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

func (b builder) download(pin osquery.ReleasePin, path string) ([]byte, error) {
	target, err := url.Parse(b.baseURL + pin.Archive)
	if err != nil {
		return nil, err
	}
	if target.Scheme != "https" {
		return nil, fmt.Errorf("%s: only https is allowed", target.Redacted())
	}
	if _, err := fmt.Fprintf(b.stdout, "downloading %s\n", target); err != nil {
		return nil, err
	}
	resp, err := b.client.Get(target.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: server answered %s", target, resp.Status)
	}
	data, err := readCapped(resp.Body, maxArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", target, err)
	}
	if err := checkSHA256(data, pin.ArchiveSHA256); err != nil {
		return nil, fmt.Errorf("%s: %w", target, err)
	}
	if err := writeWhole(path, data); err != nil {
		return nil, fmt.Errorf("cache %s: %w", pin.Archive, err)
	}
	return data, nil
}

// writeWhole writes a file under a temporary name and renames it, so that a run
// that breaks off never leaves a part of it at path.
func writeWhole(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// httpsRedirectsOnly refuses a redirect to plain http and a long chain.
func httpsRedirectsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("redirect to a URL that is not https")
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	return nil
}

// readCapped reads r to its end and fails when it has more than limit bytes.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

func checkSHA256(data []byte, want string) error {
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("SHA-256 is %s, the pin is %s", got, want)
	}
	return nil
}
