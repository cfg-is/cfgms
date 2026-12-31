// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

const (
	debMember = "./opt/osquery/bin/osqueryd"
	macMember = "osqueryd"
	zipName   = "osquery.windows/Program Files/osquery/osqueryd/osqueryd.exe"

	// The binaries hold the flags of testFlags, as osquery holds the names of its flags.
	linuxBinary   = "linux binary\x00json\x00disable_audit\x00"
	macBinary     = "universal binary\x00disable_audit\x00json\x00"
	windowsBinary = "windows binary\x00json\x00"
)

func testFlags(goos string) []string {
	if goos == "windows" {
		return []string{"json"}
	}
	return []string{"json", "disable_audit"}
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type member struct {
	name, content string
	typeflag      byte
}

func tarGz(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: m.typeflag, Mode: 0o755}
		if m.typeflag == tar.TypeSymlink {
			h.Linkname = m.content
			require.NoError(t, w.WriteHeader(h))
			continue
		}
		h.Typeflag, h.Size = tar.TypeReg, int64(len(m.content))
		require.NoError(t, w.WriteHeader(h))
		_, err := w.Write([]byte(m.content))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// deb builds an ar archive the way a .deb is built. The first member has an odd
// size, so the padding between members is covered too.
func deb(data []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(arMagic)
	for _, m := range []member{{name: "debian-binary", content: "2.0"}, {name: debDataMember, content: string(data)}} {
		fmt.Fprintf(&buf, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, 0, 0, 0, "100644", len(m.content))
		buf.WriteString(m.content)
		if len(m.content)%2 == 1 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func zipArchive(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, m := range members {
		f, err := w.Create(m.name)
		require.NoError(t, err)
		_, err = f.Write([]byte(m.content))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// release is a small release: real archives, their pins and an HTTPS server.
type release struct {
	files map[string][]byte
	builder
	requests int
	out      *bytes.Buffer
}

func newRelease(t *testing.T) *release {
	t.Helper()
	linux := deb(tarGz(t,
		member{name: "./usr/bin/osqueryd", content: "/opt/osquery/bin/osqueryd", typeflag: tar.TypeSymlink},
		member{name: "../../escape", content: "never written"},
		member{name: debMember, content: linuxBinary}))
	mac := tarGz(t, member{name: macMember, content: macBinary})
	win := zipArchive(t, member{name: "../escape.exe", content: "never written"}, member{name: zipName, content: windowsBinary})

	r := &release{
		files: map[string][]byte{"osquery.deb": linux, "osqueryd.tar.gz": mac, "osquery.zip": win},
		out:   &bytes.Buffer{},
	}
	macPin := osquery.ReleasePin{Archive: "osqueryd.tar.gz", ArchiveSHA256: hexSHA256(mac), Member: macMember, BinarySHA256: hexSHA256([]byte(macBinary))}
	server := httptest.NewTLSServer(http.HandlerFunc(r.serve))
	t.Cleanup(server.Close)
	client := server.Client()
	client.CheckRedirect = httpsRedirectsOnly
	r.builder = builder{
		pins: map[string]osquery.ReleasePin{
			"linux-amd64":   {Archive: "osquery.deb", ArchiveSHA256: hexSHA256(linux), Member: debMember, BinarySHA256: hexSHA256([]byte(linuxBinary))},
			"darwin-amd64":  macPin,
			"darwin-arm64":  macPin,
			"windows-amd64": {Archive: "osquery.zip", ArchiveSHA256: hexSHA256(win), Member: zipName, BinarySHA256: hexSHA256([]byte(windowsBinary))},
		},
		flags:   testFlags,
		baseURL: server.URL + "/",
		client:  client,
		stdin:   strings.NewReader(randomSeed(t)),
		stdout:  r.out,
	}
	return r
}

func (r *release) serve(w http.ResponseWriter, req *http.Request) {
	r.requests++
	data, ok := r.files[strings.TrimPrefix(req.URL.Path, "/")]
	if !ok {
		http.NotFound(w, req)
		return
	}
	_, _ = w.Write(data)
}

func randomSeed(t *testing.T) string {
	t.Helper()
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(seed)
}

func (r *release) options(t *testing.T, platforms ...string) bundleOptions {
	t.Helper()
	dir := t.TempDir()
	args := []string{
		"--cache", filepath.Join(dir, "cache"), "--out", filepath.Join(dir, "root"),
		"--manifest", filepath.Join("..", "..", defaultManifest), "--seed-stdin",
	}
	for _, p := range platforms {
		args = append(args, "--platform", p)
	}
	opts, err := r.parse(args)
	require.NoError(t, err)
	return opts
}

func TestBundle_AllPlatforms(t *testing.T) {
	r := newRelease(t)
	opts := r.options(t)
	require.NoError(t, r.build(opts))

	b, err := bundle.ReadInstalledPayload(opts.out, bundle.ReadOptions{})
	require.NoError(t, err)
	assert.Equal(t, "osquery", b.Manifest.Name)
	assert.Equal(t, map[string]string{
		"linux-amd64":   "cfgms-module-osquery-linux-amd64",
		"darwin-amd64":  "cfgms-module-osquery-darwin-amd64",
		"darwin-arm64":  "cfgms-module-osquery-darwin-arm64",
		"windows-amd64": "cfgms-module-osquery-windows-amd64.exe",
	}, b.Binaries)
	assert.Equal(t, linuxBinary, string(b.BinaryContent["linux-amd64"]))
	assert.Equal(t, windowsBinary, string(b.BinaryContent["windows-amd64"]))
	require.Len(t, b.Signatures, 1)
	assert.Equal(t, "cfgms", b.Signatures[0].Publisher)
	assert.Contains(t, r.out.String(), "content hash: "+b.ContentHash)

	// One download per file, and only the checked files stay in the cache.
	assert.Equal(t, 3, r.requests)
	left, err := os.ReadDir(opts.cache)
	require.NoError(t, err)
	var names []string
	for _, entry := range left {
		names = append(names, entry.Name())
	}
	assert.ElementsMatch(t, []string{"osquery.deb", "osquery.zip", "osqueryd.tar.gz"}, names)
}

func TestBundle_UsesTheCacheAndOnePlatform(t *testing.T) {
	r := newRelease(t)
	opts := r.options(t, "linux-amd64")
	require.NoError(t, os.MkdirAll(opts.cache, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(opts.cache, "osquery.deb"), r.files["osquery.deb"], 0o600))
	require.NoError(t, r.build(opts))
	assert.Zero(t, r.requests)
	b, err := bundle.ReadInstalledPayload(opts.out, bundle.ReadOptions{})
	require.NoError(t, err)
	assert.Len(t, b.Binaries, 1)
}

func TestBundle_Refusals(t *testing.T) {
	change := func(r *release, f func(*osquery.ReleasePin)) {
		pin := r.pins["linux-amd64"]
		f(&pin)
		r.pins["linux-amd64"] = pin
	}
	tests := map[string]struct {
		prepare func(t *testing.T, r *release, opts bundleOptions)
		want    string
	}{
		"download is not the pinned file": {func(_ *testing.T, r *release, _ bundleOptions) {
			r.files["osquery.deb"] = []byte("not even an archive")
		}, "the pin is"},
		"cached file is not the pinned file": {func(t *testing.T, _ *release, opts bundleOptions) {
			require.NoError(t, os.MkdirAll(opts.cache, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(opts.cache, "osquery.deb"), []byte("swapped"), 0o600))
		}, "the pin is"},
		"binary is not the pinned one": {func(_ *testing.T, r *release, _ bundleOptions) {
			change(r, func(p *osquery.ReleasePin) { p.BinarySHA256 = hexSHA256([]byte("other")) })
		}, "binary in osquery.deb"},
		"binary does not know a flag": {func(_ *testing.T, r *release, _ bundleOptions) {
			r.flags = func(goos string) []string { return []string{"json", "audit", "only_" + goos} }
		}, "does not know: --audit, --only_linux"},
		"member is missing": {func(_ *testing.T, r *release, _ bundleOptions) {
			change(r, func(p *osquery.ReleasePin) { p.Member = "./opt/other" })
		}, errNoMember.Error()},
		"member is a link": {func(_ *testing.T, r *release, _ bundleOptions) {
			change(r, func(p *osquery.ReleasePin) { p.Member = "./usr/bin/osqueryd" })
		}, "not a regular file"},
		"file is missing on the server": {func(_ *testing.T, r *release, _ bundleOptions) {
			delete(r.files, "osquery.deb")
		}, "404"},
		"plain http": {func(_ *testing.T, r *release, _ bundleOptions) {
			r.baseURL = strings.Replace(r.baseURL, "https:", "http:", 1)
		}, "only https"},
		"out exists": {func(t *testing.T, _ *release, opts bundleOptions) {
			require.NoError(t, os.MkdirAll(opts.out, 0o700))
		}, bundle.ErrRootExists.Error()},
		"development seed": {func(_ *testing.T, r *release, _ bundleOptions) {
			r.stdin = strings.NewReader(base64.StdEncoding.EncodeToString(make([]byte, 32)))
		}, bundle.ErrSeedDevKey.Error()},
		"no seed": {func(_ *testing.T, r *release, _ bundleOptions) {
			r.stdin = strings.NewReader("")
		}, bundle.ErrSeedAbsent.Error()},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := newRelease(t)
			opts := r.options(t, "linux-amd64")
			tt.prepare(t, r, opts)
			err := r.build(opts)
			require.ErrorContains(t, err, tt.want)
			if name != "out exists" {
				assert.NoDirExists(t, opts.out)
			}
			work, globErr := filepath.Glob(filepath.Join(opts.cache, "work-*"))
			require.NoError(t, globErr)
			assert.Empty(t, work)
		})
	}
}

// The real command looks for the flags that the Runner passes.
func TestCheckFlags_OfTheRunner(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		flags := osquery.FlagNames(goos)
		require.NotEmpty(t, flags)
		binary := "\x00" + strings.Join(flags, "\x00") + "\x00"
		assert.NoError(t, checkFlags([]byte(binary), flags))
		assert.ErrorContains(t, checkFlags([]byte(strings.Replace(binary, "\x00ephemeral\x00", "\x00", 1)), flags), "--ephemeral")
	}
}

func TestBundle_RefusesRedirectToHTTP(t *testing.T) {
	r := newRelease(t)
	plain := httptest.NewServer(http.HandlerFunc(r.serve))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/osquery.deb", http.StatusFound))
	defer secure.Close()
	r.client = secure.Client()
	r.client.CheckRedirect = httpsRedirectsOnly
	r.baseURL = secure.URL + "/"
	require.ErrorContains(t, r.build(r.options(t, "linux-amd64")), "not https")
	assert.Zero(t, r.requests)
}

func TestParse_Refusals(t *testing.T) {
	r := newRelease(t)
	for name, args := range map[string][]string{
		"no cache":         {"--out", "x"},
		"no out":           {"--cache", "x"},
		"extra argument":   {"--cache", "x", "--out", "y", "z"},
		"unknown platform": {"--cache", "x", "--out", "y", "--platform", "windows-arm64"},
	} {
		_, err := r.parse(args)
		assert.Error(t, err, name)
	}
}

func TestReadCapped(t *testing.T) {
	data, err := readCapped(strings.NewReader("12345"), 5)
	require.NoError(t, err)
	assert.Equal(t, "12345", string(data))
	_, err = readCapped(strings.NewReader("123456"), 5)
	require.ErrorContains(t, err, "larger than 5 bytes")
}

func TestExtractMember_DamagedArchives(t *testing.T) {
	good := deb(tarGz(t, member{name: debMember, content: "x"}))
	hugeSize := bytes.Replace(bytes.Clone(good), []byte(fmt.Sprintf("%-10d", 3)), []byte("9999999999"), 1)
	negative := bytes.Replace(bytes.Clone(good), []byte(fmt.Sprintf("%-10d", 3)), []byte("-60       "), 1)
	for name, tt := range map[string]struct {
		archive string
		data    []byte
	}{
		"no magic":        {"a.deb", []byte("hello")},
		"empty ar":        {"a.deb", []byte(arMagic)},
		"size too big":    {"a.deb", hugeSize},
		"negative size":   {"a.deb", negative},
		"cut":             {"a.deb", good[:len(good)-20]},
		"not gzip":        {"a.tar.gz", []byte("hello")},
		"not zip":         {"a.zip", []byte("hello")},
		"unknown archive": {"a.rpm", good},
	} {
		_, err := extractMember(tt.archive, tt.data, debMember)
		assert.Error(t, err, name)
	}
}

func TestRun_UnknownSubcommand(t *testing.T) {
	require.ErrorContains(t, run(nil, &bytes.Buffer{}), "bundle")
	require.ErrorContains(t, run([]string{"nope"}, &bytes.Buffer{}), "unknown subcommand")
}
