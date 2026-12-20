// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package testutil

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitclient "github.com/go-git/go-git/v5/plumbing/transport/client"
	gitfile "github.com/go-git/go-git/v5/plumbing/transport/file"
)

// localGitTransport serves "https://" remote URLs from on-disk repositories through
// go-git's file transport, which runs the real git upload-pack binary. A tenant's
// config_source_url must pass pkg/config's https-only source URL check, so a git
// config source has to be addressed by a real "https://" URL; this transport maps each
// such URL to a local repository without any network or TLS listener. The real
// upload-pack is used (not go-git's in-process server) because the controller's git
// config store makes shallow (depth 1) clones and pulls, which the in-process server
// does not support.
type localGitTransport struct {
	dirs map[string]string // https URL -> local repository directory
}

func (l localGitTransport) localEndpoint(ep *transport.Endpoint) (*transport.Endpoint, error) {
	dir, ok := l.dirs[ep.String()]
	if !ok {
		return nil, transport.ErrRepositoryNotFound
	}
	return transport.NewEndpoint(dir)
}

func (l localGitTransport) NewUploadPackSession(ep *transport.Endpoint, _ transport.AuthMethod) (transport.UploadPackSession, error) {
	local, err := l.localEndpoint(ep)
	if err != nil {
		return nil, err
	}
	return gitfile.DefaultClient.NewUploadPackSession(local, nil)
}

func (l localGitTransport) NewReceivePackSession(ep *transport.Endpoint, _ transport.AuthMethod) (transport.ReceivePackSession, error) {
	local, err := l.localEndpoint(ep)
	if err != nil {
		return nil, err
	}
	return gitfile.DefaultClient.NewReceivePackSession(local, nil)
}

// InstallLocalGitHTTPS replaces go-git's process-global "https" protocol handler with
// one that serves each URL in dirs from the local repository it maps to, for the
// duration of the test; t.Cleanup restores the previous handler. The protocol table is
// process-global, so a test calling it must not call t.Parallel().
func InstallLocalGitHTTPS(t testing.TB, dirs map[string]string) {
	t.Helper()
	original := gitclient.Protocols["https"]
	gitclient.InstallProtocol("https", localGitTransport{dirs: dirs})
	t.Cleanup(func() {
		gitclient.InstallProtocol("https", original)
	})
}

// NewLocalGitRepo creates an on-disk repository under t.TempDir() holding files
// (slash-separated path relative to the repository root -> content) in one commit, and
// returns its directory, to map to a URL with InstallLocalGitHTTPS.
func NewLocalGitRepo(t testing.TB, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	if err != nil {
		t.Fatalf("init repository: %v", err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		t.Fatalf("open worktree: %v", err)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("create directory for %s: %v", p, err)
		}
		if err := os.WriteFile(full, files[p], 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		if _, err := wt.Add(p); err != nil {
			t.Fatalf("stage %s: %v", p, err)
		}
	}
	if _, err := wt.Commit("initial", &gogit.CommitOptions{
		Author: &object.Signature{Name: "Test", Email: "test@example.com", When: time.Now()},
	}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return dir
}
