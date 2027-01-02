// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

func TestRun_ReturnsRows(t *testing.T) {
	r := standinRunner(t)
	res, err := r.Run(context.Background(), standinQuery("rows3"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Partial || res.PartialReason != "" || len(res.Rows) != 3 || res.Rows[2]["n"] != "3" {
		t.Errorf("result = %+v, want the three rows, complete", res)
	}
	assertNothingLeft(t, r)

	res, err = r.Run(context.Background(), standinQuery("empty"))
	if err != nil || res.Partial || len(res.Rows) != 0 {
		t.Errorf("empty answer = %+v, %v; want no rows and no error", res, err)
	}
}

// TestRun_FixedArgumentsAndEnvironment compares everything the process gets with
// the full expected lists, with hostile variables in the parent.
func TestRun_FixedArgumentsAndEnvironment(t *testing.T) {
	r := standinRunner(t) // before HOME changes, which the go command needs
	for _, name := range []string{
		"OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "LD_PRELOAD_TEST", "DYLD_INSERT_LIBRARIES_TEST",
		"OSQUERY_WORKER", "OSQUERY_EXTENSIONS", "HOME", "CFGMS_TEST_PARENT_ONLY",
	} {
		t.Setenv(name, "/hostile")
	}
	q := checkedQuery("SELECT report FROM os_version", "os_version", "users")
	res, err := r.Run(context.Background(), q)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := res.Rows[0]
	if want := "SELECT report FROM os_version ;\n"; got["stdin"] != want {
		t.Errorf("stdin = %q, want %q", got["stdin"], want)
	}
	dir, err := filepath.EvalSymlinks(r.install.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := filepath.Rel(dir, resolveParent(got["cwd"])); err != nil || !strings.HasPrefix(rel, "run-") {
		t.Errorf("working folder = %q, want a private folder below %q", got["cwd"], dir)
	}

	// The process sees the work root as it was configured, not resolved.
	d := runDir{path: filepath.Join(r.install.WorkRoot, filepath.Base(got["cwd"]))}
	p := func(name string) string { return filepath.Join(d.path, name) }
	wantArgs := []string{
		"-S", "--json",
		"--flagfile=" + p("osquery.flags"),
		"--config_plugin=filesystem", "--config_path=" + p("osquery.conf"),
		"--disable_extensions",
		"--extensions_autoload=" + p("extensions.load"), "--extensions_socket=" + p("osquery.em"),
		"--disable_events", "--disable_carver", "--carver_disable_function",
		"--disable_distributed", "--disable_enrollment",
		"--disable_database", "--database_path=" + p("osquery.db"), "--ephemeral",
		"--disable_logging", "--logger_path=" + p("log"),
		"--disable_watchdog",
		"--enable_tables=os_version,users",
	}
	if goruntime.GOOS != "windows" {
		wantArgs = append(wantArgs, "--disable_audit")
	}
	if args := strings.Split(got["args"], "\n"); !slices.Equal(args, wantArgs) {
		t.Errorf("arguments = %q\nwant        %q", args, wantArgs)
	}
	assertEnvironment(t, strings.Split(got["env"], "\n"), p)
}

// resolveParent resolves links in the parent of path. path itself is gone.
func resolveParent(path string) string {
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return path
	}
	return filepath.Join(parent, filepath.Base(path))
}

func assertEnvironment(t *testing.T, got []string, p func(string) string) {
	t.Helper()
	want := []string{
		"OPENSSL_CONF=" + p("openssl.cnf"),
		"OPENSSL_MODULES=" + p("modules"),
		"OPENSSL_ENGINES=" + p("engines"),
	}
	if goruntime.GOOS != "windows" {
		want = append(want, "HOME="+p("home"), "TMPDIR="+p("tmp"))
	} else {
		want = append(want, "USERPROFILE="+p("home"), "TEMP="+p("tmp"), "TMP="+p("tmp"))
		// The values of these come from the system.
		system := func(kv string) bool {
			name, value, _ := strings.Cut(kv, "=")
			return slices.Contains([]string{"SystemRoot", "windir", "SystemDrive"}, name) && value != "/hostile"
		}
		got = slices.DeleteFunc(slices.Clone(got), system)
	}
	// macOS adds this one to every process that uses Core Foundation.
	got = slices.DeleteFunc(slices.Clone(got), func(kv string) bool { return strings.HasPrefix(kv, "__CF_USER_TEXT_ENCODING=") })
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("environment = %q\nwant          %q", got, want)
	}
}

func TestRun_LimitsStopTheProcess(t *testing.T) {
	tests := []struct {
		mode   string
		change func(*Limits)
		want   error
	}{
		{"loop", func(l *Limits) { l.Timeout = 500 * time.Millisecond }, ErrTimeLimit},
		{"sleep", func(l *Limits) { l.Timeout = 500 * time.Millisecond }, ErrTimeLimit},
		{"memory", func(l *Limits) { l.MemoryBytes = 128 << 20 }, ErrMemoryLimit},
		// It passes the limit by a little and then does nothing more.
		{"memorystop", func(l *Limits) { l.MemoryBytes = 256 << 20 }, ErrMemoryLimit},
		{"disk", func(l *Limits) { l.TempBytes = 16 << 20 }, ErrTempLimit},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			r := standinRunner(t)
			tt.change(&r.limits)
			res, err := r.Run(context.Background(), standinQuery(tt.mode))
			if !errors.Is(err, tt.want) {
				t.Errorf("Run = %v, %v; want %v", res, err, tt.want)
			}
			if res != nil {
				t.Errorf("a stopped query returned a result: %+v", res)
			}
			assertNothingLeft(t, r)
		})
	}
}

// A process can say in more than one way that it got no memory.
func TestIsOutOfMemory(t *testing.T) {
	for text, want := range map[string]bool{
		"terminate called after throwing an instance of 'std::bad_alloc'": true,
		"fatal error: runtime: out of memory":                             true,
		"fatal error: runtime: cannot allocate memory":                    true,
		"fork: Cannot allocate memory":                                    true,
		"Error: no such table: x":                                         false,
		"":                                                                false,
	} {
		if got := isOutOfMemory(text); got != want {
			t.Errorf("isOutOfMemory(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestRun_AnswerLimitsGivePartialResult(t *testing.T) {
	tests := []struct {
		name, mode string
		change     func(*Limits)
		rows       func(int) bool
		reason     string
	}{
		{"rows", "endless", func(l *Limits) { l.Rows = 10 }, func(n int) bool { return n == 10 }, "row limit"},
		{"bytes", "endless", func(l *Limits) { l.OutputBytes = 64 << 10 }, func(n int) bool { return n > 100 && n < 5000 }, "output limit"},
		{"one row over the byte limit", "onebigrow", func(*Limits) {}, func(n int) bool { return n == 0 }, "output limit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := standinRunner(t)
			tt.change(&r.limits)
			res, err := r.Run(context.Background(), standinQuery(tt.mode))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !res.Partial || !strings.Contains(res.PartialReason, tt.reason) || !tt.rows(len(res.Rows)) {
				t.Errorf("rows = %d, partial = %t, reason = %q", len(res.Rows), res.Partial, res.PartialReason)
			}
			assertNothingLeft(t, r)
		})
	}
}

// TestRun_ExactLimitIsComplete proves that an answer as long as the row limit is
// not called partial.
func TestRun_ExactLimitIsComplete(t *testing.T) {
	r := standinRunner(t)
	r.limits.Rows = 3
	res, err := r.Run(context.Background(), standinQuery("rows3"))
	if err != nil || res.Partial || len(res.Rows) != 3 {
		t.Errorf("result = %+v, %v; want three rows, complete", res, err)
	}
}

func TestRun_FailedQueryIsAnError(t *testing.T) {
	for _, mode := range []string{"fail", "badjson", "notstrings", "cut", "silent", "twoarrays"} {
		t.Run(mode, func(t *testing.T) {
			r := standinRunner(t)
			res, err := r.Run(context.Background(), standinQuery(mode))
			if !errors.Is(err, ErrOsqueryFailed) || res != nil {
				t.Errorf("Run = %+v, %v; want ErrOsqueryFailed and no result", res, err)
			}
			assertNothingLeft(t, r)
		})
	}
}

// TestRun_ErrorHoldsNoStderr covers the text osquery prints: it can repeat the
// query, so only its size may be in the error.
func TestRun_ErrorHoldsNoStderr(t *testing.T) {
	_, err := standinRunner(t).Run(context.Background(), standinQuery("fail"))
	if err == nil {
		t.Fatal("Run succeeded")
	}
	msg := err.Error()
	for _, text := range []string{"no such column", "FORGED", "yyy"} {
		if strings.Contains(msg, text) {
			t.Errorf("the error repeats stderr: %q", msg)
		}
	}
	if !strings.Contains(msg, "exit status 1") || !strings.Contains(msg, "bytes on stderr") || strings.Contains(msg, "(0 bytes") {
		t.Errorf("the error lacks the exit state or the size of stderr: %q", msg)
	}
}

// TestStopError_OutOfMemoryText covers the one use of the text of stderr.
func TestStopError_OutOfMemoryText(t *testing.T) {
	r := standinRunner(t)
	_, err := r.Run(context.Background(), standinQuery("nomemory"))
	if !errors.Is(err, ErrMemoryLimit) || strings.Contains(err.Error(), "out of memory") {
		t.Errorf("Run = %v, want ErrMemoryLimit without the text of stderr", err)
	}
}

// TestRun_DeadlineBoundsTheChecks has checks before the start that do not end.
func TestRun_DeadlineBoundsTheChecks(t *testing.T) {
	r := standinRunner(t)
	install, blocked := r.install, make(chan struct{})
	r.locate = func() (Installation, error) {
		<-blocked
		return install, nil
	}
	ctx, cancel := context.WithDeadlineCause(context.Background(), time.Now().Add(50*time.Millisecond), ErrTimeLimit)
	defer cancel()
	if _, err := r.Run(ctx, standinQuery("rows3")); !errors.Is(err, ErrTimeLimit) {
		t.Errorf("Run = %v, want ErrTimeLimit", err)
	}
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrBusy) {
		t.Errorf("Run during the old checks = %v, want ErrBusy", err)
	}
	close(blocked)
	runWhenFree(t, r)
	assertNothingLeft(t, r)
}

// runWhenFree runs a query as soon as the last run is over.
func runWhenFree(t *testing.T, r *Runner) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := r.Run(context.Background(), standinQuery("rows3"))
		if err == nil {
			return
		}
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("Run after the last run ended: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRunner_TimesFitTheDeadline proves that the process is stopped, and the wait
// for its end is over, before the time of the caller is.
func TestRunner_TimesFitTheDeadline(t *testing.T) {
	r := newRunner(nil, Installation{})
	near, cancelNear := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelNear()
	far, cancelFar := context.WithTimeout(context.Background(), time.Hour)
	defer cancelFar()

	end, _ := near.Deadline()
	if got := r.processDeadline(near); !got.Equal(end.Add(-killReserve)) {
		t.Errorf("the process may run until %v, the caller waits until %v", got, end)
	}
	if got := r.waitAfterKill(near); got > 3*time.Second {
		t.Errorf("wait after a kill = %v, but the caller has 3 s", got)
	}
	for _, ctx := range []context.Context{far, context.Background()} {
		if got := time.Until(r.processDeadline(ctx)); got > r.limits.Timeout || got < r.limits.Timeout-time.Second {
			t.Errorf("the process may run for %v, want %v", got, r.limits.Timeout)
		}
		if got := r.waitAfterKill(ctx); got != killWait {
			t.Errorf("wait after a kill = %v, want %v", got, killWait)
		}
	}
}

// TestRun_PanicIsAnError panics before the start and while the process exists.
func TestRun_PanicIsAnError(t *testing.T) {
	r := standinRunner(t)
	install, waitExit := r.install, r.waitExit
	r.locate = func() (Installation, error) { panic("SELECT secret") }
	_, err := r.Run(context.Background(), standinQuery("rows3"))
	if !errors.Is(err, ErrPanicked) || strings.Contains(err.Error(), "secret") {
		t.Errorf("Run = %v, want ErrPanicked without the value of the panic", err)
	}
	r.locate = func() (Installation, error) { return install, nil }

	r.waitExit = func(*processGuard) {
		var none []int
		_ = none[len(none)]
	}
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrPanicked) || !strings.Contains(err.Error(), "index out of range") {
		t.Errorf("Run = %v, want ErrPanicked with the runtime error", err)
	}
	assertNothingLeft(t, r)
	r.waitExit = waitExit
	if _, err := r.Run(context.Background(), standinQuery("rows3")); err != nil {
		t.Errorf("Run after a panic = %v, want an answer", err)
	}
}

func TestRun_CancelKillsTheProcess(t *testing.T) {
	r := standinRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, standinQuery("loop"))
		done <- err
	}()
	waitForQuery(t, r)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrTimeLimit) {
			t.Errorf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	assertNothingLeft(t, r)
}

// TestRun_CancelledBeforeTheStart has a work folder that is refused, so any step
// after the look at the context would give another error.
func TestRun_CancelledBeforeTheStart(t *testing.T) {
	r := standinRunner(t)
	r.install.WorkRoot = "relative"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Run(ctx, standinQuery("rows3")); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
}

func TestRun_SecondRunIsBusy(t *testing.T) {
	r := standinRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, standinQuery("sleep"))
		done <- err
	}()
	waitForQuery(t, r)
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrBusy) {
		t.Errorf("second Run = %v, want ErrBusy", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("first Run = %v, want context.Canceled", err)
	}
	if _, err := r.Run(context.Background(), standinQuery("rows3")); err != nil {
		t.Errorf("Run after the first one ended: %v", err)
	}
}

// waitForQuery returns once the stand-in of a run has its query. The process is
// watched by then. It needs a mode that calls reportQuery.
func waitForQuery(t *testing.T, r *Runner) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(r.install.WorkRoot, "query.received")); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no process received its query")
}

func TestRun_RefusesBadInstallation(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, r *Runner)
		want   error
	}{
		{"no bundle", func(_ *testing.T, r *Runner) { r.install.Bundle = nil }, ErrNoVerifiedInstallation},
		{"no tree check", func(_ *testing.T, r *Runner) { r.install.CheckTree = nil }, ErrBinaryRefused},
		{"unprotected tree", unprotectTree, ErrBinaryRefused},
		{"swapped binary", swapBinary, ErrBinaryRefused},
		{"file beside the binary", plantLibrary, ErrBinaryRefused},
		{"folder beside the binary", plantFolder, ErrBinaryRefused},
		{"not the pinned binary", func(_ *testing.T, r *Runner) { r.pin = hostPin() }, ErrBinaryRefused},
		{"no pin for the platform", func(_ *testing.T, r *Runner) { r.pin = "" }, ErrBinaryRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := standinRunner(t)
			tt.change(t, r)
			res, err := r.Run(context.Background(), standinQuery("rows3"))
			if !errors.Is(err, tt.want) || res != nil {
				t.Errorf("Run = %+v, %v; want %v", res, err, tt.want)
			}
			if (&osqueryModule{runner: r}).IsActiveAndHealthy() {
				t.Error("IsActiveAndHealthy = true for an installation that Run refuses")
			}
			assertNothingLeft(t, r)
		})
	}
}

func unprotectTree(t *testing.T, r *Runner) {
	if goruntime.GOOS == "windows" {
		t.Skip("a folder mode sets no rights on Windows; the check has its own tests")
	}
	if err := os.Chmod(filepath.Join(r.install.Root, "binaries"), 0o777); err != nil { // #nosec G302 -- the defect under test
		t.Fatal(err)
	}
}

// plantLibrary adds a library that Windows would load into the process. Every
// listed file stays as it is.
func plantLibrary(t *testing.T, r *Runner) {
	if err := os.WriteFile(filepath.Join(r.install.Root, "binaries", "VERSION.dll"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func plantFolder(t *testing.T, r *Runner) {
	if err := os.Mkdir(filepath.Join(r.install.Root, "binaries", binaryFileName()+".local"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func swapBinary(t *testing.T, r *Runner) {
	path := filepath.Join(r.install.Root, "binaries", binaryFileName())
	if err := os.WriteFile(path, append(slices.Clone(standinBinary(t)), 0), 0o700); err != nil { // #nosec G306 -- must stay executable
		t.Fatal(err)
	}
}

// TestRun_PinHoldsWhenTheBundleIsResigned covers the modes that do not check a
// signature: a swapped binary with a matching local sidecar passes the bundle
// check and must still be refused.
func TestRun_PinHoldsWhenTheBundleIsResigned(t *testing.T) {
	r := standinRunner(t)
	swapBinary(t, r)
	manifest, err := os.ReadFile(filepath.Join(r.install.Root, bundle.ManifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	swapped := append(slices.Clone(standinBinary(t)), 0)
	r.install.Bundle.ContentHash, err = bundle.ComputeContentHash(map[string][]byte{platformKey(): swapped}, manifest)
	if err != nil {
		t.Fatal(err)
	}
	r.install.TrustMode = stewardtypes.ModuleTrustModeController
	_, err = r.Run(context.Background(), standinQuery("rows3"))
	if !errors.Is(err, ErrBinaryRefused) || !strings.Contains(err.Error(), "not the pinned osquery") {
		t.Errorf("controller mode: Run = %v, want a refusal by the pin", err)
	}
	// A release build refuses the bypass mode itself, a development build gets to
	// the pin.
	r.install.TrustMode = stewardtypes.ModuleTrustModeBypass
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrBinaryRefused) {
		t.Errorf("bypass mode: Run = %v, want ErrBinaryRefused", err)
	}
}

func TestRun_RefusesBadWorkFolder(t *testing.T) {
	r := standinRunner(t)
	for _, root := range []string{"", "relative"} {
		r.install.WorkRoot = root
		if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrWorkFolder) {
			t.Errorf("Run with the work folder %q = %v, want ErrWorkFolder", root, err)
		}
	}

	r = standinRunner(t)
	r.install.CheckParents = nil
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrWorkFolder) {
		t.Errorf("Run without a check of the parents = %v, want ErrWorkFolder", err)
	}

	// The check passes for the two given folders and fails for the private one.
	r = standinRunner(t)
	root, workRoot := r.install.Root, r.install.WorkRoot
	r.install.CheckTree = func(path string) error {
		if path == root || path == workRoot {
			return install.CheckProtectedTree(path)
		}
		return install.ErrTreeNotProtected
	}
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, install.ErrTreeNotProtected) {
		t.Errorf("Run = %v, want ErrTreeNotProtected", err)
	}
	assertNothingLeft(t, r)
}

// TestRun_RefusesWorkFolderOfOthers covers a work folder in which another user
// could swap the private folder. No private folder may be made there.
func TestRun_RefusesWorkFolderOfOthers(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("a folder mode sets no rights on Windows, and a link needs a privilege; the tree check has its own tests")
	}
	open := standinRunner(t)
	if err := os.Chmod(open.install.WorkRoot, 0o777); err != nil { // #nosec G302 -- the defect under test
		t.Fatal(err)
	}
	link := standinRunner(t)
	target := link.install.WorkRoot
	link.install.WorkRoot = filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link.install.WorkRoot); err != nil {
		t.Fatal(err)
	}
	link.install.CheckTree = func(string) error { return nil } // the link is refused by itself
	for name, r := range map[string]*Runner{"writable by others": open, "link": link} {
		if err := checkWorkRoot(r.install); !errors.Is(err, ErrWorkFolder) {
			t.Errorf("%s: checkWorkRoot = %v, want ErrWorkFolder", name, err)
		}
		if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrWorkFolder) {
			t.Errorf("%s: Run = %v, want ErrWorkFolder", name, err)
		}
		assertNothingLeft(t, r)
	}
}

// TestRun_ProcessThatDoesNotEnd holds the wait for the process, as a process that
// hangs in the kernel would.
func TestRun_ProcessThatDoesNotEnd(t *testing.T) {
	r := standinRunner(t)
	r.killWait = 50 * time.Millisecond
	ended := make(chan struct{})
	r.waitExit = func(g *processGuard) {
		<-ended
		g.waitExit()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, standinQuery("sleep"))
		done <- err
	}()
	waitForQuery(t, r)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStillRunning) {
			t.Errorf("Run = %v, want ErrStillRunning", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run waits for the process without a limit")
	}
	if _, err := r.Run(context.Background(), standinQuery("rows3")); !errors.Is(err, ErrBusy) {
		t.Errorf("Run while the old process lives = %v, want ErrBusy", err)
	}

	close(ended)
	runWhenFree(t, r)
	assertNothingLeft(t, r)
}

// TestRun_RefusesUncheckedQuery covers literals that CheckQuery never makes.
func TestRun_RefusesUncheckedQuery(t *testing.T) {
	r := standinRunner(t)
	for name, q := range map[string]*CheckedQuery{
		"nil":           nil,
		"zero":          {},
		"no table":      checkedQuery("SELECT 1"),
		"two lines":     checkedQuery("SELECT rows3 FROM users\n.show", "users"),
		"shell command": checkedQuery(" .show", "users"),
	} {
		if _, err := r.Run(context.Background(), q); !errors.Is(err, ErrQueryRefused) {
			t.Errorf("%s: Run = %v, want ErrQueryRefused", name, err)
		}
	}
}

func TestRun_StartFailure(t *testing.T) {
	r := standinRunner(t)
	dir, err := newRunDir(r.install)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.execute(context.Background(), filepath.Join(t.TempDir(), "missing.exe"), dir, standinQuery("rows3"), &signal{c: make(chan struct{})})
	if !errors.Is(err, ErrOsqueryFailed) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("execute = %v, want ErrOsqueryFailed and fs.ErrNotExist", err)
	}
}

// The queries of this package pass the same check as every other query, on each
// platform.
func TestProductQueriesPassTheCheck(t *testing.T) {
	for kind := range kindToQuery {
		for _, platform := range []string{"linux", "darwin", "windows"} {
			sql, _ := factQuery(platform, kind)
			q, err := CheckQuery(platform, SafeTables(), sql)
			if err != nil {
				t.Errorf("%s on %s: %v", kind, platform, err)
				continue
			}
			if err := checkRunnable(q); err != nil {
				t.Errorf("%s on %s: %v", kind, platform, err)
			}
		}
	}
}

// TestAwaitExit covers a process that cannot be measured, on a clock of the test.
func TestAwaitExit(t *testing.T) {
	measureErr := errors.New("measurement refused")
	for _, tt := range []struct {
		name     string
		end      time.Duration // when the process ends
		deadline time.Duration // of the run
		want     error
		took     time.Duration
	}{
		{"ended before", 0, time.Minute, nil, 0},
		{"ends a moment later", exitGrace / 2, time.Minute, nil, exitGrace / 2},
		{"runs on", time.Hour, time.Minute, ErrLimitNotApplied, exitGrace},
		{"runs on until the time limit", time.Hour, exitGrace / 4, ErrTimeLimit, exitGrace / 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := context.WithDeadlineCause(t.Context(), start.Add(tt.deadline), ErrTimeLimit)
				defer cancel()
				err := awaitExit(ctx, func() bool { return time.Since(start) >= tt.end }, measureErr)
				if !errors.Is(err, tt.want) {
					t.Errorf("awaitExit = %v, want %v", err, tt.want)
				}
				if errors.Is(tt.want, ErrLimitNotApplied) && !errors.Is(err, measureErr) {
					t.Errorf("awaitExit = %v, want the failed measurement in it", err)
				}
				if took := time.Since(start); took != tt.took {
					t.Errorf("it took %s, want %s", took, tt.took)
				}
			})
		})
	}
}
