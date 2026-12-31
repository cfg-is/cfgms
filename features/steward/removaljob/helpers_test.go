// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

const (
	controllerURL = "https://controller.example:9443"
	executionID   = "exec-1"
	stewardID     = "steward-1"
	// longWait bounds waits for a child process; a passing test does not reach it.
	longWait = 60 * time.Second

	helperState  = "CFGMS_TEST_REMOVALJOB_STATE"
	helperFolder = "CFGMS_TEST_REMOVALJOB_FOLDER"
	helperMode   = "CFGMS_TEST_REMOVALJOB_MODE"

	// The modes of the job process: where its removal stops until it is killed.
	modeRun         = ""
	modeBlockBefore = "block-before-hook"
	modeBlockAfter  = "block-after-hook"

	// helperUnit and helperSystemctl make the job process unregister itself
	// through the production job over these two.
	helperUnit      = "CFGMS_TEST_REMOVALJOB_UNIT"
	helperSystemctl = "CFGMS_TEST_REMOVALJOB_SYSTEMCTL"
)

var helperArgs = []string{"-test.run=^TestRemovalJobHelper$", "-test.timeout=120s"}

// certStoreDir is an absolute, clean path on every OS; no test reads it.
var certStoreDir = filepath.Clean(os.TempDir())

// TestRemovalJobHelper is the job process: the copy of this test binary in the
// job's folder, started by a test as the OS would start the job.
func TestRemovalJobHelper(t *testing.T) {
	state := os.Getenv(helperState)
	if state == "" {
		return
	}
	folder := os.Getenv(helperFolder)
	var job Job = &recordingJob{state: state, folder: folder}
	if unit := os.Getenv(helperUnit); unit != "" {
		definition := definition(folder)
		definition.UnitPath, definition.Systemctl = unit, os.Getenv(helperSystemctl)
		job = osJob{definition}
	}
	runner := &Runner{
		Folder: folder, Job: job,
		Remove: deviceRemoval(state, os.Getenv(helperMode)),
		Report: fileReport(state), StewardID: sameSteward,
		RemoveIdentity: identityRemoval(state), ServiceInstalled: programInstalled(state),
	}
	result := "ok"
	if err := runner.Run(context.Background()); err != nil {
		result = err.Error()
	}
	require.NoError(t, os.WriteFile(filepath.Join(state, "result"), []byte(result), 0o600))
}

// sameSteward is the identity folder of a device that was not enrolled again.
func sameSteward(string) (string, error) { return stewardID, nil }

// identityRemoval is the identity stage of deviceRemoval alone.
func identityRemoval(state string) func() error {
	return func() error { return remove(filepath.Join(state, "identity")) }
}

// programInstalled says that the steward service is installed while the
// program of the device is there.
func programInstalled(state string) func() (bool, error) {
	return func() (bool, error) { return exists(filepath.Join(state, "program")), nil }
}

// deviceRemoval removes the files of a device kept in state: the program, then,
// if the hook allows it, the identity.
func deviceRemoval(state, mode string) func(func(), func([]string, error) error) ([]string, error) {
	block := func(at string) error {
		if mode != at {
			return nil
		}
		if err := os.WriteFile(filepath.Join(state, "blocked"), nil, 0o600); err != nil {
			return err
		}
		//timing:justified -- the test kills this process here
		time.Sleep(longWait)
		return errors.New("not killed")
	}
	return func(_ func(), hook func([]string, error) error) ([]string, error) {
		notes := []string{"a note of the device"}
		if err := remove(filepath.Join(state, "program")); err != nil {
			return notes, hook(notes, err)
		}
		if err := block(modeBlockBefore); err != nil {
			return notes, err
		}
		if err := hook(notes, nil); err != nil {
			return notes, err
		}
		if err := block(modeBlockAfter); err != nil {
			return notes, err
		}
		return notes, remove(filepath.Join(state, "identity"))
	}
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// fileReport records each report as a line of state/reports.
func fileReport(state string) ReportFunc {
	return func(_ context.Context, _ Marker, r stewardremoval.Report) error {
		if err := r.Validate(); err != nil {
			return err
		}
		return appendJSON(filepath.Join(state, "reports"), r)
	}
}

func appendJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- test temp path
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	return errors.Join(err, f.Close())
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test temp path
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func reports(t *testing.T, state string) []stewardremoval.Report {
	t.Helper()
	var all []stewardremoval.Report
	for _, line := range lines(t, filepath.Join(state, "reports")) {
		var r stewardremoval.Report
		require.NoError(t, json.Unmarshal([]byte(line), &r))
		all = append(all, r)
	}
	return all
}

// recordingJob stands where the OS service manager stands: it notes each call,
// keeps the registration as a file, and starts the registered program as a real
// process. Without a mode to start it with, start is what Start does.
type recordingJob struct {
	state, folder string
	fail          map[string]error
	start         func() error
	stopped       func()
}

func (j *recordingJob) call(name string) error {
	if err := appendJSON(filepath.Join(j.state, "calls"), name); err != nil {
		return err
	}
	return j.fail[name]
}

func (j *recordingJob) registration() string { return filepath.Join(j.state, "registered") }

func (j *recordingJob) Available() error { return j.fail["available"] }

func (j *recordingJob) Register(context.Context) error {
	if err := j.call("register"); err != nil {
		return err
	}
	return os.WriteFile(j.registration(), nil, 0o600)
}

func (j *recordingJob) Start(context.Context) error {
	if err := j.call("start"); err != nil || j.start == nil {
		return err
	}
	return j.start()
}

func (j *recordingJob) Stop(context.Context) error {
	if j.stopped != nil {
		j.stopped()
	}
	return j.call("stop")
}

func (j *recordingJob) Unregister(context.Context) error {
	if err := j.call("unregister"); err != nil {
		return err
	}
	return remove(j.registration())
}

func (j *recordingJob) calls(t *testing.T) []string {
	t.Helper()
	var calls []string
	for _, line := range lines(t, filepath.Join(j.state, "calls")) {
		calls = append(calls, strings.Trim(line, `"`))
	}
	return calls
}

// process is one run of the job's program.
type process struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

// startProcess starts the copy in the folder as the job process.
func startProcess(t *testing.T, state, folder, mode string) *process {
	t.Helper()
	cmd := exec.Command(CopyPath(folder), helperArgs...) // #nosec G204 -- the copy of this test binary
	cmd.Env = append(os.Environ(), helperState+"="+state, helperFolder+"="+folder, helperMode+"="+mode)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	require.NoError(t, cmd.Start())
	p := &process{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(p.kill)
	return p
}

func (p *process) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

func (p *process) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		require.NoError(t, p.err)
	case <-time.After(longWait):
		t.Fatal("the job process did not end")
	}
}

// newDevice makes the state folder of a test with a device in it.
func newDevice(t *testing.T) string {
	t.Helper()
	state := t.TempDir()
	for _, name := range []string{"program", "identity"} {
		require.NoError(t, os.WriteFile(filepath.Join(state, name), []byte(name), 0o600))
	}
	return state
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// assertCleaned checks that nothing of a removal is left but what Windows
// cannot delete while the program runs.
func assertCleaned(t *testing.T, folder string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		assert.NoFileExists(t, filepath.Join(folder, markerName))
		assert.NoFileExists(t, filepath.Join(folder, goName))
		return
	}
	assert.NoDirExists(t, folder)
}

// smallProgram is a program file for tests that start no process.
func smallProgram(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	require.NoError(t, os.WriteFile(path, []byte("not started"), 0o600))
	return path
}

// holdLock holds job.lock as another job process would.
func holdLock(t *testing.T, folder string) func() {
	t.Helper()
	unlock, err := atomicfile.LockFile(context.Background(), filepath.Join(folder, lockName))
	require.NoError(t, err)
	t.Cleanup(unlock)
	return unlock
}

func testMarker() Marker {
	return Marker{
		Version: markerVersion, ExecutionID: executionID, ControllerURL: controllerURL,
		CertStoreDir: certStoreDir, StewardID: stewardID, AcceptedAt: time.Now().UTC(), State: StateAccepted,
	}
}
