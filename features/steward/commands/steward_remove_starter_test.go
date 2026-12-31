// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package commands

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/removaljob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// slowJob stands where the OS service manager stands: its job takes startsIn to
// start and then holds job.lock, as a job does.
type slowJob struct {
	folder   string
	startsIn time.Duration
	unlock   func()
}

func (j *slowJob) Available() error               { return nil }
func (j *slowJob) Register(context.Context) error { return nil }
func (j *slowJob) Unregister(context.Context) error {
	return nil
}

func (j *slowJob) Start(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(j.startsIn):
	}
	unlock, err := atomicfile.LockFile(ctx, filepath.Join(j.folder, "job.lock"))
	j.unlock = unlock
	return err
}

func (j *slowJob) Stop(context.Context) error {
	if j.unlock != nil {
		j.unlock()
		j.unlock = nil
	}
	return nil
}

// The start of a removal has its own time: a real Starter behind the handler,
// and a job that starts later than a command may take.
func TestStewardRemove_StartOutlivesTheCommandTimeout(t *testing.T) {
	parent := t.TempDir()
	require.NoError(t, os.Chmod(parent, 0o700)) //nolint:gosec // test: a private folder
	folder := filepath.Join(parent, "removal")
	program := filepath.Join(t.TempDir(), "program")
	require.NoError(t, os.WriteFile(program, []byte("not started"), 0o600))
	job := &slowJob{folder: folder, startsIn: time.Second}
	t.Cleanup(func() { _ = job.Stop(context.Background()) })

	f := newRemoveFixture(t, removeOpts{})
	f.h.commandTimeoutOverride = 100 * time.Millisecond //timing:justified -- the job starts after it
	f.h.SetRemover(&removaljob.Starter{
		Folder: folder, Job: job, Exe: program,
		ControllerURL: "https://controller.example", CertStoreDir: parent,
		StewardID: func() (string, error) { return "steward-test", nil },
		Check:     func() error { return nil },
	})

	f.send(t, removeParams("steward-test"))

	ev := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, ev)
	assert.Equal(t, "ok", ev.Details["result_code"], "%v", ev.Details["reason"])
	assert.FileExists(t, filepath.Join(folder, "go"), "the job was released")
}
