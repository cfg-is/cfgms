// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	childDirEnv  = "LOGOUTBOX_TEST_WRITER_DIR"
	processCount = 3000
)

// TestMain turns the test binary into a writer process when asked to.
func TestMain(m *testing.M) {
	dir := os.Getenv(childDirEnv)
	if dir == "" {
		os.Exit(m.Run())
	}
	if err := writeAsChild(dir, os.Getenv(childDirEnv+"_MAX") == "small"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func writeAsChild(dir string, evicting bool) error {
	limits := Limits{MaxBytes: 8 << 20, SegmentBytes: 4 << 10}
	if evicting {
		limits = small
	}
	w, err := OpenWriter(dir, limits)
	if err != nil {
		return err
	}
	for i := 1; i <= processCount; i++ {
		if err := w.Append(entry(i)); err != nil {
			return err
		}
	}
	return w.Close()
}

func TestWriterAndReaderInTwoProcesses(t *testing.T) {
	for _, mode := range []string{"all kept", "small"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			r := openR(t, dir)
			cmd := exec.Command(os.Args[0]) // #nosec G204 -- this test binary
			cmd.Env = append(os.Environ(), childDirEnv+"="+dir, childDirEnv+"_MAX="+mode)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			require.NoError(t, cmd.Start())
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()

			next, gapped := 1, 0
			take := func() {
				items, err := r.Next(50)
				require.NoError(t, err)
				for _, it := range items {
					if it.Gap != nil {
						next += int(it.Gap.Count)
						gapped += int(it.Gap.Count)
					} else {
						require.Equal(t, fmt.Sprintf("m%d", next), it.Entry.Message)
						next++
					}
				}
				if len(items) > 0 {
					require.NoError(t, r.Commit(items[len(items)-1]))
				}
			}
			deadline := time.After(60 * time.Second)
			for running := true; running; {
				select {
				case err := <-done:
					require.NoError(t, err, stderr.String())
					running = false
				case <-deadline:
					_ = cmd.Process.Kill()
					t.Fatal("writer process did not finish")
				default:
					take()
				}
			}
			for r.Pending() {
				take()
			}
			assert.Equal(t, processCount+1, next)
			if mode == "all kept" {
				assert.Zero(t, gapped)
			}
		})
	}
}
