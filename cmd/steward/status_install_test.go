// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/cmd/steward/service"
)

const testServiceURL = "https://ctrl.example.com:8443"

// setBuiltInControllerURL sets the compile-time controller address for one test.
func setBuiltInControllerURL(t *testing.T, url string) {
	t.Helper()
	original := ControllerURL
	t.Cleanup(func() { ControllerURL = original })
	ControllerURL = url
}

// statusValues runs printStatus and returns its output and the value of each
// labelled line.
func statusValues(status service.ServiceStatus, caPath string) (string, map[string]string) {
	var out bytes.Buffer
	printStatus(&out, &status, caPath)
	values := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if label, value, ok := strings.Cut(line, ":"); ok {
			values[strings.TrimSpace(label)] = strings.TrimSpace(value)
		}
	}
	return out.String(), values
}

func TestStatusControllerAddress(t *testing.T) {
	const builtIn = "https://built-in.example.com"
	denied := fmt.Errorf("open unit: %w", fs.ErrPermission)
	for name, tc := range map[string]struct {
		builtIn string
		status  service.ServiceStatus
		want    string
	}{
		"installed service": {
			status: service.ServiceStatus{Installed: true, ControllerURL: testServiceURL},
			want:   testServiceURL + " (installed service)",
		},
		"installed service wins over another built-in address": {
			builtIn: builtIn,
			status:  service.ServiceStatus{Installed: true, ControllerURL: testServiceURL},
			want:    testServiceURL + " (installed service)",
		},
		"built-in address when the service has none": {
			builtIn: builtIn,
			status:  service.ServiceStatus{Installed: true},
			want:    builtIn + " (built into the binary)",
		},
		"unreadable definition does not fall back to the built-in address": {
			builtIn: builtIn,
			status:  service.ServiceStatus{Installed: true, ControllerURLErr: denied},
			want:    "cannot be read, root or Administrator is needed (open unit: permission denied)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			setBuiltInControllerURL(t, tc.builtIn)
			_, values := statusValues(tc.status, filepath.Join(t.TempDir(), "controller-ca.crt"))
			assert.Equal(t, tc.want, values["Controller"])
		})
	}

	t.Run("none anywhere", func(t *testing.T) {
		setBuiltInControllerURL(t, "")
		_, values := statusValues(service.ServiceStatus{Installed: true}, filepath.Join(t.TempDir(), "controller-ca.crt"))
		assert.Contains(t, values["Controller"], "not set")
	})
}

func TestStatusControllerCA(t *testing.T) {
	installed := service.ServiceStatus{Installed: true, Running: true}

	t.Run("installed file", func(t *testing.T) {
		mgr, _ := newPooledCA(t)
		caPEM := caCertOf(t, mgr)
		fingerprint, err := computeCAPEMFingerprint(caPEM)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "controller-ca.crt")
		require.NoError(t, os.WriteFile(path, []byte(caPEM), 0o600))

		_, values := statusValues(installed, path)
		assert.Equal(t, path+" (SHA-256 "+fingerprint+")", values["Controller CA"])
	})

	t.Run("no file", func(t *testing.T) {
		_, values := statusValues(installed, filepath.Join(t.TempDir(), "controller-ca.crt"))
		assert.Equal(t, "none", values["Controller CA"])
	})

	t.Run("exists but cannot be read", func(t *testing.T) {
		// A directory at the path fails the read for every user, root included.
		path := filepath.Join(t.TempDir(), "controller-ca.crt")
		require.NoError(t, os.Mkdir(path, 0o700))
		_, values := statusValues(installed, path)
		assert.Contains(t, values["Controller CA"], "cannot be read")
	})

	t.Run("in a directory closed to this user", func(t *testing.T) {
		if runtime.GOOS == "windows" || isElevated() {
			t.Skip("needs a non-root user on a POSIX system: root reads through directory modes")
		}
		dir := filepath.Join(t.TempDir(), "cfgms")
		require.NoError(t, os.Mkdir(dir, 0o000))
		_, values := statusValues(installed, filepath.Join(dir, "controller-ca.crt"))
		assert.Contains(t, values["Controller CA"], "cannot be read, root or Administrator is needed")
	})

	t.Run("not a certificate", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "controller-ca.crt")
		require.NoError(t, os.WriteFile(path, []byte("text"), 0o600))
		_, values := statusValues(installed, path)
		assert.Contains(t, values["Controller CA"], path+" (not a usable CA certificate file")
	})
}

func TestStatusServiceState(t *testing.T) {
	denied := fmt.Errorf("query: %w", fs.ErrPermission)
	const installHint = "To install:"
	for name, tc := range map[string]struct {
		status   service.ServiceStatus
		want     string
		wantHint bool
	}{
		"running":       {status: service.ServiceStatus{Installed: true, Running: true}, want: "running"},
		"stopped":       {status: service.ServiceStatus{Installed: true}, want: "stopped"},
		"not installed": {status: service.ServiceStatus{}, want: "not installed", wantHint: true},
		"installed state unknown for missing rights": {
			status: service.ServiceStatus{InstalledErr: denied, RunningErr: denied, ControllerURLErr: denied},
			want:   "cannot be read, root or Administrator is needed (query: permission denied)",
		},
		"installed state unknown for another reason": {
			status: service.ServiceStatus{InstalledErr: errors.New("bus error")},
			want:   "cannot be read (bus error)",
		},
		"running state unknown": {
			status: service.ServiceStatus{Installed: true, RunningErr: denied},
			want:   "installed; whether it runs cannot be read, root or Administrator is needed (query: permission denied)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			out, values := statusValues(tc.status, filepath.Join(t.TempDir(), "controller-ca.crt"))
			assert.Equal(t, tc.want, values["Status"])
			assert.Equal(t, tc.wantHint, strings.Contains(out, installHint))
		})
	}
}
