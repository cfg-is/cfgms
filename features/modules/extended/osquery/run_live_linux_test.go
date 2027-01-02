// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

// Live tests of the Runner with the real pinned osquery binary. They skip when
// CFGMS_E2E_OSQUERY_LINUX_BIN is not set; see get_linux_test.go.
package osquery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// endlessNumbers gives a query as many rows as it asks for without the cost of
// a table scan.
const endlessNumbers = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 100000000) "

func TestLiveLinux_RunOrdinaryQuery(t *testing.T) {
	r := liveLinuxRunner(t)
	res, err := r.Run(context.Background(), checkedQuery("SELECT name , version FROM os_version", "os_version"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Partial || len(res.Rows) != 1 || res.Rows[0]["name"] == "" {
		t.Errorf("result = %+v, want one complete row", res)
	}
	assertNothingLeft(t, r)
}

// TestLiveLinux_OnlyTheTablesOfTheQueryWork proves that --enable_tables holds: the
// same text works only when its table is switched on.
func TestLiveLinux_OnlyTheTablesOfTheQueryWork(t *testing.T) {
	r := liveLinuxRunner(t)
	const sql = "SELECT uid FROM users"
	if _, err := r.Run(context.Background(), checkedQuery(sql, "users")); err != nil {
		t.Fatalf("Run with the table = %v", err)
	}
	if _, err := r.Run(context.Background(), checkedQuery(sql, "os_version")); !errors.Is(err, ErrOsqueryFailed) {
		t.Errorf("Run without the table = %v, want ErrOsqueryFailed", err)
	}
	assertNothingLeft(t, r)
}

func TestLiveLinux_LimitsStopHeavyQueries(t *testing.T) {
	liveOsqueryBin(t)
	tests := []struct {
		name, sql, table string
		timeout          time.Duration
		want             []error
	}{
		{
			"four table join",
			"SELECT count(*) AS n FROM system_controls a , system_controls b , system_controls c , system_controls d",
			"system_controls", 0, []error{ErrTimeLimit},
		},
		{
			// A fast machine fills the temporary files before the time is up.
			"sort of a three table join",
			"SELECT a.name , c.name AS n FROM system_controls a , system_controls b , system_controls c ORDER BY n DESC",
			"system_controls", 0, []error{ErrTimeLimit, ErrTempLimit},
		},
		{
			"sort of wide rows",
			endlessNumbers + "SELECT x , hex(randomblob(4000)) AS h FROM c , os_version ORDER BY h",
			"os_version", time.Minute, []error{ErrTempLimit},
		},
		{
			"one huge value",
			"SELECT length(hex(zeroblob(400000000))) AS n FROM os_version",
			"os_version", time.Minute, []error{ErrMemoryLimit},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := liveLinuxRunner(t)
			if tt.timeout != 0 {
				r.limits.Timeout = tt.timeout
			}
			peak := watchChild(t)
			start := time.Now()
			_, err := r.Run(context.Background(), checkedQuery(tt.sql, tt.table))
			t.Logf("%v after %s; peak %s", err, time.Since(start).Round(100*time.Millisecond), peak())
			matched := false
			for _, want := range tt.want {
				matched = matched || errors.Is(err, want)
			}
			if !matched {
				t.Errorf("Run = %v, want one of %v", err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), "core dumped") {
				t.Error("the process left a core dump, which holds data of the query")
			}
			assertNothingLeft(t, r)
		})
	}
}

// TestLiveLinux_LongAnswerIsCut covers an answer over the row limit. osquery
// prints nothing before it has all rows, so an endless answer does not get here:
// the time or memory limit stops it.
func TestLiveLinux_LongAnswerIsCut(t *testing.T) {
	r := liveLinuxRunner(t)
	r.limits.Timeout = time.Minute
	sql := "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 6000) SELECT x FROM c , os_version"
	res, err := r.Run(context.Background(), checkedQuery(sql, "os_version"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Partial || len(res.Rows) != r.limits.Rows {
		t.Errorf("rows = %d, partial = %t; want a partial answer", len(res.Rows), res.Partial)
	}
	assertNothingLeft(t, r)
}

// TestLiveLinux_HostileOpenSSLVariables points the OpenSSL variables of the
// parent at a watched folder. A direct start opens files there, which proves the
// watch works. A start by the Runner must not.
func TestLiveLinux_HostileOpenSSLVariables(t *testing.T) {
	r := liveLinuxRunner(t)
	hostile := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostile, "openssl.cnf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSSL_CONF", filepath.Join(hostile, "openssl.cnf"))
	t.Setenv("OPENSSL_MODULES", hostile)
	t.Setenv("OPENSSL_ENGINES", hostile)
	opened := watchOpens(t, hostile)

	cmd := exec.Command(os.Getenv(envOsqueryLinuxBin), "-S", "--json", "--flagfile="+filepath.Join(hostile, "openssl.cnf")) // #nosec G204 G702 -- operator-provided live-test binary
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	cmd.Stdin = strings.NewReader("SELECT name FROM os_version ;\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("direct start: %v: %s", err, out)
	}
	if !opened() {
		t.Fatal("a direct start opened nothing in the watched folder; this test proves nothing")
	}
	if _, err := r.Run(context.Background(), checkedQuery("SELECT name FROM os_version", "os_version")); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if opened() {
		t.Error("osquery opened a file in the folder that the parent's OpenSSL variables name")
	}
}

// watchOpens returns a function that reports whether a file in dir was opened
// since the last call.
func watchOpens(t *testing.T, dir string) func() bool {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	return func() bool {
		buf := make([]byte, 64<<10)
		n, err := unix.Read(fd, buf)
		return err == nil && n > 0
	}
}

// TestLiveLinux_PeakMemory reports what the bigger safe tables need, so that the
// default limits can be compared with real numbers.
func TestLiveLinux_PeakMemory(t *testing.T) {
	liveOsqueryBin(t)
	for _, table := range []string{
		"processes", "process_open_files", "process_open_sockets", "process_memory_map", "deb_packages",
		"users", "mounts", "listening_ports", "kernel_modules", "certificates",
	} {
		t.Run(table, func(t *testing.T) {
			r := liveLinuxRunner(t)
			peak := watchChild(t)
			start := time.Now()
			res, err := r.Run(context.Background(), checkedQuery("SELECT * FROM "+table, table))
			if err != nil {
				t.Logf("%v after %s; peak %s", err, time.Since(start).Round(100*time.Millisecond), peak())
				if !errors.Is(err, ErrTimeLimit) { // a slow machine may need longer
					t.Error("a plain read of one table must work")
				}
				return
			}
			t.Logf("%d rows, partial=%t, %s; peak %s", len(res.Rows), res.Partial,
				time.Since(start).Round(100*time.Millisecond), peak())
		})
	}
}

// watchChild measures the osquery process of this test until the returned
// function is called.
func watchChild(t *testing.T) func() string {
	t.Helper()
	done, ended := make(chan struct{}), make(chan struct{})
	peak := map[string]int64{}
	go func() {
		defer close(ended)
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
				sampleChildren(peak)
			}
		}
	}()
	return func() string {
		close(done)
		<-ended
		return fmt.Sprintf("private memory %d kB, resident %d kB, written %d kB, processor time %d ms",
			peak["VmData:"], peak["VmHWM:"], peak["wchar:"]/1024, peak["cpu"])
	}
}

func sampleChildren(peak map[string]int64) {
	lists, _ := filepath.Glob("/proc/self/task/*/children")
	for _, list := range lists {
		pids, _ := os.ReadFile(list) // #nosec G304 -- procfs
		for _, pid := range strings.Fields(string(pids)) {
			samplePID(pid, peak)
		}
	}
}

func samplePID(pid string, peak map[string]int64) {
	// Between fork and exec the child still shows the memory of this test.
	name, _ := os.ReadFile(filepath.Join("/proc", pid, "comm")) // #nosec G304 -- procfs
	if !strings.HasPrefix(binaryFileName(), strings.TrimSpace(string(name))) {
		return
	}
	for _, file := range []string{"status", "io"} {
		data, _ := os.ReadFile(filepath.Join("/proc", pid, file)) // #nosec G304 -- procfs
		for line := range strings.Lines(string(data)) {
			if f := strings.Fields(line); len(f) >= 2 {
				keepMax(peak, f[0], f[1], 1)
			}
		}
	}
	stat, _ := os.ReadFile(filepath.Join("/proc", pid, "schedstat")) // #nosec G304 -- procfs
	if f := strings.Fields(string(stat)); len(f) > 0 {
		keepMax(peak, "cpu", f[0], 1_000_000)
	}
}

func keepMax(peak map[string]int64, name, value string, divisor int64) {
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		peak[name] = max(peak[name], n/divisor)
	}
}
