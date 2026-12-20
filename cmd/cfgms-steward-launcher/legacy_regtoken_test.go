// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// legacySecret stands in for a registration token in a floor-installed
// service definition. Tests assert it is never forwarded or logged.
const legacySecret = "tok_legacy_c0ffee"

// recordArgsEnv names the file TestHelperRecordArgs writes its arguments to.
const recordArgsEnv = "CFGMS_TEST_RECORD_ARGS_FILE"

// TestHelperRecordArgs is a fake steward: run by the launcher with
// -test.run=^TestHelperRecordArgs$ -- ARGS, it records ARGS, one per line, in
// the file named by recordArgsEnv and exits. It does nothing in a normal run.
func TestHelperRecordArgs(t *testing.T) {
	path := os.Getenv(recordArgsEnv)
	if path == "" {
		return
	}
	_ = os.WriteFile(path, []byte(strings.Join(flag.Args(), "\n")), 0o600)
	os.Exit(0)
}

func TestDropLegacyRegtoken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      []string
		want    []string
		dropped bool
	}{
		{"pair", []string{"--regtoken", legacySecret}, []string{}, true},
		{"pair and controller url", []string{"--regtoken", legacySecret, "--controller-url", "https://ctrl.example.com"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"controller url first", []string{"--controller-url", "https://ctrl.example.com", "--regtoken", legacySecret},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"equals form", []string{"--regtoken=" + legacySecret, "--controller-url", "https://ctrl.example.com"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"one argument holding the pair", []string{"--regtoken " + legacySecret + " --controller-url https://ctrl.example.com"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"placeholder", []string{"--regtoken", "legacy-token-removed"}, []string{}, true},
		{"flag without value", []string{"--controller-url", "https://ctrl.example.com", "--regtoken"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"flag followed by flag", []string{"--regtoken", "--controller-url", "https://ctrl.example.com"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"value starting with one dash", []string{"--regtoken", "-" + legacySecret, "--controller-url", "https://ctrl.example.com"},
			[]string{"--controller-url", "https://ctrl.example.com"}, true},
		{"token file", []string{"--regtoken-file", "/etc/cfgms/registration-token"},
			[]string{"--regtoken-file", "/etc/cfgms/registration-token"}, false},
		{"empty", nil, []string{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, dropped := dropLegacyRegtoken(tc.in)
			if dropped != tc.dropped || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("dropLegacyRegtoken(%q) = %q, %v; want %q, %v", tc.in, got, dropped, tc.want, tc.dropped)
			}
		})
	}
}

func TestDropLegacyRegtokenFromLauncherArgs(t *testing.T) {
	const root = `C:\Program Files\CFGMS`
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"pair and controller url",
			[]string{"run", "--root", root, "--child-args", "--regtoken " + legacySecret + " --controller-url https://ctrl.example.com"},
			[]string{"run", "--root", root, "--child-args", "--controller-url https://ctrl.example.com"}},
		{"pair only leaves an empty value",
			[]string{"run", "--root", root, "--child-args", "--regtoken " + legacySecret},
			[]string{"run", "--root", root, "--child-args", ""}},
		{"equals form flag",
			[]string{"run", "--child-args=--regtoken=" + legacySecret + " --controller-url https://ctrl.example.com"},
			[]string{"run", "--child-args=--controller-url https://ctrl.example.com"}},
		{"single dash flag",
			[]string{"run", "-child-args", "--regtoken " + legacySecret},
			[]string{"run", "-child-args", ""}},
		{"token file unchanged",
			[]string{"run", "--root", root, "--child-args", "--regtoken-file  C:\\token"},
			[]string{"run", "--root", root, "--child-args", "--regtoken-file  C:\\token"}},
		{"trailing flag", []string{"run", "--child-args"}, []string{"run", "--child-args"}},
		{"root holding child-args text unchanged",
			[]string{"run", "--root", "--child-args", "--child-args", "--regtoken " + legacySecret},
			[]string{"run", "--root", "--child-args", "--child-args", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := append([]string(nil), tc.in...)
			got := dropLegacyRegtokenFromLauncherArgs(in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if !reflect.DeepEqual(in, tc.in) {
				t.Fatalf("the input was modified: %q", in)
			}
		})
	}
}

// TestLauncherArgsForRepair: a service re-created from the arguments of a
// launcher started by a floor-installed definition keeps --regtoken with the
// placeholder value (a fallback to the v0.10.5 steward still starts), never the
// token. Arguments holding --regtoken in a form the rewrite does not handle
// have the pair dropped instead.
func TestLauncherArgsForRepair(t *testing.T) {
	const root = `C:\Program Files\CFGMS`
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"pair and controller url",
			[]string{"run", "--root", root, "--child-args", "--regtoken " + legacySecret + " --controller-url https://ctrl.example.com"},
			[]string{"run", "--root", root, "--child-args", "--regtoken legacy-token-removed --controller-url https://ctrl.example.com"}},
		{"pair only",
			[]string{"run", "--root", root, "--child-args", "--regtoken " + legacySecret},
			[]string{"run", "--root", root, "--child-args", "--regtoken legacy-token-removed"}},
		{"equals forms",
			[]string{"run", "--child-args=--regtoken=" + legacySecret},
			[]string{"run", "--child-args=--regtoken=legacy-token-removed"}},
		{"single dash flag",
			[]string{"run", "-child-args", "--regtoken " + legacySecret},
			[]string{"run", "-child-args", "--regtoken legacy-token-removed"}},
		{"already placeholder",
			[]string{"run", "--child-args", "--regtoken legacy-token-removed"},
			[]string{"run", "--child-args", "--regtoken legacy-token-removed"}},
		{"token file unchanged",
			[]string{"run", "--root", root, "--child-args", "--regtoken-file C:\\token"},
			[]string{"run", "--root", root, "--child-args", "--regtoken-file C:\\token"}},
		{"unrecognized form is dropped",
			[]string{"run", "--child-args", "--controller-url https://ctrl.example.com --regtoken"},
			[]string{"run", "--child-args", "--controller-url https://ctrl.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := append([]string(nil), tc.in...)
			got := launcherArgsForRepair(in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.Contains(strings.Join(got, " "), legacySecret) {
				t.Fatalf("the token value survived: %q", got)
			}
			if !reflect.DeepEqual(in, tc.in) {
				t.Fatalf("the input was modified: %q", in)
			}
		})
	}
}

// TestSupervise_DropsLegacyRegtokenFromChildArgs runs a real child: the
// steward the launcher starts receives the remaining arguments without the
// legacy pair, and the launcher logs that it dropped one without the value.
func TestSupervise_DropsLegacyRegtokenFromChildArgs(t *testing.T) {
	for name, legacy := range map[string][]string{
		"pair":         {"--regtoken", legacySecret, "--controller-url", "https://ctrl.example.com"},
		"equals form":  {"--regtoken=" + legacySecret, "--controller-url", "https://ctrl.example.com"},
		"one argument": {"--regtoken " + legacySecret + " --controller-url https://ctrl.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLayout(t)
			installFakeSteward(t, l, "v1")
			if err := l.WriteCurrent("v1"); err != nil {
				t.Fatalf("WriteCurrent: %v", err)
			}
			recorded := filepath.Join(t.TempDir(), "args")
			t.Setenv(recordArgsEnv, recorded)

			var stdout, stderr bytes.Buffer
			s := &Supervisor{
				Layout:        l,
				StartupWindow: 50 * time.Millisecond,
				clock:         &fakeClock{sinceResult: 0},
				Stdout:        &stdout,
				Stderr:        &stderr,
				ExtraArgs:     append([]string{"-test.run=^TestHelperRecordArgs$", "--"}, legacy...),
			}
			if err := runSupervisor(t, s, 10*time.Second); err != nil {
				t.Fatalf("Supervise: %v", err)
			}

			got, err := os.ReadFile(recorded) //nolint:gosec // test temp path
			if err != nil {
				t.Fatalf("the child never ran: %v", err)
			}
			if want := "--controller-url\nhttps://ctrl.example.com"; string(got) != want {
				t.Fatalf("child args = %q, want %q", got, want)
			}
			if !strings.Contains(stderr.String(), legacyTokenDroppedMessage) {
				t.Fatalf("the drop was not logged:\n%s", stderr.String())
			}
			if strings.Contains(stderr.String()+stdout.String(), legacySecret) {
				t.Fatalf("the token value was logged:\n%s", stderr.String())
			}
		})
	}
}

// TestSupervise_NoDropMessageWithoutLegacyPair: arguments without a legacy pair
// are forwarded as they are and nothing is logged about them.
func TestSupervise_NoDropMessageWithoutLegacyPair(t *testing.T) {
	var stderr bytes.Buffer
	s := &Supervisor{Stderr: &stderr, ExtraArgs: []string{"--regtoken-file", "/etc/cfgms/registration-token"}}
	s.normalize()
	if want := []string{"--regtoken-file", "/etc/cfgms/registration-token"}; !reflect.DeepEqual(s.ExtraArgs, want) {
		t.Fatalf("ExtraArgs = %q, want %q", s.ExtraArgs, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected log: %s", stderr.String())
	}
}
