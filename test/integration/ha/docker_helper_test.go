// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"strings"
	"testing"
)

// TestStewardIDPattern_MatchesLegacyAndCurrentFormats guards the regex used by
// DockerComposeHelper.StewardID against the ID-format change from Issue #3526:
// generateStewardID (features/controller/api/handlers_registration.go) now
// appends "-<hex>" (8 crypto/rand bytes) to the timestamp. The pattern must
// still accept the pre-#3526 steward-<nanos> shape recorded by any steward
// that registered against an older controller build, and must not match
// unrelated JSON fields.
func TestStewardIDPattern_MatchesLegacyAndCurrentFormats(t *testing.T) {
	tests := []struct {
		name    string
		logLine string
		want    string
		matches bool
	}{
		{
			name:    "current format: nanos-hex",
			logLine: `{"level":"info","steward_id":"steward-1735689600123456789-a1b2c3d4e5f6a7b8","msg":"registered"}`,
			want:    "steward-1735689600123456789-a1b2c3d4e5f6a7b8",
			matches: true,
		},
		{
			name:    "legacy format: nanos only",
			logLine: `{"level":"info","steward_id":"steward-1735689600123456789","msg":"registered"}`,
			want:    "steward-1735689600123456789",
			matches: true,
		},
		{
			name:    "unrelated field does not match",
			logLine: `{"level":"info","device_id":"steward-east-1","msg":"connecting"}`,
			matches: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := stewardIDPattern.FindStringSubmatch(tt.logLine)
			if !tt.matches {
				if match != nil {
					t.Fatalf("expected no match, got %q", match[1])
				}
				return
			}
			if match == nil {
				t.Fatalf("expected match %q, got none", tt.want)
			}
			if match[1] != tt.want {
				t.Fatalf("expected %q, got %q", tt.want, match[1])
			}
		})
	}
}

func TestRetryStart_OnlyForFailedDatabaseLookups(t *testing.T) {
	const lookup = "dial tcp: lookup timescaledb-test on 10.89.0.1:53: read udp: i/o timeout"
	tests := []struct {
		name   string
		exited map[string]string
		want   bool
	}{
		{name: "no exited controller", exited: map[string]string{}, want: false},
		{name: "one lookup failure", exited: map[string]string{"controller-west": "starting\n" + lookup}, want: true},
		{name: "all lookup failures", exited: map[string]string{"controller-central": lookup, "controller-west": lookup}, want: true},
		{name: "one other failure", exited: map[string]string{"controller-central": "bad config", "controller-west": lookup}, want: false},
		{name: "another host", exited: map[string]string{"controller-west": "lookup openbao-test: i/o timeout"}, want: false},
		{name: "unreadable log", exited: map[string]string{"controller-west": "logs unavailable: exit status 1"}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryStart(tt.exited); got != tt.want {
				t.Fatalf("retryStart = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseConnectionHistory_LastEventDecides(t *testing.T) {
	const (
		first     = `{"level":"INFO","message":"gRPC control plane client connected","addr":"controller-east:4433","steward_id":"steward-1-ab"}`
		lost      = `{"level":"ERROR","message":"ControlChannel receive error","error":"rpc error: code = Unavailable"}`
		retrying  = `{"level":"INFO","message":"reconnecting to controller","attempt":1,"addr":"controller-east:4433"}`
		failed    = `{"level":"WARN","message":"reconnection failed","error":"connection refused","attempt":1}`
		reconnect = `{"level":"INFO","message":"reconnected to controller","addr":"controller-west:4433","steward_id":"steward-1-ab"}`
	)
	tests := []struct {
		name        string
		lines       []string
		connected   bool
		controller  string
		connections int
	}{
		{name: "empty log"},
		{name: "first connect only", lines: []string{first}, connected: true, controller: "controller-east", connections: 1},
		{name: "loss", lines: []string{first, lost}, connections: 1},
		{name: "retries after a loss", lines: []string{first, lost, retrying, failed, retrying}, connections: 1},
		{name: "reconnect", lines: []string{first, lost, retrying, reconnect}, connected: true, controller: "controller-west", connections: 2},
		{name: "retries only", lines: []string{retrying, failed}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			connected, controller, connections := parseConnectionHistory(strings.Join(tt.lines, "\n"))
			if connected != tt.connected || controller != tt.controller || connections != tt.connections {
				t.Fatalf("got (%v, %q, %d), want (%v, %q, %d)",
					connected, controller, connections, tt.connected, tt.controller, tt.connections)
			}
		})
	}
}
