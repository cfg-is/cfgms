// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUndecidedWarning(t *testing.T) {
	cases := []struct{ name, header, want string }{
		{"absent", "", ""},
		{"malformed", "{not json", ""},
		{"wrong shape", `["a"]`, ""},
		{"unknown reason", `{"count":1,"reason":"other","steward_ids":["a"]}`, ""},
		{"no count", `{"reason":"dna_unreadable","steward_ids":["a"]}`, ""},
		{"one", `{"count":1,"reason":"dna_unreadable","steward_ids":["a"]}`,
			"Warning: 1 steward was left out because its stored DNA cannot be read: a"},
		{"three", `{"count":3,"reason":"dna_unreadable","steward_ids":["a","b","c"]}`,
			"Warning: 3 stewards were left out because their stored DNA cannot be read: a, b, c"},
		{"more than listed", `{"count":60,"reason":"dna_unreadable","steward_ids":["a","b"]}`,
			"Warning: 60 stewards were left out because their stored DNA cannot be read: a, b and 58 more"},
		{"tags", `{"count":2,"reason":"tags_unreadable","steward_ids":["a","b"]}`,
			"Warning: 2 stewards were left out because their tags cannot be read: a, b"},
		{"control characters", `{"count":1,"reason":"dna_unreadable","steward_ids":["a\u001b[2J\r\nb"]}`,
			`Warning: 1 steward was left out because its stored DNA cannot be read: a\x1b[2J\x0d\x0ab`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, undecidedWarning(tc.header))
		})
	}
}

// TestSendHeld_WarnsOnceAboutUndecidedStewards: the warning goes to the warning writer,
// once per client for a repeated request; the body and a malformed header are untouched.
func TestSendHeld_WarnsOnceAboutUndecidedStewards(t *testing.T) {
	var warnings bytes.Buffer
	original := undecidedWarningWriter
	undecidedWarningWriter = &warnings
	t.Cleanup(func() { undecidedWarningWriter = original })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := `{"count":1,"reason":"dna_unreadable","steward_ids":["a"]}`
		if r.URL.Path == "/malformed" {
			header = "{"
		}
		w.Header().Set(stewardsUndecidedHeader, header)
		if r.URL.Path == "/ok" {
			w.Header().Set(stewardsUndecidedByTagsHeader, `{"count":1,"reason":"tags_unreadable","steward_ids":["b"]}`)
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer server.Close()

	client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL})
	require.NoError(t, err)
	for _, path := range []string{"/malformed", "/ok", "/ok"} {
		resp, _, err := client.sendHeld(context.Background(),
			apiRequest{method: http.MethodGet, path: path, contentType: "application/json"}, "")
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, `{"data":[]}`, string(body))
	}
	assert.Equal(t, "Warning: 1 steward was left out because its stored DNA cannot be read: a\n"+
		"Warning: 1 steward was left out because its tags cannot be read: b\n", warnings.String())
}

// TestStewardTable_MarksUnreadableDNA: the list row says that the DNA cannot be read.
func TestStewardTable_MarksUnreadableDNA(t *testing.T) {
	rows := rowsFromStewardEntries([]stewardEntry{{ID: "a", DNAUnreadable: true}})
	assert.True(t, rows[0].DNAUnreadable)
	assert.True(t, rowsFromStewardInfos([]StewardInfo{{ID: "a", DNAUnreadable: true}})[0].DNAUnreadable)
	output := captureStdoutQuiet(func() { require.NoError(t, printStewardTable(rows)) })
	assert.Contains(t, output, "(DNA unreadable)")
}
