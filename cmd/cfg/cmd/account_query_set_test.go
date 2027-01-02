// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetAccountQuerySetFlags returns the flags of cfg account set-query-set and
// show-query-set, and the root --output, to their defaults.
func resetAccountQuerySetFlags() {
	for _, c := range []*cobra.Command{accountSetQuerySetCmd, accountShowQuerySetCmd} {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	if f := rootCmd.PersistentFlags().Lookup("output"); f != nil {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	}
}

func TestAccountSetQuerySet_RefusedLocallyNothingSent(t *testing.T) {
	ts, sent := countingController(t)
	origURL := accountAPIURL
	t.Cleanup(func() { accountAPIURL = origURL; resetAccountQuerySetFlags() })
	const why = "on-call rotation change"

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"neither flag", []string{"alice", "--justification", why},
			[]string{"exactly one of --query-set <id> and --remove", "nothing was sent"}},
		{"both flags", []string{"alice", "--query-set", "all", "--remove", "--justification", why},
			[]string{"exactly one of --query-set <id> and --remove", "nothing was sent"}},
		{"empty set", []string{"alice", "--query-set", "", "--justification", why},
			[]string{"--query-set needs the ID", "nothing was sent"}},
		{"without justification", []string{"alice", "--remove"},
			[]string{"--justification is required", "nothing was sent"}},
		{"short justification", []string{"alice", "--query-set", "all", "--justification", "too short"},
			[]string{"justification must be 10-1000 characters (got 9)", "nothing was sent"}},
		{"account that is no username", []string{"a/b", "--remove", "--justification", why},
			[]string{"<username> must be an account username", "nothing was sent"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAccountQuerySetFlags()
			_, _, err := executeAccountCommandSplit(t, append(append([]string{"account", "set-query-set"}, tc.args...), "--url", ts.URL)...)
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
			assert.Zero(t, sent.Load(), "nothing reached the controller")
		})
	}
}

// A controller without the route answers 404 for the path, as its router does for any
// path it does not have: cfg role assigned then says nothing about an own set.
func TestPrintOwnQuerySetNote(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		stdout, warn string
	}{
		{"controller without the route", http.StatusNotFound, "404 page not found\n", "", ""},
		{"no own set", http.StatusOK, `{"data":{"id":"s1","query_set_id":""}}`, "", ""},
		{"own set", http.StatusOK, `{"data":{"id":"s1","query_set_id":"set\u001b1"}}`,
			"Own query set: set?1. It decides alone what the account may ask, in place of the sets of its roles.\n", ""},
		{"another failure", http.StatusInternalServerError, `{"error":{"code":"INTERNAL_ERROR","message":"Failed to read"}}`,
			"", "Warning: failed to read the own query set of the account: Failed to read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/api/v1/rbac/subjects/s1/query-set", r.URL.Path)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()
			client, err := NewAPIClient(&APIClientConfig{BaseURL: ts.URL, BearerToken: "tok"})
			require.NoError(t, err)
			var stdout, stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)

			printOwnQuerySetNote(cmd, client, "s1")

			assert.Equal(t, tc.stdout, stdout.String())
			if tc.warn == "" {
				assert.Empty(t, stderr.String())
			} else {
				assert.Contains(t, stderr.String(), tc.warn)
			}
		})
	}
}
