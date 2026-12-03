// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The flag and the variable below were accepted and ignored by every command, so an
// operator who named a CA believed it was in use when it was not. Both are removed with
// no alias: cfg trusts the CA of the sign-in (admin bundle, saved session or
// authenticator session) and nothing else. These tests keep them from coming back.
const (
	removedTLSCACertFlag = "tls-ca-cert"
	removedTLSCACertEnv  = "CFGMS_TLS_CA_CERT"
)

// walkCommandTree calls visit for root and every command below it.
func walkCommandTree(root *cobra.Command, visit func(c *cobra.Command)) {
	visit(root)
	for _, sub := range root.Commands() {
		walkCommandTree(sub, visit)
	}
}

// TestNoCommandRegistersTLSCACertFlag walks every command under rootCmd and fails,
// naming the command path, if a local or persistent flag is named tls-ca-cert.
func TestNoCommandRegistersTLSCACertFlag(t *testing.T) {
	visited := 0
	walkCommandTree(rootCmd, func(c *cobra.Command) {
		visited++
		for kind, flags := range map[string]*pflag.FlagSet{
			"flag":            c.Flags(),
			"persistent flag": c.PersistentFlags(),
		} {
			flags.VisitAll(func(f *pflag.Flag) {
				if f.Name == removedTLSCACertFlag {
					t.Errorf("command %q registers %s --%s; the flag is removed from every cfg command",
						c.CommandPath(), kind, f.Name)
				}
			})
		}
	})
	// A walk that visits nothing would pass for the wrong reason.
	require.Greater(t, visited, 50, "the walk must cover the whole cfg command tree")
}

// TestNoCommandHelpNamesTLSCACert walks every command under rootCmd and fails if its
// help text or the usage text of one of its flags names the removed flag or variable.
func TestNoCommandHelpNamesTLSCACert(t *testing.T) {
	names := func(text string) string {
		for _, removed := range []string{removedTLSCACertFlag, removedTLSCACertEnv} {
			if strings.Contains(text, removed) {
				return removed
			}
		}
		return ""
	}
	walkCommandTree(rootCmd, func(c *cobra.Command) {
		for field, text := range map[string]string{
			"Use": c.Use, "Short": c.Short, "Long": c.Long, "Example": c.Example,
		} {
			if removed := names(text); removed != "" {
				t.Errorf("command %q names %s in its %s text", c.CommandPath(), removed, field)
			}
		}
		for _, flags := range []*pflag.FlagSet{c.Flags(), c.PersistentFlags()} {
			flags.VisitAll(func(f *pflag.Flag) {
				if removed := names(f.Usage); removed != "" {
					t.Errorf("command %q names %s in the usage text of --%s", c.CommandPath(), removed, f.Name)
				}
			})
		}
	})
}

// TestTLSCACertFlagIsUnknown runs real command lines through rootCmd and asserts each
// is refused at flag parsing, before any client is built or request is sent. The
// trigger case guards against the flag being added to the trigger verbs.
func TestTLSCACertFlagIsUnknown(t *testing.T) {
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	for _, line := range []string{
		"controller status",
		"trace",
		"workflow list",
		"steward list",
		"workflow trigger list",
	} {
		t.Run(line, func(t *testing.T) {
			var out bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&out)
			rootCmd.SetArgs(append(strings.Fields(line), "--"+removedTLSCACertFlag, "x"))

			err := rootCmd.Execute()

			require.Error(t, err, "cfg %s --%s x must be refused", line, removedTLSCACertFlag)
			assert.Contains(t, err.Error(), "unknown flag: --"+removedTLSCACertFlag)
		})
	}
}
