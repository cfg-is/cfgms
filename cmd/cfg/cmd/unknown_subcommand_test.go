// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runCfgChecked runs the real cfg command tree through execute, the function Execute
// calls with os.Args[1:], and returns everything cobra wrote.
func runCfgChecked(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		resetHelpFlags(rootCmd)
	})
	err := execute(rootCmd, args)
	return out.String(), err
}

// runCobraOnly runs the tree through cobra alone, without the unknown-subcommand
// check: the behaviour cfg had before the check existed.
func runCobraOnly(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		resetHelpFlags(rootCmd)
	})
	err := rootCmd.Execute()
	return out.String(), err
}

// resetHelpFlags clears a --help that an earlier run parsed: cobra keeps flag
// values on the shared command tree between runs.
func resetHelpFlags(c *cobra.Command) {
	if f := c.Flags().Lookup("help"); f != nil && f.Changed {
		_ = f.Value.Set("false")
		f.Changed = false
	}
	for _, sub := range c.Commands() {
		resetHelpFlags(sub)
	}
}

// commandGroups returns every command in the tree under root that has
// subcommands and neither Run nor RunE, root included.
func commandGroups(root *cobra.Command) []*cobra.Command {
	var groups []*cobra.Command
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasSubCommands() && c.Run == nil && c.RunE == nil {
			groups = append(groups, c)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	return groups
}

// argsFor returns the words after `cfg` that select c.
func argsFor(c *cobra.Command) []string {
	var words []string
	for ; c.HasParent(); c = c.Parent() {
		words = append([]string{c.Name()}, words...)
	}
	return words
}

func TestUnknownSubcommand_UnderAGroupFailsNamingNameAndGroup(t *testing.T) {
	cases := []struct {
		args  []string
		name  string
		group string
	}{
		{args: []string{"workflow", "nosuch"}, name: "nosuch", group: "cfg workflow"},
		{args: []string{"script", "get", "x"}, name: "get", group: "cfg script"},
		{args: []string{"automation", "notify-channel", "list"}, name: "notify-channel", group: "cfg automation"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			// Cobra alone accepts the name: it prints the group's help and
			// returns nil.
			_, err := runCobraOnly(t, tc.args...)
			require.NoError(t, err)

			out, err := runCfgChecked(t, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `unknown command "`+tc.name+`" for "`+tc.group+`"`)
			assert.Empty(t, out, "an unknown name must not print the group's help")
		})
	}
}

func TestUnknownSubcommand_EveryGroupRejectsAnUnknownName(t *testing.T) {
	// Execute adds cobra's default help and completion commands; add them here
	// too so the walk sees the `completion` group.
	rootCmd.InitDefaultHelpCmd()
	rootCmd.InitDefaultCompletionCmd()

	groups := commandGroups(rootCmd)
	var paths []string
	for _, g := range groups {
		paths = append(paths, g.CommandPath())
	}
	for _, want := range []string{"cfg", "cfg workflow", "cfg script", "cfg automation", "cfg steward refresh", "cfg completion"} {
		require.Contains(t, paths, want, "the walk must reach every command group")
	}

	const name = "no-such-subcommand"
	for _, g := range groups {
		t.Run(g.CommandPath(), func(t *testing.T) {
			_, err := runCfgChecked(t, append(argsFor(g), name)...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `unknown command "`+name+`" for "`+g.CommandPath()+`"`)
		})
	}
}

func TestUnknownSubcommand_GroupHelpIsUnchanged(t *testing.T) {
	for _, args := range [][]string{{"workflow"}, {"workflow", "--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			want, err := runCobraOnly(t, args...)
			require.NoError(t, err)

			got, err := runCfgChecked(t, args...)
			require.NoError(t, err)
			assert.Equal(t, want, got, "the group's help must be byte-identical to cobra's own")
			// Cobra's help header is the group's Long text, or its Short text
			// when Long is empty.
			header := workflowCmd.Long
			if header == "" {
				header = workflowCmd.Short
			}
			assert.Contains(t, got, header)
			for _, sub := range workflowCmd.Commands() {
				if sub.IsAvailableCommand() {
					assert.Contains(t, got, "\n  "+sub.Name()+" ", "help must list subcommand %q", sub.Name())
				}
			}
		})
	}
}

func TestUnknownSubcommand_SuggestsCloseNames(t *testing.T) {
	_, err := runCfgChecked(t, "workflow", "lsit")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "lsit" for "cfg workflow"`)
	assert.Contains(t, err.Error(), "Did you mean this?\n\tlist\n")
}

func TestUnknownSubcommand_RootErrorIsCobras(t *testing.T) {
	want, wantErr := runCobraOnly(t, "nosuch")
	require.Error(t, wantErr)

	got, err := runCfgChecked(t, "nosuch")
	require.Error(t, err)
	assert.Equal(t, wantErr.Error(), err.Error())
	assert.Equal(t, want, got)
	assert.Contains(t, err.Error(), `unknown command "nosuch" for "cfg"`)
}

func TestUnknownSubcommand_AcceptsWhatCobraResolves(t *testing.T) {
	// Each of these resolves to a runnable command, to cobra's own error, or to
	// a group with no further name word; the check must leave all of them to
	// cobra.
	for _, args := range [][]string{
		{},
		{"workflow"},
		{"workflow", "--help"},
		{"workflow", "-h"},
		{"workflow", "--help", "list"},
		{"workflow", "-o", "json"},
		{"workflow", "--output=json"},
		{"workflow", "--verbose"},
		{"workflow", "--bundle", "nosuch"},
		{"workflow", "-o", "nosuch"},
		{"workflow", "--bundle"},
		{"workflow", "list", "extra"},
		{"workflow", "trigger", "list"},
		{"script", "permissions", "--help"},
		{"version"},
		{"help", "workflow", "nosuch"},
		{"nosuch"},
		{"workflow", "--unknown-flag"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			assert.NoError(t, rejectUnknownSubcommand(rootCmd, args))
		})
	}
}

func TestUnknownSubcommand_NamesTheWordAfterFlags(t *testing.T) {
	for _, args := range [][]string{
		{"workflow", "-o", "json", "nosuch"},
		{"workflow", "--output", "json", "nosuch"},
		{"workflow", "--verbose", "nosuch"},
		{"workflow", "-v", "nosuch"},
		{"workflow", "nosuch", "--help"},
		{"workflow", "nosuch", "list"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := rejectUnknownSubcommand(rootCmd, args)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `unknown command "nosuch" for "cfg workflow"`)
		})
	}
}

func TestUnknownSubcommand_ExecuteRunsTheCheck(t *testing.T) {
	saved := os.Args
	os.Args = []string{"cfg", "workflow", "nosuch"}
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	t.Cleanup(func() {
		os.Args = saved
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})

	err := Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "nosuch" for "cfg workflow"`)
	assert.Empty(t, out.String())
}

func TestUnknownSubcommand_HelpWordAfterAGroupIsAnUnknownName(t *testing.T) {
	_, err := runCfgChecked(t, "workflow", "help")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "help" for "cfg workflow"`)

	// The root's help command still prints a group's help.
	want, err := runCobraOnly(t, "help", "workflow")
	require.NoError(t, err)
	got, err := runCfgChecked(t, "help", "workflow")
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Contains(t, got, workflowCmd.Long)
}
