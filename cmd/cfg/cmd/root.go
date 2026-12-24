// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/cfgis/cfgms/pkg/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var (
	// Global flags
	verbose bool
	output  string

	// Admin bundle flags (persistent — available to all subcommands)
	bundlePath string
	noBundle   bool
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:     "cfg",
	Version: version.Info(),
	Short:   "CFGMS Configuration Management CLI",
	Long: `cfg is the command-line interface for CFGMS (Config Management System).
It provides tools for comparing, validating, and managing configuration files
across different environments and versions.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() error {
	return execute(rootCmd, os.Args[1:])
}

// execute runs root with args after rejectUnknownSubcommand has accepted them.
func execute(root *cobra.Command, args []string) error {
	if err := rejectUnknownSubcommand(root, args); err != nil {
		return err
	}
	root.SetArgs(args)
	return root.Execute()
}

// rejectUnknownSubcommand returns an `unknown command "<name>" for "<group>"`
// error when args resolve to a command group (a command with subcommands and
// neither Run nor RunE) and still hold a word that names none of its
// subcommands. Cobra rejects such a word only under the root command; under any
// other group it prints the group's help and returns nil, so a mistyped or
// removed verb would otherwise succeed. The check runs before cobra dispatches
// and changes no command, so `cfg <group>` and `cfg <group> --help` keep their
// exact help output and exit status. It returns nil when the args resolve to a
// runnable command or when cobra's Find rejects them, and cobra then handles them
// as before. As under the root, the unknown name is reported before a flag error
// in the same args.
func rejectUnknownSubcommand(root *cobra.Command, args []string) error {
	// Cobra adds these on Execute; adding them first lets the check see the
	// `completion` group. Both calls are idempotent.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd(args...)

	cmd, rest, err := root.Find(args)
	if err != nil || cmd == nil || cmd.Runnable() || !cmd.HasSubCommands() {
		return nil
	}
	words := subcommandWords(cmd, rest)
	if len(words) == 0 {
		return nil
	}
	return fmt.Errorf("unknown command %q for %q%s", words[0], cmd.CommandPath(), subcommandSuggestions(cmd, words[0]))
}

// subcommandWords returns the words in args that are neither flags nor flag
// values: the candidates cobra's Find tried as the next subcommand name. It
// follows cobra's own unexported stripFlags (command.go in
// github.com/spf13/cobra, the version go.mod pins) rule for rule, so the first
// word is exactly the name Find could not match.
func subcommandWords(cmd *cobra.Command, args []string) []string {
	flags := cmd.Flags()
	var words []string
	for i := 0; i < len(args); i++ {
		s := args[i]
		switch {
		case s == "--":
			return words
		case flagTakesNextWord(flags, s):
			i++ // the next word is the flag's value
		case s != "" && !strings.HasPrefix(s, "-"):
			words = append(words, s)
		}
	}
	return words
}

// flagTakesNextWord reports whether s is a '--flag' or '-f' whose value is the
// next word. An undefined flag counts as taking a value, as in cobra's
// stripFlags.
func flagTakesNextWord(flags *pflag.FlagSet, s string) bool {
	if strings.Contains(s, "=") {
		return false
	}
	if strings.HasPrefix(s, "--") {
		return !hasNoOptDefVal(flags.Lookup(s[2:]))
	}
	return len(s) == 2 && s[0] == '-' && !hasNoOptDefVal(flags.ShorthandLookup(s[1:]))
}

// hasNoOptDefVal reports whether f is a defined flag that takes no value word,
// such as a boolean flag.
func hasNoOptDefVal(f *pflag.Flag) bool {
	return f != nil && f.NoOptDefVal != ""
}

// subcommandSuggestions renders the "Did you mean this?" block cobra appends to
// an unknown top-level command, for an unknown name under group.
func subcommandSuggestions(group *cobra.Command, name string) string {
	if group.DisableSuggestions {
		return ""
	}
	if group.SuggestionsMinimumDistance <= 0 {
		group.SuggestionsMinimumDistance = 2
	}
	suggestions := group.SuggestionsFor(name)
	if len(suggestions) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n\nDid you mean this?\n")
	for _, s := range suggestions {
		_, _ = fmt.Fprintf(&sb, "\t%v\n", s)
	}
	return sb.String()
}

func init() {
	// Global flags
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().StringVarP(&output, "output", "o", "text", "output format (text, json, html, unified, side-by-side, markdown)")

	// Admin bundle flags for mTLS authentication
	rootCmd.PersistentFlags().StringVar(&bundlePath, "bundle", "", "Path to admin bundle file for mTLS auth; used instead of a stored session, and an error when the file is missing. A non-empty CFGMS_ADMIN_BUNDLE names the bundle the same way (--bundle wins over it). Cannot be combined with --no-bundle or with an empty CFGMS_ADMIN_BUNDLE (CFGMS_ADMIN_BUNDLE=\"\" opts out of bundles; a command without --bundle then uses the stored session): the bundle lookup refuses the combination with an error that names both")
	rootCmd.PersistentFlags().BoolVar(&noBundle, "no-bundle", false, "Skip admin bundle auto-discovery and the active session (most commands will then fail — no fallback credential exists). Cannot be combined with --bundle: the bundle lookup refuses the combination with an error that names both")

	// Add subcommands
	rootCmd.AddCommand(diffCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(regcodeCmd)
	rootCmd.AddCommand(tokenCmd)
	rootCmd.AddCommand(tenantCmd)
	rootCmd.AddCommand(registrationCmd)
	rootCmd.AddCommand(controllerCmd)
	rootCmd.AddCommand(traceCmd)
	rootCmd.AddCommand(storageCmd)
	rootCmd.AddCommand(stewardCmd)
	rootCmd.AddCommand(workflowCmd)
	rootCmd.AddCommand(configCmd)
	rootCmd.AddCommand(installerCmd)
	rootCmd.AddCommand(moduleCmd)
	rootCmd.AddCommand(connectionsCmd)
	rootCmd.AddCommand(connectCmd)
	rootCmd.AddCommand(disconnectCmd)
	rootCmd.AddCommand(jobCmd)
	rootCmd.AddCommand(reportCmd)
	rootCmd.AddCommand(webAuthnCmd)
	rootCmd.AddCommand(authenticatorCmd)
	rootCmd.AddCommand(accountCmd)
	rootCmd.AddCommand(loginCmd)
}

// versionCmd represents the version command
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version information",
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Printf("cfg %s\n", version.Info())
		cmd.Println("CFGMS Configuration Management System")
	},
}
