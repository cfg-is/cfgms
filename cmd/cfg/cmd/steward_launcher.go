// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	stewardLauncherSteward    string
	stewardLauncherTenant     string
	stewardLauncherJSONOutput bool
)

// stewardLauncherCmd groups the launcher rollout verbs. A launcher rollout is a
// declaration on one steward or one tenant; each steward places the declared launcher
// itself when the config arrives and on each convergence tick.
var stewardLauncherCmd = &cobra.Command{
	Use:   "launcher",
	Short: "Roll out, halt and roll back a steward launcher",
	Long: `Declare which launcher (cfgms-steward-launcher) stewards run.

A launcher rollout writes a declaration on one steward (--steward) or on one tenant
(--tenant). Each steward fetches, verifies and places the declared launcher itself
when the config arrives and on each convergence tick. Only a launcher version that is
published and approved can be declared.

Follow progress with 'cfg steward status <id>' (the Launcher and Launcher change
lines) or the Launcher columns of the web fleet view.`,
}

var stewardLauncherShowCmd = &cobra.Command{
	Use:   "show (--steward ID | --tenant ID)",
	Short: "Show the launcher declaration stored on a steward or tenant",
	Long: `Show the launcher declaration stored at exactly one level.

This is the declaration written on that steward or tenant, not the value a steward
inherits from its tenants.

Examples:
  cfg steward launcher show --steward steward-abc123
  cfg steward launcher show --tenant acme-corp --json`,
	Args: cobra.NoArgs,
	RunE: runStewardLauncherShow,
}

var stewardLauncherRolloutCmd = &cobra.Command{
	Use:   "rollout <version> (--steward ID | --tenant ID)",
	Short: "Declare an approved launcher version on a steward or tenant",
	Long: `Declare an approved launcher version on one steward or one tenant.

The launcher downgrade authorization is off: a steward running a newer launcher keeps
it. Requires installer:dispatch:steward and, from a person, a passkey tap.

Examples:
  cfg steward launcher rollout v1.5.0 --steward steward-abc123
  cfg steward launcher rollout v1.5.0 --tenant acme-corp`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardLauncherRollout,
}

var stewardLauncherHaltCmd = &cobra.Command{
	Use:   "halt (--steward ID | --tenant ID)",
	Short: "Remove the launcher declaration from a steward or tenant",
	Long: `Remove the launcher declaration stored on one steward or one tenant.

Stewards under that level no longer place the removed version, now or when they
reconnect. A change a steward already placed finishes or rolls back as usual, and
stewards keep the launcher they run; nothing is reverted. A declaration at another
level (a parent tenant or the steward's own) still applies. Requires
installer:dispatch:steward; no passkey tap.

Examples:
  cfg steward launcher halt --tenant acme-corp`,
	Args: cobra.NoArgs,
	RunE: runStewardLauncherHalt,
}

var stewardLauncherRollbackCmd = &cobra.Command{
	Use:   "rollback <version> (--steward ID | --tenant ID)",
	Short: "Declare an older approved launcher version and authorize the downgrade",
	Long: `Declare an approved launcher version on one steward or one tenant and authorize
stewards to place it even when it is older than the launcher they run
(allow_launcher_downgrade). The steward binary's own allow_downgrade is not changed.
The level must already declare a launcher and the version must be older than the
declared one; anything else is a rollout ("cfg steward launcher rollout").
Requires installer:dispatch:steward; no passkey tap.

Examples:
  cfg steward launcher rollback v1.4.0 --steward steward-abc123`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardLauncherRollback,
}

func init() {
	for _, c := range []*cobra.Command{stewardLauncherShowCmd, stewardLauncherRolloutCmd, stewardLauncherHaltCmd, stewardLauncherRollbackCmd} {
		addStewardConnFlags(stewardTLSInsecureUsage, c)
		c.Flags().StringVar(&stewardLauncherSteward, "steward", "", "Steward ID to write or read")
		c.Flags().StringVar(&stewardLauncherTenant, "tenant", "", "Tenant ID to write or read")
		c.Flags().BoolVar(&stewardLauncherJSONOutput, "json", false, "Emit JSON output instead of human-readable text")
		c.MarkFlagsMutuallyExclusive("steward", "tenant")
		c.MarkFlagsOneRequired("steward", "tenant")
		stewardLauncherCmd.AddCommand(c)
	}
	stewardCmd.AddCommand(stewardLauncherCmd)
}

// launcherTarget returns the request naming the one level the flags select.
func launcherTarget(version string) (*APILauncherRolloutRequest, error) {
	if (stewardLauncherSteward == "") == (stewardLauncherTenant == "") {
		return nil, errors.New("exactly one of --steward or --tenant is required")
	}
	return &APILauncherRolloutRequest{StewardID: stewardLauncherSteward, TenantID: stewardLauncherTenant, Version: version}, nil
}

func runStewardLauncherShow(_ *cobra.Command, _ []string) error {
	target, err := launcherTarget("")
	if err != nil {
		return err
	}
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	result, err := client.GetLauncherRollout(context.Background(), target.StewardID, target.TenantID)
	if err != nil {
		return err
	}
	return printLauncherRollout(result, "")
}

func runStewardLauncherRollout(_ *cobra.Command, args []string) error {
	return runStewardLauncherWrite(args[0], "Launcher rollout declared", (*APIClient).StartLauncherRollout)
}

// launcherHaltedHeadline is what cfg prints after a halt: what the stewards under
// the halted level do from then on.
const launcherHaltedHeadline = "Launcher rollout halted. Stewards under this level no longer place the removed version, now or when they reconnect.\n" +
	"A change a steward already placed finishes or rolls back as usual, and stewards keep the launcher they run;\n" +
	"a declaration at another level (a parent tenant or the steward's own) still applies."

func runStewardLauncherHalt(_ *cobra.Command, _ []string) error {
	return runStewardLauncherWrite("", launcherHaltedHeadline, (*APIClient).HaltLauncherRollout)
}

func runStewardLauncherRollback(_ *cobra.Command, args []string) error {
	return runStewardLauncherWrite(args[0], "Launcher rollback declared (launcher downgrade authorized)", (*APIClient).RollbackLauncher)
}

// runStewardLauncherWrite sends one launcher rollout write for the level the flags
// select and prints the declaration stored after it.
func runStewardLauncherWrite(version, done string, call func(*APIClient, context.Context, *APILauncherRolloutRequest) (*APILauncherRollout, error)) error {
	target, err := launcherTarget(version)
	if err != nil {
		return err
	}
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	result, err := call(client, context.Background(), target)
	if err != nil {
		return err
	}
	return printLauncherRollout(result, done)
}

// printLauncherRollout prints the declaration as JSON with --json (or the global
// --output json), otherwise as labelled lines under an optional headline.
func printLauncherRollout(d *APILauncherRollout, headline string) error {
	if stewardLauncherJSONOutput || output == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	}
	if headline != "" {
		fmt.Println(headline)
	}
	if d.StewardID != "" {
		fmt.Printf("Steward:          %s\n", sanitizeTerminal(d.StewardID))
	} else {
		fmt.Printf("Tenant:           %s\n", sanitizeTerminal(d.TenantID))
	}
	if !d.Declared {
		fmt.Println("Launcher:         (no declaration at this level)")
		return nil
	}
	fmt.Printf("Launcher:         %s\n", sanitizeTerminal(d.Version))
	fmt.Printf("Allow downgrade:  %t\n", d.AllowDowngrade)
	return nil
}
