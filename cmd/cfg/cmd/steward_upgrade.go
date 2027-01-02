// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// upgradeWaitPollInterval is the delay between upgrade status polls in the --wait loop.
// Overridable in tests to avoid real sleeps.
var upgradeWaitPollInterval = 5 * time.Second

var (
	stewardUpgradeVersion     string
	stewardUpgradePlatform    string
	stewardUpgradeArch        string
	stewardUpgradeWait        bool
	stewardUpgradeWaitTimeout time.Duration
	stewardUpgradeID          string
	stewardUpgradeToVersion   string
	stewardUpgradeJSONOutput  bool
)

// stewardUpgradeCmd dispatches a steward binary upgrade to matching stewards.
var stewardUpgradeCmd = &cobra.Command{
	Use:   "upgrade <selector>",
	Short: "Upgrade steward binary on matching hosts",
	Long: `Dispatch a steward binary upgrade to all stewards matching the selector.

The selector identifies which stewards receive the upgrade command; a
deregistered or revoked one never does. The upgrade
is dispatched asynchronously by default; use --wait to block until completion.

A selector that matches more than one steward requires --yes (or interactive
confirmation) before the upgrade is dispatched.

Examples:
  # Exact hostname (bare token) — single-host, no confirmation prompt
  cfg steward upgrade web-01 --version v0.5.12

  # Hostname glob — all hosts starting with 'web-' (must quote; requires --yes)
  cfg steward upgrade 'web-*' --version v0.5.12 --yes

  # Exact hostname in a child tenant
  cfg steward upgrade acme-corp/web-01 --version v0.5.12

  # All stewards in a child tenant (must quote for /all; requires --yes)
  cfg steward upgrade 'acme-corp/os:linux' --version v0.5.12 --yes

  # Attribute filter with --wait
  cfg steward upgrade 'tag:prod' --version v0.5.12 --wait --yes

  # Explicit steward ID with platform override
  cfg steward upgrade id:steward-abc123 --version v0.5.12 --platform linux --arch amd64

  # JSON output keyed by hostname#steward-id
  cfg steward upgrade 'os:linux' --version v0.5.12 --yes --json`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardUpgrade,
}

// stewardUpgradeStatusCmd shows per-steward upgrade status.
var stewardUpgradeStatusCmd = &cobra.Command{
	Use:   "status [selector]",
	Short: "Show upgrade status for stewards",
	Long: `Display per-steward upgrade status.

Pass a selector positional argument to query the most recent upgrade status for
each matching steward, or use --upgrade-id to query a specific upgrade record.

Examples:
  # Show status for a specific upgrade record
  cfg steward upgrade status --upgrade-id abc123-upgrade-id

  # Exact hostname (bare token) — most recent upgrade status for that host
  cfg steward upgrade status web-01

  # Hostname glob — status for all matching hosts (must quote)
  cfg steward upgrade status 'web-*'

  # Explicit steward ID
  cfg steward upgrade status id:steward-abc123`,
	RunE: runStewardUpgradeStatus,
}

// stewardUpgradeRollbackCmd rolls back a dispatched upgrade.
var stewardUpgradeRollbackCmd = &cobra.Command{
	Use:   "rollback",
	Short: "Roll back a dispatched upgrade",
	Long: `Dispatch the steward of an upgrade back to the version it ran before that upgrade.

Requires --upgrade-id to identify the upgrade record. Without --to-version the
target is the version the steward reported running when that upgrade was
dispatched. When the record holds no such version (for example because the
steward had not reported one), or the same version that the upgrade dispatched,
the request is refused and --to-version must name the target.

The target binary must be published and approved. The command prints the ID and
status of the new upgrade record it creates.

By default a steward refuses a target that is not newer than the version it
runs. This command does not change that, so it does not by itself bring a
steward back to an older version.

Examples:
  # Roll back to the version the steward ran before the upgrade
  cfg steward upgrade rollback --upgrade-id abc123-upgrade-id

  # Roll back to a specific version
  cfg steward upgrade rollback --upgrade-id abc123-upgrade-id --to-version v0.5.10`,
	RunE: runStewardUpgradeRollback,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func runStewardUpgrade(cmd *cobra.Command, args []string) error {
	if stewardUpgradeVersion == "" {
		return fmt.Errorf("required flag --version was not set")
	}

	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveActionTargets(context.Background(), client, selector)
	if err != nil {
		return err
	}
	if err := confirmMultiHost(matches, stewardYes); err != nil {
		return err
	}

	req := &APIDispatchUpgradeRequest{
		Selector: selector,
		Version:  stewardUpgradeVersion,
		Platform: stewardUpgradePlatform,
		Arch:     stewardUpgradeArch,
	}

	result, err := client.DispatchUpgrade(context.Background(), req)
	if err != nil {
		return err
	}

	if stewardUpgradeJSONOutput {
		return emitKeyedDispatchOutput(matches, map[string]interface{}{
			"upgrade_id":    result.UpgradeID,
			"steward_count": result.StewardCount,
		})
	}

	fmt.Printf("Upgrade id: %s\n", result.UpgradeID)
	fmt.Printf("Dispatched to: %d stewards\n", result.StewardCount)

	if stewardUpgradeWait {
		return waitForUpgrade(context.Background(), client, result.UpgradeID, stewardUpgradeWaitTimeout)
	}

	return nil
}

func runStewardUpgradeStatus(_ *cobra.Command, args []string) error {
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	var statusResp *APIUpgradeStatusResponse

	switch {
	case stewardUpgradeID != "":
		statusResp, err = client.GetUpgradeStatus(context.Background(), stewardUpgradeID)
	case len(args) > 0:
		statusResp, err = client.ListUpgradeStatusBySelector(context.Background(), args[0])
	default:
		return fmt.Errorf("requires a selector argument or --upgrade-id flag")
	}

	if err != nil {
		return err
	}

	if len(statusResp.Stewards) == 0 {
		fmt.Println("No upgrade records found.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "STEWARD\tVERSION\tSTATUS\tCOMPLETED_AT"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "-------\t-------\t------\t------------"); err != nil {
		return err
	}
	for _, s := range statusResp.Stewards {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Device, s.Version, s.Status, s.CompletedAt); err != nil {
			return err
		}
	}
	return w.Flush()
}

func runStewardUpgradeRollback(_ *cobra.Command, _ []string) error {
	if stewardUpgradeID == "" {
		return fmt.Errorf("rollback requires --upgrade-id; --to-version only names the target version")
	}

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	req := &APIRollbackRequest{
		Version: stewardUpgradeToVersion,
	}

	result, err := client.RollbackUpgrade(context.Background(), stewardUpgradeID, req)
	if err != nil {
		return err
	}

	fmt.Printf("Upgrade id: %s\n", result.UpgradeID)
	fmt.Printf("Status: %s\n", result.Status)
	return nil
}

// ---------------------------------------------------------------------------
// Wait / polling
// ---------------------------------------------------------------------------

// isUpgradeTerminal returns true when the per-steward status is a terminal state.
func isUpgradeTerminal(status string) bool {
	return status == "committed" || status == "rolled_back" || status == "failed"
}

// allUpgradeTerminal returns true when every steward in the status response has
// reached a terminal state.
func allUpgradeTerminal(stewards []APIUpgradeStewardStatus) bool {
	for _, s := range stewards {
		if !isUpgradeTerminal(s.Status) {
			return false
		}
	}
	return true
}

// waitForUpgrade polls GET /api/v1/stewards/upgrade/{upgradeID} every
// upgradeWaitPollInterval until all stewards reach a terminal state or the
// timeout elapses. Aborts immediately on the first 401 or 403 response.
// Returns non-nil error if any steward reached failed or rolled_back.
func waitForUpgrade(ctx context.Context, client *APIClient, upgradeID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)

	for {
		// GetUpgradeStatusWithHTTPStatus returns a non-nil error for 401/403,
		// causing an immediate abort without retry — satisfying the AC requirement.
		statusResp, _, err := client.GetUpgradeStatusWithHTTPStatus(ctx, upgradeID)
		if err != nil {
			return err
		}

		if allUpgradeTerminal(statusResp.Stewards) {
			return printUpgradeSummary(statusResp.Stewards)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for upgrade %s", timeout, upgradeID)
		}

		pending := countNonTerminal(statusResp.Stewards)
		fmt.Printf("Waiting... %d of %d stewards still in progress\n", pending, len(statusResp.Stewards))

		select {
		case <-time.After(upgradeWaitPollInterval):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// countNonTerminal returns the number of stewards that have not yet reached a
// terminal state.
func countNonTerminal(stewards []APIUpgradeStewardStatus) int {
	n := 0
	for _, s := range stewards {
		if !isUpgradeTerminal(s.Status) {
			n++
		}
	}
	return n
}

// printUpgradeSummary prints a tabular DEVICE/STATUS summary and returns an
// error if any steward reached failed or rolled_back.
func printUpgradeSummary(stewards []APIUpgradeStewardStatus) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "DEVICE\tSTATUS"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "------\t------"); err != nil {
		return err
	}
	var hasFailure bool
	for _, s := range stewards {
		if _, err := fmt.Fprintf(w, "%s\t%s\n", s.Device, s.Status); err != nil {
			return err
		}
		if s.Status == "failed" || s.Status == "rolled_back" {
			hasFailure = true
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if hasFailure {
		return fmt.Errorf("one or more stewards reached a failed or rolled_back state")
	}
	return nil
}
