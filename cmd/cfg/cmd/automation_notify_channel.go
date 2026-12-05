// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/logging"
)

// The notify channels of a tenant are the destinations the notify steps of a
// grant-started (restricted) workflow run may reach. The controller keeps only a
// hash and the scheme and host of a channel's URL, never the URL, because a webhook
// URL often carries a token. cfg follows suit: it sends the URL to the controller
// once and never prints it, and it scrubs it from any error text.

const automationNotifyChannelsPath = "/api/v1/automation/notify-channels"

var (
	automationNotifyName   string
	automationNotifyURL    string
	automationNotifyTenant string
)

var automationNotifyChannelCmd = &cobra.Command{
	Use:   "notify-channel",
	Short: "Register, list and remove the notify channels of a tenant",
	Long: `Manage the notify channels of a tenant: the only destinations a notify step of
an automation-started workflow run may reach. A run in tenant T delivers to a
channel registered in T and is refused for any other destination, including a
channel of a parent or sibling tenant.

The channel registry keeps the scheme and host of a channel for display and a
hash of the exact URL for matching. It does not store, log or return the URL, and
cfg never prints it. The workflow that names the channel does hold the URL as
written, and anyone who can read that workflow can read it.`,
}

var automationNotifyChannelAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Register a notify channel",
	Long: `Register a notify channel. The URL must be https, name a host, carry no user
information and contain no template; a workflow step must name it exactly. Adding
a channel needs a presence check.

The URL is sent to the controller once and is not shown again. It is visible in
your shell history and process list while the command runs; read it from a
variable or a secret store instead of typing it where others can see it.

Examples:
  cfg automation notify-channel add --name ops-alerts --channel-url "$OPS_ALERTS_URL"`,
	Args: cobra.NoArgs,
	RunE: runAutomationNotifyChannelAdd,
}

var automationNotifyChannelListCmd = &cobra.Command{
	Use:   "list",
	Short: "List notify channels",
	Args:  cobra.NoArgs,
	RunE:  runAutomationNotifyChannelList,
}

var automationNotifyChannelRemoveCmd = &cobra.Command{
	Use:   "remove <id>",
	Short: "Remove a notify channel",
	Args:  cobra.ExactArgs(1),
	RunE:  runAutomationNotifyChannelRemove,
}

func init() {
	add := automationNotifyChannelAddCmd.Flags()
	add.StringVar(&automationNotifyName, "name", "", "Channel name (required)")
	add.StringVar(&automationNotifyURL, "channel-url", "", "Channel URL, https only (required; never printed back)")
	add.StringVar(&automationNotifyTenant, "tenant", "", "Tenant the channel belongs to (required for a root-scoped caller)")
	_ = automationNotifyChannelAddCmd.MarkFlagRequired("name")
	_ = automationNotifyChannelAddCmd.MarkFlagRequired("channel-url")
	automationNotifyChannelListCmd.Flags().StringVar(&automationNotifyTenant, "tenant", "", "Tenant to list (root-scoped callers)")

	automationNotifyChannelCmd.AddCommand(automationNotifyChannelAddCmd, automationNotifyChannelListCmd, automationNotifyChannelRemoveCmd)
	automationCmd.AddCommand(automationNotifyChannelCmd)
}

// automationNotifyChannelRecord is a channel as the controller returns it.
type automationNotifyChannelRecord struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Display  string `json:"display"`
}

// withoutURLHash removes any url_hash member from the channel objects in data (a
// single channel, or a list under "channels"), so JSON output never shows the hash
// even if a controller returns it. Data that is not JSON is returned unchanged.
func withoutURLHash(data json.RawMessage) json.RawMessage {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return data
	}
	strip := func(v any) {
		if m, ok := v.(map[string]any); ok {
			delete(m, "url_hash")
		}
	}
	strip(doc)
	if m, ok := doc.(map[string]any); ok {
		if list, ok := m["channels"].([]any); ok {
			for _, c := range list {
				strip(c)
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}

// scrubChannelURL returns err with every occurrence of the channel URL removed from
// its text, so a rendered error can never carry the URL back to the terminal.
func scrubChannelURL(err error, channelURL string) error {
	if err == nil || channelURL == "" {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), channelURL, "<url>"))
}

func runAutomationNotifyChannelAdd(cmd *cobra.Command, _ []string) error {
	name, channelURL := automationNotifyName, automationNotifyURL
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("--name must not be empty")
	}
	if channelURL == "" {
		return fmt.Errorf("--channel-url must not be empty")
	}
	body := map[string]any{"name": name, "url": channelURL}
	if automationNotifyTenant != "" {
		body["tenant_id"] = automationNotifyTenant
	}
	client, err := getAutomationClient()
	if err != nil {
		return scrubChannelURL(err, channelURL)
	}
	data, err := automationCall(client, http.MethodPost, automationNotifyChannelsPath, body)
	if err != nil {
		return scrubChannelURL(fmt.Errorf("failed to add notify channel: %w", err), channelURL)
	}
	if automationJSON() {
		return printAutomationJSON(cmd, withoutURLHash(data))
	}
	var ch automationNotifyChannelRecord
	if err := json.Unmarshal(data, &ch); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Notify channel %s (%s) registered for tenant %s: %s\n",
		escapeControl(ch.ID), escapeControl(ch.Name), escapeControl(ch.TenantID), escapeControl(ch.Display))
	return nil
}

// fetchNotifyChannels reads the channel list. printed reports that the whole
// response was already written as JSON, so the caller has nothing left to render.
func fetchNotifyChannels(cmd *cobra.Command) (channels []automationNotifyChannelRecord, printed bool, err error) {
	client, err := getAutomationClient()
	if err != nil {
		return nil, false, err
	}
	path := automationNotifyChannelsPath
	if automationNotifyTenant != "" {
		path += "?tenant=" + url.QueryEscape(automationNotifyTenant)
	}
	data, err := automationCall(client, http.MethodGet, path, nil)
	if err != nil {
		return nil, false, fmt.Errorf("failed to list notify channels: %w", err)
	}
	if automationJSON() {
		return nil, true, printAutomationJSON(cmd, withoutURLHash(data))
	}
	var list struct {
		Channels []automationNotifyChannelRecord `json:"channels"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, false, fmt.Errorf("failed to parse response: %w", err)
	}
	return list.Channels, false, nil
}

func runAutomationNotifyChannelList(cmd *cobra.Command, _ []string) error {
	channels, printed, err := fetchNotifyChannels(cmd)
	if printed || err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if len(channels) == 0 {
		_, _ = fmt.Fprintln(out, "No notify channels found.")
		return nil
	}
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "ID\tNAME\tTENANT\tDESTINATION")
	for _, c := range channels {
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", escapeControl(c.ID), escapeControl(c.Name),
			escapeControl(c.TenantID), escapeControl(c.Display))
	}
	return table.Flush()
}

func runAutomationNotifyChannelRemove(cmd *cobra.Command, args []string) error {
	id := args[0]
	// PathEscape leaves "." and ".." alone, which would address a parent route.
	if id == "" || id == "." || id == ".." {
		return fmt.Errorf("invalid notify channel id %q", logging.SanitizeLogValue(id))
	}
	client, err := getAutomationClient()
	if err != nil {
		return err
	}
	data, err := automationCall(client, http.MethodDelete, automationNotifyChannelsPath+"/"+url.PathEscape(id), nil)
	if err != nil {
		return fmt.Errorf("failed to remove notify channel: %w", err)
	}
	if automationJSON() {
		return printAutomationJSON(cmd, data)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed notify channel %s.\n", escapeControl(id))
	return nil
}
