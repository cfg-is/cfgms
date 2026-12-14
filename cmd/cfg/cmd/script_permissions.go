// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

// scriptVersionPermissions is the data of GET and PUT
// /api/v1/scripts/{id}/versions/{version}/permissions.
type scriptVersionPermissions struct {
	ScriptID     string   `json:"script_id"`
	Version      string   `json:"version"`
	State        string   `json:"state"`
	Items        []string `json:"items"`
	BasicSet     []string `json:"basic_set"`
	Effective    []string `json:"effective"`
	SetBy        string   `json:"set_by,omitempty"`
	SetAt        string   `json:"set_at,omitempty"`
	Revision     int64    `json:"revision"`
	ApprovalHash string   `json:"approval_hash"`
}

var (
	scriptPermsVersion string
	scriptPermsItems   []string
	scriptPermsNone    bool
)

var scriptPermissionsCmd = &cobra.Command{
	Use:   "permissions",
	Short: "Show or set the permission list of a script version",
	Long: `Each script version carries a list of the permissions it may use: existing
permission ids (API actions and steward actions). A person sets the list; a
version whose list nobody set ("received": library sync, MSP share-down,
import, or never edited) has the script basic set only, which today holds no
API permission.

A direct run of a version gets its list as the relay scope of the run. The
controller relay still refuses some permissions to every script run whatever
the list says. Automation (grants, triggers) never runs a version whose list
holds a permission beyond the basic set.`,
}

var scriptPermissionsShowCmd = &cobra.Command{
	Use:   "show <id> --version <version>",
	Short: "Show the permission list of a script version",
	Long: `Show the permission list of a script version in your tenant's library or one
shared down from an ancestor tenant: its state (edited or received), the items
a person set, the basic set, the effective list, who set it (not shown for a
list an ancestor tenant owns), its revision and the version's approval hash.

Examples:
  cfg script permissions show backup-all --version 1.2.0`,
	Args: cobra.ExactArgs(1),
	RunE: runScriptPermissionsShow,
}

var scriptPermissionsSetCmd = &cobra.Command{
	Use:   "set <id> --version <version> (--item <permission> [--item ...] | --none)",
	Short: "Set the permission list of a script version",
	Long: `Replace the permission list of a script version in your tenant's library.
cfg reads the version first and sends its approval hash and the list's revision,
so the change is refused if the version or the list changed in between.

Every permission you add must be one you hold. Permissions already on the list
of that version may stay, so you can narrow a list someone else set. --none
sets an empty list. Setting the list needs a presence check.

Examples:
  cfg script permissions set backup-all --version 1.2.0 --item steward:read-scripts
  cfg script permissions set backup-all --version 1.2.0 --none`,
	Args: cobra.ExactArgs(1),
	RunE: runScriptPermissionsSet,
}

func init() {
	for _, c := range []*cobra.Command{scriptPermissionsShowCmd, scriptPermissionsSetCmd} {
		c.Flags().StringVar(&scriptLibURL, "url", "", "Controller API URL")
		c.Flags().BoolVar(&scriptLibTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&scriptLibServerName, "server-name", "", "Override TLS server name for certificate verification")
		c.Flags().StringVar(&scriptPermsVersion, "version", "", "Script version (required)")
		_ = c.MarkFlagRequired("version")
	}
	scriptPermissionsSetCmd.Flags().StringArrayVar(&scriptPermsItems, "item", nil, "Permission id to put on the list (repeatable)")
	scriptPermissionsSetCmd.Flags().BoolVar(&scriptPermsNone, "none", false, "Set an empty list")
	scriptPermissionsCmd.AddCommand(scriptPermissionsShowCmd, scriptPermissionsSetCmd)
	scriptCmd.AddCommand(scriptPermissionsCmd)
}

func scriptPermissionsPath(id string) (string, error) {
	if scriptPermsVersion == "" {
		return "", errors.New("--version is required")
	}
	return "/api/v1/scripts/" + url.PathEscape(id) + "/versions/" + url.PathEscape(scriptPermsVersion) + "/permissions", nil
}

// scriptPermissionsCall sends one request and decodes the list it answers.
func scriptPermissionsCall(client *APIClient, method, path string, body any) (*scriptVersionPermissions, error) {
	data, err := automationCall(client, method, path, body)
	if err != nil {
		return nil, err
	}
	var v scriptVersionPermissions
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &v, nil
}

func runScriptPermissionsShow(cmd *cobra.Command, args []string) error {
	path, err := scriptPermissionsPath(args[0])
	if err != nil {
		return err
	}
	client, err := getScriptLibClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	v, err := scriptPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	printScriptPermissions(cmd.OutOrStdout(), v)
	return nil
}

func runScriptPermissionsSet(cmd *cobra.Command, args []string) error {
	if scriptPermsNone == (len(scriptPermsItems) > 0) {
		return errors.New("give either --item (one or more) or --none")
	}
	path, err := scriptPermissionsPath(args[0])
	if err != nil {
		return err
	}
	client, err := getScriptLibClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	current, err := scriptPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	items := append([]string{}, scriptPermsItems...)
	v, err := scriptPermissionsCall(client, http.MethodPut, path, map[string]any{
		"items": items, "approval_hash": current.ApprovalHash, "revision": current.Revision,
	})
	if err != nil {
		return err
	}
	printScriptPermissions(cmd.OutOrStdout(), v)
	return nil
}

func permissionListText(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	escaped := make([]string, len(items))
	for i, it := range items {
		escaped[i] = escapeControl(it)
	}
	return strings.Join(escaped, ", ")
}

func printScriptPermissions(w io.Writer, v *scriptVersionPermissions) {
	_, _ = fmt.Fprintf(w, "Script:        %s\n", escapeControl(v.ScriptID))
	_, _ = fmt.Fprintf(w, "Version:       %s\n", escapeControl(v.Version))
	_, _ = fmt.Fprintf(w, "State:         %s\n", escapeControl(v.State))
	_, _ = fmt.Fprintf(w, "Items:         %s\n", permissionListText(v.Items))
	_, _ = fmt.Fprintf(w, "Basic set:     %s\n", permissionListText(v.BasicSet))
	_, _ = fmt.Fprintf(w, "Effective:     %s\n", permissionListText(v.Effective))
	if v.SetBy != "" {
		_, _ = fmt.Fprintf(w, "Set by:        %s at %s\n", escapeControl(v.SetBy), escapeControl(v.SetAt))
	}
	_, _ = fmt.Fprintf(w, "Revision:      %d\n", v.Revision)
	_, _ = fmt.Fprintf(w, "Approval hash: %s\n", escapeControl(v.ApprovalHash))
}
