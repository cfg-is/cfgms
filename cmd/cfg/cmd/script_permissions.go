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
	"slices"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// versionPermissions is the list state of one script or workflow version, as the
// permission list routes answer it.
type versionPermissions struct {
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

// scriptVersionPermissions is the data of GET and PUT
// /api/v1/scripts/{id}/versions/{version}/permissions.
//
//duplication:justified cmd/cfg/cmd/workflow_permissions.go -- the cobra declarations of the script kind's permissions commands parallel the workflow kind's with their own help, flags and paths; the request and print logic is shared (versionPermissionsCall, printVersionPermissions)
type scriptVersionPermissions struct {
	ScriptID string `json:"script_id"`
	versionPermissions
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

A run reaches the API only through the steward relay, which serves exactly
the run's scope, read from the lists when its command is dispatched. A script
runs only as a workflow script step, which gets only the items the workflow
version's list also holds (plus the basic set). Any permission you hold may be
on the list; a permission not on it is refused.`,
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
	if err := checkScriptRef("<id>", id, "--version", scriptPermsVersion); err != nil {
		return "", err
	}
	return scriptVersionPath(id, scriptPermsVersion, "/permissions"), nil
}

// scriptIDMaxBytes is the longest script id cfg sends, the same bound validateWorkflowName
// puts on a workflow name. It bounds the request path only; the library publish rule
// and the derived script-run workflow name (workflow.ScriptRunWorkflowName) are narrower
// and stay the controller's to enforce.
const scriptIDMaxBytes = 128

// scriptReservedDeviceNames are the Windows device names the config store refuses as
// the base name (before the first ".") of a key segment, in any letter case.
var scriptReservedDeviceNames = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// checkScriptID refuses a value that cannot be a script id, so a request path is never
// built from it: a dot segment or a separator would otherwise be cleaned out of the path
// by the router, which then answers a redirect for a path the user did not mean. what
// names the input in the message (a flag or an argument); the value is not echoed.
//
// The rule mirrors scriptRefNamesStoredObject and isReservedDeviceName
// (features/controller/api/handlers_runs.go), the controller's restatement of the config
// store's one-segment key rule, which cmd/cfg may not import; cfg also refuses the
// empty id and one longer than scriptIDMaxBytes. "." and ".." are refused by the dot
// rule, a backslash by the separator rule.
func checkScriptID(what, id string) error {
	base, _, _ := strings.Cut(id, ".")
	ok := id != "" && len(id) <= scriptIDMaxBytes &&
		!strings.ContainsRune(id, 0) && !strings.ContainsAny(id, `/\:*?<>|"`) &&
		id == strings.TrimFunc(id, unicode.IsSpace) &&
		!strings.HasPrefix(id, ".") && !strings.HasSuffix(id, ".") &&
		!slices.ContainsFunc(scriptReservedDeviceNames, func(n string) bool { return strings.EqualFold(base, n) })
	if !ok {
		return fmt.Errorf(`%s must be a script id: 1-%d bytes, no leading or trailing dot or whitespace, none of `+
			`/ \ : * ? < > | " or NUL, and not a Windows device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9) `+
			`before the first dot`, what, scriptIDMaxBytes)
	}
	return nil
}

// checkScriptVersion refuses a value that is not one exact script version. It mirrors
// isExactScriptVersion (features/controller/api/handlers_runs.go): the version parses,
// has no build metadata and is written as the parser writes it back (no leading "v").
// what names the input in the message; the value is not echoed.
func checkScriptVersion(what, version string) error {
	parsed, err := scriptmodule.ParseVersion(version)
	if err != nil || parsed.BuildMeta != "" || parsed.String() != version {
		return fmt.Errorf("%s must be an exact script version: MAJOR.MINOR.PATCH with an optional -prerelease, "+
			"no leading 'v' and no +build", what)
	}
	return nil
}

// checkScriptRef checks a script id and version before a request path is built from
// them; the error says nothing was sent.
func checkScriptRef(idWhat, id, versionWhat, version string) error {
	err := checkScriptID(idWhat, id)
	if err == nil {
		err = checkScriptVersion(versionWhat, version)
	}
	if err != nil {
		return fmt.Errorf("%w; nothing was sent", err)
	}
	return nil
}

// scriptIDArgs takes exactly one positional <id> and checks it as a script id before
// RunE runs, so no request is made for a value the controller cannot address.
func scriptIDArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	if err := checkScriptID("<id>", args[0]); err != nil {
		return fmt.Errorf("%w; nothing was sent", err)
	}
	return nil
}

// scriptVersionPath is the route of one script version with suffix, both segments
// escaped. Callers pass only an id and version that passed checkScriptRef.
func scriptVersionPath(id, version, suffix string) string {
	return "/api/v1/scripts/" + url.PathEscape(id) + "/versions/" + url.PathEscape(version) + suffix
}

// scriptPermissionsCall sends one request and decodes the list it answers.
func scriptPermissionsCall(client *APIClient, method, path string, body any) (*scriptVersionPermissions, error) {
	var v scriptVersionPermissions
	if err := versionPermissionsCall(client, method, path, body, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// versionPermissionsCall sends one request to a permission list route and decodes
// the list it answers into out.
func versionPermissionsCall(client *APIClient, method, path string, body, out any) error {
	data, err := automationCall(client, method, path, body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	return nil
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
	printVersionPermissions(w, "Script:", v.ScriptID, &v.versionPermissions)
}

// printVersionPermissions prints the list state of the version id names; label names
// its kind ("Script:", "Workflow:").
func printVersionPermissions(w io.Writer, label, id string, v *versionPermissions) {
	_, _ = fmt.Fprintf(w, "%-15s%s\n", label, escapeControl(id))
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
