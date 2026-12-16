// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/spf13/cobra"

	wfpkg "github.com/cfgis/cfgms/features/workflow"
)

// workflowVersionPermissions is the data of GET and PUT
// /api/v1/workflows/{id}/versions/{version}/permissions. ContentHash is the
// canonical content hash of the version the list is bound to.
type workflowVersionPermissions struct {
	WorkflowID string `json:"workflow_id"`
	versionPermissions
	ContentHash string `json:"content_hash"`
}

var (
	workflowPermsVersion     string
	workflowPermsItems       []string
	workflowPermsContentHash string
)

var workflowPermissionsCmd = &cobra.Command{
	Use:   "permissions",
	Short: "Show or set the permission list of a workflow version",
	Long: `Each workflow version carries a list of the permissions it may use: existing
permission ids. A person sets the list; a run of the version never does more
than its list. Before any step runs, the controller checks every step against it:

  sequential, parallel, conditional, delay, for, while, foreach, switch, try,
  break, continue, barrier, semaphore, lock, waitgroup, fanout, fanin,
  transform                          always run (control flow)
  script                             always runs; its relay gets the items on
                                     both the script version's list and this
                                     version's list, plus the script basic set
  set_ha_role                        needs steward:write-config
  move_resource_to_cluster           needs steward:write-config and
                                     cluster:write-policy
  workflow, composite, error_workflow     need workflow:execute (the child
                                          workflow runs under its own list)
  query_ring_health                  needs steward:list
  task                               needs workflow:run-module
  http, api, webhook                 need workflow:call-external
  notify                             needs workflow:notify
  approval                           needs workflow:create-approval

A version whose list nobody set ("received": library sync, MSP share-down,
import, or never edited) has no list: it runs script steps and control flow,
and nothing else. A version an MSP shares down keeps the list the MSP set on
it; only the owner tenant sets it.`,
}

var workflowPermissionsShowCmd = &cobra.Command{
	Use:   "show <id> --version <version>",
	Short: "Show the permission list of a workflow version",
	Long: `Show the permission list of a workflow version in your tenant's library or
one shared down from an ancestor tenant: its state (edited or received), the
items a person set, who set it (not shown for a list an ancestor tenant owns),
its revision, and the version's content and approval hashes.

Examples:
  cfg workflow permissions show promote-hv-role --version 1.0.0 --url=https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowPermissionsShow,
}

var workflowPermissionsSetCmd = &cobra.Command{
	Use:   "set <id> --version <version> [--permission <id> ...] [--content-hash <hash>]",
	Short: "Set the permission list of a workflow version",
	Long: `Replace the permission list of a workflow version in your tenant's library.
cfg reads the version first and sends its approval hash and the list's
revision, so the change is refused if the version or the list changed in
between. With --content-hash, cfg also refuses unless the version still holds
the content you reviewed (the content_hash "show" prints).

Every permission you add must be one you hold. Permissions already on the list
of that version may stay. Without --permission the list is set empty, which
still marks the version as edited. Setting the list needs a presence check.

Examples:
  cfg workflow permissions set promote-hv-role --version 1.0.0 --permission steward:write-config --permission cluster:write-policy
  cfg workflow permissions set nightly --version 2.1.0 --content-hash 3f9a... --url=https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowPermissionsSet,
}

func init() {
	for _, c := range []*cobra.Command{workflowPermissionsShowCmd, workflowPermissionsSetCmd} {
		c.Flags().StringVar(&workflowURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&workflowTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&workflowServerName, "server-name", "", "Override TLS server name for certificate verification")
		c.Flags().StringVar(&workflowPermsVersion, "version", "", "Workflow version (required)")
		_ = c.MarkFlagRequired("version")
	}
	workflowPermissionsSetCmd.Flags().StringArrayVar(&workflowPermsItems, "permission", nil, "Permission id to put on the list (repeatable)")
	workflowPermissionsSetCmd.Flags().StringVar(&workflowPermsContentHash, "content-hash", "", "Refuse unless the version holds this content hash")
	workflowPermissionsCmd.AddCommand(workflowPermissionsShowCmd, workflowPermissionsSetCmd)
	workflowCmd.AddCommand(workflowPermissionsCmd)
}

func workflowPermissionsPath(id, version string) (string, error) {
	if version == "" {
		return "", errors.New("--version is required")
	}
	return "/api/v1/workflows/" + url.PathEscape(id) + "/versions/" + url.PathEscape(version) + "/permissions", nil
}

// workflowPermissionsCall sends one request and decodes the list it answers.
func workflowPermissionsCall(client *APIClient, method, path string, body any) (*workflowVersionPermissions, error) {
	var v workflowVersionPermissions
	if err := versionPermissionsCall(client, method, path, body, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func runWorkflowPermissionsShow(cmd *cobra.Command, args []string) error {
	path, err := workflowPermissionsPath(args[0], workflowPermsVersion)
	if err != nil {
		return err
	}
	client, err := getWorkflowClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	v, err := workflowPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	printWorkflowPermissions(cmd.OutOrStdout(), v)
	return nil
}

func runWorkflowPermissionsSet(cmd *cobra.Command, args []string) error {
	path, err := workflowPermissionsPath(args[0], workflowPermsVersion)
	if err != nil {
		return err
	}
	client, err := getWorkflowClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	current, err := workflowPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if workflowPermsContentHash != "" && current.ContentHash != workflowPermsContentHash {
		return fmt.Errorf("the version holds content %s, not the --content-hash given; nothing was changed",
			escapeControl(current.ContentHash))
	}
	v, err := putWorkflowPermissions(client, path, current, append([]string{}, workflowPermsItems...))
	if err != nil {
		return err
	}
	printWorkflowPermissions(cmd.OutOrStdout(), v)
	return nil
}

// putWorkflowPermissions replaces the list of the version current was read from with
// items, bound to the approval hash and revision of that read.
func putWorkflowPermissions(client *APIClient, path string, current *workflowVersionPermissions, items []string) (*workflowVersionPermissions, error) {
	return workflowPermissionsCall(client, http.MethodPut, path, map[string]any{
		"items": items, "approval_hash": current.ApprovalHash, "revision": current.Revision,
	})
}

// savedContentHash is the canonical content hash of the version the controller saves
// for def (workflow.SavedVersion): the content the permission list must be bound to.
func savedContentHash(def workflowDefinition) (string, error) {
	vw, err := wfpkg.SavedVersion(def.Workflow, def.PreapprovedForAutomation)
	if err != nil {
		return "", err
	}
	return wfpkg.CanonicalWorkflowHash(vw)
}

// ensureWorkflowPermissions makes the list of the version cfg just saved for def hold
// every permission of needed, keeping what a person already put on it, and returns
// the permissions it added (none when the list already holds them). It refuses when
// the stored version does not hold exactly the content cfg posted (another writer
// saved the same version), so a list is never set on a body cfg did not save. The
// caller must hold every permission it adds.
func ensureWorkflowPermissions(client *APIClient, def workflowDefinition, needed []string) ([]string, error) {
	name, version := def.Name, savedWorkflowVersion(def)
	want, err := savedContentHash(def)
	if err != nil {
		return nil, fmt.Errorf("failed to hash the workflow cfg saved: %w", err)
	}
	path, err := workflowPermissionsPath(name, version)
	if err != nil {
		return nil, err
	}
	current, err := workflowPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to read the permission list of %s %s: %w", name, version, err)
	}
	if current.ContentHash != want {
		return nil, fmt.Errorf("%s %s holds other content than cfg saved (another change to the same version?); its permission list was not changed and nothing was run", name, version)
	}
	items, added := listWith(current, needed)
	if len(added) == 0 {
		return nil, nil
	}
	if _, err := putWorkflowPermissions(client, path, current, items); err != nil {
		return nil, fmt.Errorf("failed to set the permission list of %s %s: %w", name, version, err)
	}
	return added, nil
}

// listWith returns the list current holds (none when received) with every permission
// of needed added, and the ones it added. A received version always gets a list.
func listWith(current *workflowVersionPermissions, needed []string) ([]string, []string) {
	items := []string{}
	if current.State == "edited" {
		items = append(items, current.Items...)
	}
	added := []string{}
	for _, p := range needed {
		if !slices.Contains(items, p) {
			items = append(items, p)
			added = append(added, p)
		}
	}
	return items, added
}

// requireLatestVersion refuses unless name resolves to version for the caller, so the
// execute route (which runs the name's latest version) runs the version whose list
// cfg set.
func requireLatestVersion(ctx context.Context, client *APIClient, name, version string) error {
	resp, err := client.doRequest(ctx, http.MethodGet, "/api/v1/workflows/"+url.PathEscape(name), nil)
	if err != nil {
		return fmt.Errorf("failed to read workflow %s: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var got struct {
		Version string `json:"version"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&got) != nil {
		return fmt.Errorf("failed to read workflow %s: %s", name, resp.Status)
	}
	if got.Version != version {
		return fmt.Errorf("%s resolves to version %s, not %s that cfg saved; nothing was run", name, escapeControl(got.Version), version)
	}
	return nil
}

func printWorkflowPermissions(w io.Writer, v *workflowVersionPermissions) {
	printVersionPermissions(w, "Workflow:", v.WorkflowID, &v.versionPermissions)
	_, _ = fmt.Fprintf(w, "Content hash:  %s\n", escapeControl(v.ContentHash))
}
