// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
)

// workflowTriggerForce skips the confirmation prompt of 'cfg workflow trigger delete'.
var workflowTriggerForce bool

var workflowTriggerDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete a workflow trigger",
	Long: `Delete a trigger. A deleted trigger never fires again, and the controller also removes the
credentials it holds for the trigger's webhook. The controller does not ask for a presence tap for this
action.

Any trigger you may manage can be deleted, including one with no owner ('cfg workflow trigger list
--attention owner_unknown'); it is removed the same way. To make such a trigger fire again instead, take
it over with 'cfg workflow trigger claim'.

cfg asks you to confirm before it deletes. --force skips the question, for scripts.

Examples:
  cfg workflow trigger delete nightly-backup --url=https://controller.example.com
  cfg workflow trigger delete nightly-backup --force`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerDelete,
}

func init() {
	addWorkflowTriggerConnectionFlags(workflowTriggerDeleteCmd)
	addWorkflowTriggerTenantFlag(workflowTriggerDeleteCmd)
	workflowTriggerDeleteCmd.Flags().BoolVar(&workflowTriggerForce, "force", false, "Skip the confirmation prompt")
	workflowTriggerCmd.AddCommand(workflowTriggerDeleteCmd)
}

func runWorkflowTriggerDelete(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := triggerOwnPath(cmd, id, "")
	if err != nil {
		return err
	}
	if err := confirmDestructive(cmd, fmt.Sprintf("Delete trigger %q? It will never fire again.", triggerText(id)), workflowTriggerForce); err != nil {
		return err
	}
	if _, err := triggerCall(cmd, http.MethodDelete, path, "delete trigger", id, nil, http.StatusNoContent); err != nil {
		return err
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Trigger %s deleted", triggerText(id))
}
