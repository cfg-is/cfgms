// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// pipeOwnerOnlySDDL is the relay named pipe's DACL for a script that runs as
// the steward's own account: protected, generic-all for the object owner only.
const pipeOwnerOnlySDDL = "D:P(A;;GA;;;OW)"

// fileCreatePipeInstance is FILE_CREATE_PIPE_INSTANCE (the FILE_APPEND_DATA
// bit): the right to create another instance of a named pipe.
const fileCreatePipeInstance = 0x4

// pipeUserAccessMask is what the logged-in user's ACE on the relay pipe grants:
// FILE_GENERIC_READ (0x120089) and FILE_GENERIC_WRITE (0x120116) without
// FILE_CREATE_PIPE_INSTANCE. The user's script may connect, read and write,
// but cannot create a pipe instance of its own under the relay's name.
const pipeUserAccessMask = (0x120089 | 0x120116) &^ fileCreatePipeInstance

// sidString matches a SID in string form (S-1-<authority>-<sub>...), so nothing
// else can reach the descriptor text.
var sidString = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

// relayPipeSDDL returns the relay pipe's security descriptor: owner-only, and
// for a logged_in_user script (runAs set) an ACE that grants runAs's SID
// pipeUserAccessMask.
func relayPipeSDDL(runAs *script.ExecutionUser) (string, error) {
	if runAs == nil {
		return pipeOwnerOnlySDDL, nil
	}
	if !sidString.MatchString(runAs.SID) {
		return "", errors.New("the script user has no valid SID")
	}
	return pipeOwnerOnlySDDL + fmt.Sprintf("(A;;0x%x;;;%s)", pipeUserAccessMask, runAs.SID), nil
}
