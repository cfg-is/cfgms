// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

// ExecutionUser is the account a logged_in_user script runs as: the user of the
// active console session. ResolveExecutionUser returns nil for the system
// context, where the script runs as the steward's own account.
type ExecutionUser struct {
	// Name is the account name.
	Name string

	// UID, GID, Groups, HomeDir and Shell identify the account on Linux and
	// macOS: the script process gets these credentials (the supplementary
	// groups included) and HOME, USER, LOGNAME and SHELL for the account
	// (SHELL only when the login shell is known). Unset on Windows.
	UID     int
	GID     int
	Groups  []uint32
	HomeDir string
	Shell   string

	// SID is the account's security identifier in string form (S-1-...). Set
	// on Windows only.
	SID string
}

// StartedProcess identifies the root process of a script run to the hook set
// with Executor.SetOnStart.
type StartedProcess struct {
	// PID is the process id of the script's root process (the interpreter).
	PID int

	// Job is the handle of the Windows Job Object the root process was assigned
	// to before it ran; every process it starts belongs to the job as well. It
	// is 0 when no job could be created or assigned, and always 0 off Windows.
	// The handle is valid only while the hook runs: a hook that needs it later
	// duplicates it.
	Job uintptr
}
