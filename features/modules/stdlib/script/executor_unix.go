// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package script

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// buildCmdExeCommand is a Windows-only helper; this stub satisfies the compiler
// on Unix platforms. buildWindowsCommand is only reached on Windows via the
// runtime.GOOS switch in buildCommand, so this stub is never executed.
func buildCmdExeCommand(_ context.Context, _ string) *exec.Cmd {
	return nil
}

// detectLoggedInUser detects the currently logged-in console user on Unix systems.
// Returns ErrNoUserLoggedIn if no interactive user is currently logged in.
// The caller should queue execution for retry when ErrNoUserLoggedIn is returned.
func detectLoggedInUser() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		return detectMacOSConsoleUser()
	case "linux":
		return detectLinuxConsoleUser()
	default:
		return "", fmt.Errorf("logged_in_user execution context not supported on %s", runtime.GOOS)
	}
}

// detectMacOSConsoleUser returns the owner of /dev/console, which is the currently
// logged-in graphical user on macOS. Returns ErrNoUserLoggedIn if no user is at the console.
func detectMacOSConsoleUser() (string, error) {
	// stat -f '%Su' /dev/console prints the username of the device owner.
	// When no GUI user is logged in, the owner is "root".
	// #nosec G204 - all arguments are hardcoded constants, not user input
	out, err := exec.Command("stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return "", fmt.Errorf("failed to query macOS console user: %w", err)
	}

	user := strings.TrimSpace(string(out))
	if user == "" || user == "root" {
		return "", ErrNoUserLoggedIn
	}

	return user, nil
}

// detectLinuxConsoleUser returns the name of the logged-in user on Linux.
// Tries loginctl first for graphical sessions; falls back to the `who` command.
func detectLinuxConsoleUser() (string, error) {
	if user, err := detectLinuxUserViaLoginctl(); err == nil {
		return user, nil
	}
	return detectLinuxUserViaWho()
}

// detectLinuxUserViaLoginctl queries loginctl for the first non-root active session user.
// loginctl list-sessions --no-legend outputs: SESSION  UID  USER  SEAT  TTY
func detectLinuxUserViaLoginctl() (string, error) {
	// #nosec G204 - all arguments are hardcoded constants, not user input
	out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		return "", fmt.Errorf("loginctl not available: %w", err)
	}

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[2] != "" && fields[2] != "root" {
			return fields[2], nil
		}
	}

	return "", ErrNoUserLoggedIn
}

// detectLinuxUserViaWho queries the `who` command for the first non-root logged-in user.
// `who` output format: USERNAME  TTY  DATE TIME ...
func detectLinuxUserViaWho() (string, error) {
	// #nosec G204 - all arguments are hardcoded constants, not user input
	out, err := exec.Command("who").Output()
	if err != nil {
		return "", fmt.Errorf("who command failed: %w", err)
	}

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 && fields[0] != "" && fields[0] != "root" {
			return fields[0], nil
		}
	}

	return "", ErrNoUserLoggedIn
}

// unixDetectLoggedInUser is a test hook; override in tests to inject user detection
// errors without calling the real OS utilities (loginctl/who/stat).
var unixDetectLoggedInUser = detectLoggedInUser

// ResolveExecutionUser returns the account a script runs as under execCtx:
// nil for ExecutionContextSystem (the script runs as the steward process user),
// and for ExecutionContextLoggedInUser the detected console user with its UID,
// primary GID, supplementary groups and home directory. ErrNoUserLoggedIn is
// propagated when no interactive user is present.
//
// The executor resolves it to run the script with the user's credentials; the
// relay resolves it to make its socket and helper directory usable by the user.
func ResolveExecutionUser(execCtx ExecutionContext) (*ExecutionUser, error) {
	if execCtx != ExecutionContextLoggedInUser {
		return nil, nil
	}
	username, err := unixDetectLoggedInUser()
	if err != nil {
		return nil, err
	}
	return lookupExecutionUser(username)
}

// lookupExecutionUser resolves username to an ExecutionUser.
func lookupExecutionUser(username string) (*ExecutionUser, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("lookup logged-in user %q: %w", username, err)
	}
	uid, err := parseAccountID(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("parse uid %q for user %q: %w", u.Uid, username, err)
	}
	if uid == 0 {
		// A console account with UID 0 would run the script as root.
		return nil, fmt.Errorf("logged-in user %q has UID 0; a logged_in_user script never runs as root", username)
	}
	gid, err := parseAccountID(u.Gid)
	if err != nil {
		return nil, fmt.Errorf("parse gid %q for user %q: %w", u.Gid, username, err)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("list groups of user %q: %w", username, err)
	}
	groups := make([]uint32, 0, len(ids))
	for _, id := range ids {
		g, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse group id %q for user %q: %w", id, username, err)
		}
		groups = append(groups, uint32(g))
	}
	return &ExecutionUser{Name: u.Username, UID: uid, GID: gid, Groups: groups, HomeDir: u.HomeDir, Shell: loginShell(passwdFile, u.Username)}, nil
}

// parseAccountID parses a numeric user or group ID. It accepts only values
// that fit in 31 bits, so the ID is non-negative as an int on every platform
// and converts to the kernel's uint32 credential type without loss.
func parseAccountID(s string) (int, error) {
	v, err := strconv.ParseUint(s, 10, 31)
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

// passwdFile is the account database loginShell reads.
const passwdFile = "/etc/passwd"

// loginShell returns the login shell of username from the passwd-format file
// path, or "" when the account is not listed there (for example a directory
// service account on macOS); SHELL is then not set for the script.
func loginShell(path, username string) string {
	b, err := os.ReadFile(path) // #nosec G304 -- a fixed system account file
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 7 && fields[0] == username {
			return strings.TrimSpace(fields[6])
		}
	}
	return ""
}

// resolveRunAs returns the account the executor runs config's script as: nil
// for the system context, config.RunAs when the caller resolved it (so the
// relay and the executor name the same account), else ResolveExecutionUser.
func resolveRunAs(config *ScriptConfig) (*ExecutionUser, error) {
	if config.ExecutionContext != ExecutionContextLoggedInUser {
		return nil, nil
	}
	if config.RunAs != nil {
		if config.RunAs.UID <= 0 {
			return nil, fmt.Errorf("logged-in user %q: a logged_in_user script never runs as root", config.RunAs.Name)
		}
		return config.RunAs, nil
	}
	return ResolveExecutionUser(config.ExecutionContext)
}

// userEnvAllowed reports whether the steward's own environment entry key is
// passed to a logged_in_user script: the search path, locale, time zone and
// terminal type. Nothing else of the steward's (service) environment reaches a
// process of another account.
func userEnvAllowed(key string) bool {
	switch key {
	case "PATH", "LANG", "TZ", "TERM":
		return true
	}
	return strings.HasPrefix(key, "LC_")
}

// userEnvironment returns the base environment of a logged_in_user script: the
// allowed entries of steward (userEnvAllowed), then HOME, USER, LOGNAME and,
// when known, SHELL for runAs. The executor appends the script's own entries
// (parameters, the relay socket, the helper search path) after it.
func userEnvironment(steward []string, runAs *ExecutionUser) []string {
	env := make([]string, 0, 16)
	for _, kv := range steward {
		if k, _, ok := strings.Cut(kv, "="); ok && userEnvAllowed(k) {
			env = append(env, kv)
		}
	}
	env = append(env, "HOME="+runAs.HomeDir, "USER="+runAs.Name, "LOGNAME="+runAs.Name)
	if runAs.Shell != "" {
		env = append(env, "SHELL="+runAs.Shell)
	}
	return env
}

// applyExecutionContext returns the command configured to run under the
// execution context specified in config, the actual OS user the script will run
// as (empty for system context), a cleanup function (no-op on Unix), and any
// error.
//
// For logged_in_user context the command itself runs with runAs's credentials
// (UID, primary GID and supplementary groups, SysProcAttr.Credential), not
// through a wrapper. Its environment is not the steward's: it is the allowlisted
// base of userEnvironment (PATH, LANG, LC_*, TZ, TERM, and HOME, USER, LOGNAME,
// SHELL for runAs), to which the executor appends the script's own entries
// (parameters, the relay socket, the helper search path). Starting the process needs the privilege to change
// credentials (the steward runs as root). runAs must be non-nil for that
// context; resolveRunAs reports ErrNoUserLoggedIn before this is reached.
func applyExecutionContext(_ context.Context, config *ScriptConfig, cmd *exec.Cmd, runAs *ExecutionUser) (*exec.Cmd, string, func(), error) {
	noCleanup := func() {}

	if config.ExecutionContext != ExecutionContextLoggedInUser {
		return cmd, "", noCleanup, nil
	}
	if runAs == nil {
		return nil, "", noCleanup, ErrNoUserLoggedIn
	}
	if runAs.UID <= 0 || runAs.GID < 0 {
		return nil, "", noCleanup, fmt.Errorf("invalid credentials for user %q (a logged_in_user script never runs as root)", runAs.Name)
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid:    uint32(runAs.UID), // #nosec G115 -- checked non-negative above; a UID fits in 32 bits
		Gid:    uint32(runAs.GID), // #nosec G115 -- checked non-negative above; a GID fits in 32 bits
		Groups: append([]uint32(nil), runAs.Groups...),
	}
	cmd.Env = userEnvironment(os.Environ(), runAs)
	return cmd, runAs.Name, noCleanup, nil
}

// platformScriptStagingBase returns the system temporary directory: Unix
// staging is unchanged.
func platformScriptStagingBase() string {
	return os.TempDir()
}
