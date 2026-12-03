// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package oskeychain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

const (
	// defaultLookupTimeout bounds one `security find-generic-password` call. In
	// a session with a desktop the tool answers a locked keychain with the
	// system unlock dialog and waits for a person without limit; with nobody
	// there the lookup would never return. One minute leaves time to answer the
	// dialog. In a session with no desktop the tool fails at once and the bound
	// is never reached.
	defaultLookupTimeout = 60 * time.Second

	// securityItemNotFoundStatus is the exit status of the `security` tool for
	// errSecItemNotFound (OSStatus -25300): the tool exits with the low byte of
	// the OSStatus of the failed call.
	securityItemNotFoundStatus = 44

	// securityItemNotFoundMessage is the Security framework's text for
	// errSecItemNotFound as the tool prints it on stderr. The shorter "could not
	// be found" is not enough: the texts for a missing keychain ("The specified
	// keychain could not be found.") and for no default keychain ("A default
	// keychain could not be found.") contain it too, and those are an
	// unavailable keychain, not an absent item.
	securityItemNotFoundMessage = "The specified item could not be found in the keychain"
)

// keychainBackend stores secrets in the macOS login Keychain via the `security`
// CLI (add/find/delete-generic-password against the Security framework).
type keychainBackend struct {
	bin string // resolved path to `security`, "" when unavailable

	// keychain is the keychain file get and del address. Empty, as
	// platformNewBackend leaves it, means the user's default search list. Tests
	// point it at a temporary keychain. set does not read it.
	keychain string

	// timeout bounds one lookup; zero means defaultLookupTimeout. Tests shorten
	// it.
	timeout time.Duration
}

// platformNewBackend returns the macOS Keychain backend.
func platformNewBackend() (backend, error) {
	bin, err := exec.LookPath("security")
	if err != nil {
		return &keychainBackend{}, nil
	}
	return &keychainBackend{bin: bin}, nil
}

func (b *keychainBackend) name() string { return "macos-keychain" }

func (b *keychainBackend) available() bool { return b.bin != "" }

func (b *keychainBackend) set(key string, value []byte) error {
	// -U updates an existing generic-password item instead of failing.
	//
	// Security note: add-generic-password takes the secret via -w on argv, so
	// the token is briefly visible in the process table (`ps`) to other
	// processes of the SAME user for the sub-second lifetime of this exec. The
	// `security` CLI has no stdin-fed equivalent for add-generic-password
	// (unlike libsecret's secret-tool, which the Linux backend feeds via stdin).
	// Exposure is same-UID only — an attacker already at this UID can read the
	// Keychain directly — and momentary. Accepted, documented limitation; do not
	// assume this is leak-free.
	cmd := exec.Command(b.bin, "add-generic-password", //nolint:gosec // fixed binary + discrete args, no shell
		"-U", "-s", serviceName, "-a", key, "-w", string(value))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("security add-generic-password: %w: %s", err, stderr.String())
	}
	return nil
}

func (b *keychainBackend) get(key string) ([]byte, error) {
	timeout := b.lookupTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.bin, //nolint:gosec // fixed binary + discrete args, no shell
		b.withKeychain("find-generic-password", "-s", serviceName, "-a", key, "-w")...)
	cmd.WaitDelay = time.Second
	// With -w the tool prints the value on stdout and nothing else. stdout is
	// read only on success, so no error built here can carry the value.
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("macOS keychain unavailable: security find-generic-password gave no answer within %s (a locked keychain waits for its unlock dialog): %w: %w",
				timeout, ctxErr, err)
		}
		if isItemNotFound(exitStatus(err), stderr.Bytes()) {
			return nil, errSecretNotFound
		}
		// Everything else is a failed lookup, never an absent item: a locked or
		// missing keychain, a cancelled unlock dialog, a tool that did not start.
		return nil, fmt.Errorf("macOS keychain lookup failed: security find-generic-password: %w%s",
			err, stderrSuffix(stderr.Bytes()))
	}
	// find-generic-password -w prints the password followed by a single newline.
	out := bytes.TrimSuffix(stdout.Bytes(), []byte("\n"))
	return out, nil
}

func (b *keychainBackend) del(key string) error {
	cmd := exec.Command(b.bin, //nolint:gosec // fixed binary + discrete args, no shell
		b.withKeychain("delete-generic-password", "-s", serviceName, "-a", key)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Deleting an absent item is not an error.
		if isItemNotFound(exitStatus(err), stderr.Bytes()) {
			return nil
		}
		return fmt.Errorf("security delete-generic-password: %w: %s", err, stderr.String())
	}
	return nil
}

// lookupTimeout returns the bound for one lookup.
func (b *keychainBackend) lookupTimeout() time.Duration {
	if b.timeout > 0 {
		return b.timeout
	}
	return defaultLookupTimeout
}

// withKeychain returns args with the backend's keychain appended as the final
// positional argument, which is where find-generic-password and
// delete-generic-password take the keychain to address. With no keychain set
// the tool uses the default search list.
func (b *keychainBackend) withKeychain(args ...string) []string {
	if b.keychain == "" {
		return args
	}
	return append(args, b.keychain)
}

// stderrSuffix returns what the tool printed on stderr as ": <text>" for the end
// of an error message, or "" when it printed nothing (a tool that did not
// start prints nothing).
func stderrSuffix(stderr []byte) string {
	text := bytes.TrimSpace(stderr)
	if len(text) == 0 {
		return ""
	}
	return ": " + string(text)
}

// exitStatus returns the exit status of a `security` run that failed, or -1
// when the tool did not exit on its own (it did not start, or it was killed).
func exitStatus(runErr error) int {
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// isItemNotFound reports whether a failed `security` run means "the item is
// absent" (errSecItemNotFound) and nothing else. get and del share it so the
// two cannot drift. Either signal is enough: the exit status does not depend on
// the wording of the message, and the message does not depend on how the tool
// maps the OSStatus to its exit status.
func isItemNotFound(status int, stderr []byte) bool {
	return status == securityItemNotFoundStatus ||
		bytes.Contains(stderr, []byte(securityItemNotFoundMessage))
}
