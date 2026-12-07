// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package oskeychain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// defaultLookupTimeout bounds the `security` calls that get and del make:
	// the lookup, the delete, and the calls that confirm a "not found" answer
	// (those share one bound). The tool can answer a locked keychain with the
	// system unlock dialog and then waits for a person without limit; with
	// nobody there the call would never return. One minute leaves time to
	// answer the dialog. One get or del makes at most two attempts of a call
	// plus its confirmation, so it returns within four times the bound plus the
	// time it takes to end the tool. set is not bounded.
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
	//
	// find-generic-password and delete-generic-password give this result for
	// every search that returns nothing, and do not pass on why the search
	// returned nothing: a keychain of the search list that cannot be opened is
	// skipped without a word. The result alone therefore does not prove that
	// the item is absent; confirmAbsent is what makes a "not found" answer
	// trustworthy.
	securityItemNotFoundMessage = "The specified item could not be found in the keychain"

	// securityDeletedMessage is the line delete-generic-password prints on
	// stderr after it tried to delete an item, also when the delete failed.
	securityDeletedMessage = "password has been deleted.\n"
)

// keychainBackend stores secrets in the macOS login Keychain via the `security`
// CLI (add/find/delete-generic-password against the Security framework).
type keychainBackend struct {
	bin string // resolved path to `security`, "" when unavailable

	// keychain is the keychain file get, del and set address. Empty, as
	// platformNewBackend leaves it, means the user's default search list for
	// get and del, and the user's default keychain for set. Tests point it at a
	// temporary keychain.
	keychain string

	// defaultKeychain is the keychain a "not found" answer is confirmed against:
	// the user's default keychain, which is where set writes when keychain is
	// empty. Empty, as platformNewBackend leaves it, means ask the tool
	// (`security default-keychain`). Tests name a keychain file here.
	defaultKeychain string

	// timeout is the bound for the lookup, for the delete and for the
	// confirmation of a "not found" answer; zero means defaultLookupTimeout.
	// set is not bounded. Tests shorten it.
	timeout time.Duration

	// betweenSearches, when set, runs after the default keychain was found to
	// hold an item the search list did not return, and before the search list
	// is searched again. Tests use it to store the item in between;
	// platformNewBackend leaves it nil.
	betweenSearches func()
}

// errItemVisible is what the confirmation of a "not found" answer returns when
// the search list holds the item after all: it was stored between two searches,
// or the first search returned nothing without saying why. It never leaves this
// file: get and del answer it by doing their call once more (settle).
var errItemVisible = errors.New("the keychain search list holds the item after all")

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

// set stores value under key. The tool first looks for an item stored under
// key, in b.keychain or, when none is named, in the user's keychain search
// list, and updates it. When there is none it creates the item in b.keychain
// or, when none is named, in the user's default keychain.
//
// The tool is started with the arguments securityAddInvocation returns and
// nothing else; the key and the value reach it on its standard input only, so
// neither is in the argument list of any process. A key or value the tool
// cannot take that way is refused before the tool is started, and so is a named
// keychain that is not a keychain file (checkNamedKeychain).
//
// set is not bounded: it returns when the tool does, and the tool can wait for
// a person to unlock the keychain.
func (b *keychainBackend) set(key string, value []byte) error {
	args, stdin, err := securityAddInvocation(key, value, b.keychain)
	if err != nil {
		return err
	}
	if err := b.checkNamedKeychain(); err != nil {
		return err
	}
	cmd := exec.Command(b.bin, args...) //nolint:gosec // the security tool found on PATH; args is the interactive-mode switch alone, the key and the value go to stdin
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	return securityAddFailure(cmd.Run(), stderr.Bytes(), value)
}

// checkNamedKeychain refuses a write to b.keychain when that is not a keychain
// file: it does not exist, cannot be opened, or does not start with the
// keychain file header. Given a keychain it cannot open, the tool stores the
// item in the user's default keychain instead, exits with status 0 and prints
// nothing, so the value would land in a keychain the caller did not name. With
// no keychain named there is nothing to check.
func (b *keychainBackend) checkNamedKeychain() error {
	if b.keychain == "" {
		return nil
	}
	file, ok := keychainFile(b.keychain)
	if !ok {
		return fmt.Errorf("macOS keychain write refused: the keychain %q does not exist", b.keychain)
	}
	if err := checkKeychainFile(file); err != nil {
		return fmt.Errorf("macOS keychain write refused: the keychain %q %w", b.keychain, err)
	}
	return nil
}

// get returns the value stored under key. It answers errSecretNotFound only
// when the search list does not return the item and confirmAbsent has confirmed
// that the default keychain does not hold it either.
func (b *keychainBackend) get(key string) ([]byte, error) {
	value, err := b.lookup(key)
	if errors.Is(err, errItemVisible) {
		value, err = b.lookup(key)
	}
	return value, settle(err)
}

// lookup is one attempt of get. It returns errItemVisible when the item was not
// found and the confirmation then saw it in the search list.
func (b *keychainBackend) lookup(key string) ([]byte, error) {
	timeout := b.lookupTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// With -w the tool prints the value on stdout and nothing else. stdout is
	// read only on success, so no error built here can carry the value.
	var stdout bytes.Buffer
	stderr, err := b.runTool(ctx, &stdout,
		b.withKeychain("find-generic-password", "-s", serviceName, "-a", key, "-w")...)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("macOS keychain unavailable: security find-generic-password gave no answer within %s (the tool may be waiting for the keychain to be unlocked): %w: %w",
				timeout, ctxErr, err)
		}
		if isItemNotFound(exitStatus(err), stderr) {
			if confirmErr := b.confirmAbsent(key); confirmErr != nil {
				return nil, confirmErr
			}
			return nil, errSecretNotFound
		}
		// Everything else is a failed lookup, never an absent item: a locked or
		// missing keychain, a cancelled unlock dialog, a tool that did not start.
		return nil, fmt.Errorf("macOS keychain lookup failed: security find-generic-password: %w%s",
			err, stderrSuffix(stderr))
	}
	// find-generic-password -w prints the password followed by a single newline.
	out := bytes.TrimSuffix(stdout.Bytes(), []byte("\n"))
	return out, nil
}

// del removes the item stored under key. The delete is bounded by
// lookupTimeout. Deleting an absent item is not an error; not being able to see
// the keychain the item would be in is, so a "not found" answer is confirmed
// with confirmAbsent before it is accepted.
func (b *keychainBackend) del(key string) error {
	err := b.remove(key)
	if errors.Is(err, errItemVisible) {
		err = b.remove(key)
	}
	return settle(err)
}

// remove is one attempt of del. It returns errItemVisible when the item was not
// found and the confirmation then saw it in the search list.
func (b *keychainBackend) remove(key string) error {
	timeout := b.lookupTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stderr, err := b.runTool(ctx, nil,
		b.withKeychain("delete-generic-password", "-s", serviceName, "-a", key)...)
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("macOS keychain unavailable: security delete-generic-password gave no answer within %s (the tool may be waiting for the keychain to be unlocked): %w: %w",
			timeout, ctxErr, err)
	}
	if isItemNotFound(exitStatus(err), stderr) {
		return b.confirmAbsent(key)
	}
	// The tool prints "password has been deleted." after the delete whether it
	// worked or not; on this path it did not, so that line is left out.
	return fmt.Errorf("macOS keychain delete failed: security delete-generic-password: %w%s",
		err, stderrSuffix(bytes.ReplaceAll(stderr, []byte(securityDeletedMessage), nil)))
}

// settle turns an errItemVisible that is left after the second attempt of get
// or del into an error for the caller: the search list did not return the item
// and then held it, twice in a row. That is a keychain that cannot be relied
// on, not an absent item.
func settle(err error) error {
	if errors.Is(err, errItemVisible) {
		return errors.New("macOS keychain unavailable: the keychain search list did not return the item and then held it, twice in a row")
	}
	return err
}

// runTool runs the `security` tool with args under ctx. stdout receives the
// tool's standard output; nil discards it. It returns what the tool printed on
// stderr and the error of the run.
func (b *keychainBackend) runTool(ctx context.Context, stdout io.Writer, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, b.bin, args...) //nolint:gosec // fixed binary + discrete args, no shell
	cmd.WaitDelay = time.Second
	cmd.Stdout = stdout
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stderr.Bytes(), err
}

// lookupTimeout returns the bound for the lookup, for the delete and for the
// confirmation of a "not found" answer.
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

// confirmAbsent is called when a search of the keychain search list answered
// "item not found". That answer alone does not prove the item is absent (see
// securityItemNotFoundMessage), so confirmAbsent checks the default keychain,
// the one set writes to, before the answer is trusted:
//
//   - The default keychain is b.defaultKeychain, or the one `security
//     default-keychain` reports. No default keychain, or a name that is not an
//     absolute path, is an error.
//   - Its file must exist (keychainFile), be a regular file that opens for
//     reading, and start with the keychain file header (checkKeychainFile).
//     Otherwise it is an error.
//   - The default keychain is searched for the item, attribute-only. A search
//     that cannot be done is an error. The item absent there: nil, the "not
//     found" answer stands.
//   - The item present there although the search of the list did not find it:
//     confirmInSearchList searches the list once more. Found now:
//     errItemVisible, and get or del does its call once more. Still not found:
//     an error that says the default keychain is not in the search list. Any
//     other failure: an error.
//
// Every error but errItemVisible says the macOS keychain is unavailable; none is
// errSecretNotFound. All searches are attribute-only (no -w), so no secret value
// is read. Only a "not found" answer costs these extra tool calls; together
// they are bounded by lookupTimeout.
func (b *keychainBackend) confirmAbsent(key string) error {
	timeout := b.lookupTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	path := b.defaultKeychain
	if path == "" {
		var err error
		if path, err = b.defaultKeychainPath(ctx); err != nil {
			return err
		}
	}
	// The path is passed to the tool as a positional argument. A value that is
	// not an absolute path is not a keychain file the tool reported, and one
	// that begins with "-" would be read as an option.
	if !filepath.IsAbs(path) {
		return fmt.Errorf("macOS keychain unavailable: the default keychain is named %q, which is not an absolute path", path)
	}
	file, ok := keychainFile(path)
	if !ok {
		return fmt.Errorf("macOS keychain unavailable: the default keychain %q does not exist", path)
	}
	if err := checkKeychainFile(file); err != nil {
		return fmt.Errorf("macOS keychain unavailable: the default keychain %q %w", path, err)
	}

	// stdout (the item's attributes, when the item is there) is not read.
	stderr, err := b.runTool(ctx, nil, "find-generic-password", "-s", serviceName, "-a", key, path)
	if err == nil {
		return b.confirmInSearchList(ctx, key, path, timeout)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("macOS keychain unavailable: the search of the default keychain gave no answer within %s: %w: %w",
			timeout, ctxErr, err)
	}
	if isItemNotFound(exitStatus(err), stderr) {
		return nil
	}
	return fmt.Errorf("macOS keychain unavailable: the default keychain %q cannot be searched: %w%s",
		path, err, stderrSuffix(stderr))
}

// confirmInSearchList is called when the default keychain at path holds the
// item that a search of the keychain search list did not find. It searches the
// list once more, attribute-only, with the same keychain arguments as the first
// search. Found now: the item was stored between the searches, or the first
// search returned nothing without saying why; either way the item is there, so
// "not found" would be wrong, and it returns errItemVisible. Still not found:
// the default keychain is not in the search list, so get would never see what
// set writes, and it returns an error that says so. Any other failure is an
// error too. No error wraps errSecretNotFound.
func (b *keychainBackend) confirmInSearchList(ctx context.Context, key, path string, timeout time.Duration) error {
	if b.betweenSearches != nil {
		b.betweenSearches()
	}
	stderr, err := b.runTool(ctx, nil, b.withKeychain("find-generic-password", "-s", serviceName, "-a", key)...)
	if err == nil {
		return errItemVisible
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("macOS keychain unavailable: the repeated search of the keychain search list gave no answer within %s: %w: %w",
			timeout, ctxErr, err)
	}
	if isItemNotFound(exitStatus(err), stderr) {
		return fmt.Errorf("macOS keychain unavailable: the default keychain %q holds the item but is not in the keychain search list", path)
	}
	return fmt.Errorf("macOS keychain unavailable: the keychain search list cannot be searched: %w%s",
		err, stderrSuffix(stderr))
}

// keychainFile returns the file the tool opens for the keychain named path, and
// whether it is there. That is path itself, with one exception that mirrors the
// tool: in a user's Library/Keychains directory a keychain named "x.keychain"
// is kept in "x.keychain-db" once that file exists. Only "does not exist"
// counts as missing; any other failure to look at the file counts as "there",
// and checkKeychainFile then reports why it cannot be used.
func keychainFile(path string) (string, bool) {
	candidates := []string{path}
	if inUserKeychainDir(path) && !strings.HasSuffix(path, "-db") {
		candidates = []string{path + "-db", path}
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); !errors.Is(err, fs.ErrNotExist) {
			return candidate, true
		}
	}
	return "", false
}

// inUserKeychainDir reports whether path lies in a user's Library/Keychains
// directory by the tool's own rule: it contains "/Library/Keychains" and is not
// under the system-wide /Library/Keychains or /System/Library/Keychains.
func inUserKeychainDir(path string) bool {
	return strings.Contains(path, "/Library/Keychains") &&
		!strings.HasPrefix(path, "/Library/Keychains") &&
		!strings.HasPrefix(path, "/System/Library/Keychains")
}

// keychainFileHeader is what every keychain file starts with: the signature of
// the file format and its one format version (0x00010000). The tool refuses a
// file with any other first eight bytes as corrupt.
const keychainFileHeader = "kych\x00\x01\x00\x00"

// checkKeychainFile reports why the keychain file cannot be used: it cannot be
// opened for reading, it is not a regular file, or it does not start with
// keychainFileHeader. It reads the first eight bytes of the file and nothing
// else: no item, attribute or secret. A file that is damaged further in still
// passes.
//
// Anything that is not a regular file (a named pipe, a device, a directory) is
// refused before it is opened. The file is then opened without blocking and
// its type is checked again on the open file, so a file swapped in between is
// neither waited for nor read.
//
// The error completes a sentence about the keychain: "cannot be opened: <open
// error>" (wrapped, so errors.Is(err, fs.ErrPermission) works) or "is not a
// keychain file", followed by the read error when there is one.
func checkKeychainFile(file string) error {
	if info, err := os.Stat(file); err == nil && !info.Mode().IsRegular() {
		return errors.New("is not a keychain file")
	}
	// The file is the default keychain the `security` tool reported, or the
	// keychain the backend names; its name was checked to be an absolute path
	// before this call.
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // reads the header of a keychain file, an absolute path checked before the call
	if err != nil {
		return fmt.Errorf("cannot be opened: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("cannot be opened: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("is not a keychain file")
	}
	header := make([]byte, len(keychainFileHeader))
	if _, err := io.ReadFull(f, header); err != nil {
		return fmt.Errorf("is not a keychain file: %w", err)
	}
	if string(header) != keychainFileHeader {
		return errors.New("is not a keychain file")
	}
	return nil
}

// defaultKeychainPath asks the tool for the user's default keychain. It returns
// an error that says the macOS keychain is unavailable when there is none.
func (b *keychainBackend) defaultKeychainPath(ctx context.Context) (string, error) {
	var stdout bytes.Buffer
	stderr, err := b.runTool(ctx, &stdout, "default-keychain")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("macOS keychain unavailable: security default-keychain gave no answer in time: %w: %w",
				ctxErr, err)
		}
		return "", fmt.Errorf("macOS keychain unavailable: no default keychain: security default-keychain: %w%s",
			err, stderrSuffix(stderr))
	}
	path := parseDefaultKeychain(stdout.Bytes())
	if path == "" {
		return "", errors.New("macOS keychain unavailable: security default-keychain named no keychain")
	}
	return path, nil
}

// parseDefaultKeychain reads the output of `security default-keychain`: one
// line with the keychain path, indented and in double quotes. It returns "" when
// the output names no keychain.
func parseDefaultKeychain(out []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimLeft(out, " \t\r\n"), []byte("\n"))
	line = bytes.TrimSpace(line)
	if len(line) >= 2 && line[0] == '"' && line[len(line)-1] == '"' {
		line = line[1 : len(line)-1]
	}
	return string(line)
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
