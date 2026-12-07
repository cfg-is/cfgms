// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package oskeychain

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// securityLineLimit is the longest command line, without its newline, that the
// macOS `security` tool runs as one command in interactive mode. The tool reads
// a line into a 4096-byte buffer. It runs what does not fit as a further
// command, which would split the value and print the rest of it in an "unknown
// command" message. A line of exactly 4095 bytes leaves its newline behind as
// an empty command, which sets the exit status back to 0.
const securityLineLimit = 4094

// securityAddInvocation returns how the macOS `security` tool is run to store
// value under key: its arguments and what is written to its standard input.
// args is always the interactive-mode switch alone. stdin is one
// add-generic-password command line that ends in a newline; without the newline
// the tool drops the line and stores nothing. keychain names the keychain file
// to write to; empty means the user's default keychain. The key, the value and
// the keychain are in stdin only, never in args.
//
// It returns an error, and nothing to run, when
//   - the key, the value or the keychain has a byte outside printable ASCII
//     (0x20 to 0x7E): a line break would end the command, and the tool prints a
//     value that has any other byte back in hexadecimal, so the value would not
//     read back as it was written;
//   - the keychain is not an absolute path: the tool would read one that begins
//     with "-" as an option;
//   - the command line is longer than securityLineLimit.
//
// No error carries the key or the value.
func securityAddInvocation(key string, value []byte, keychain string) (args []string, stdin []byte, err error) {
	if !printableASCII(key) {
		return nil, nil, errors.New("macOS keychain: the key has a byte outside printable ASCII (0x20 to 0x7E) and cannot be stored")
	}
	if !printableASCII(value) {
		return nil, nil, errors.New("macOS keychain: the value has a byte outside printable ASCII (0x20 to 0x7E) and cannot be stored")
	}
	if keychain != "" && (!strings.HasPrefix(keychain, "/") || !printableASCII(keychain)) {
		return nil, nil, errors.New("macOS keychain: the keychain to write to must be an absolute path of printable ASCII")
	}

	line := make([]byte, 0, len(key)+len(value)+len(keychain)+64)
	line = append(line, "add-generic-password -U -s "+serviceName+" -a "...)
	line = appendSecurityArg(line, key)
	line = append(line, " -w "...)
	line = appendSecurityArg(line, value)
	if keychain != "" {
		line = append(line, ' ')
		line = appendSecurityArg(line, keychain)
	}
	if len(line) > securityLineLimit {
		return nil, nil, fmt.Errorf("macOS keychain: the key and the value need a command line longer than the %d bytes the security tool reads as one command", securityLineLimit)
	}
	return []string{"-i"}, append(line, '\n'), nil
}

// printableASCII reports whether every byte of s is in 0x20 to 0x7E.
func printableASCII[T string | []byte](s T) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// appendSecurityArg appends arg to dst as one argument of a `security`
// interactive-mode command line. The argument is always in double quotes: the
// tool's line parser then takes every byte as it is, except that a backslash
// makes the byte after it literal and a double quote ends the argument. So
// those two get a backslash in front, and nothing else is changed. arg must be
// printable ASCII.
func appendSecurityArg[T string | []byte](dst []byte, arg T) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(arg); i++ {
		if arg[i] == '\\' || arg[i] == '"' {
			dst = append(dst, '\\')
		}
		dst = append(dst, arg[i])
	}
	return append(dst, '"')
}

// securityAddFailure returns the error for a finished `security` run that was
// to store value, or nil when the item was stored. runErr is the error of the
// run and stderr is what the tool printed on standard error.
//
// The add has failed when the run failed, and also when the tool printed
// anything on standard error: it prints nothing there for an item it stored,
// and with the update switch it can print the error of a refused update, store
// a second item elsewhere and still exit with status 0.
//
// The error wraps runErr and quotes stderr with every occurrence of value
// taken out, both as it is and as it was written on the command line.
func securityAddFailure(runErr error, stderr, value []byte) error {
	quoted := appendSecurityArg(nil, value)
	report := stderrSuffix(withoutValue(withoutValue(stderr, quoted[1:len(quoted)-1]), value))
	if runErr != nil {
		return fmt.Errorf("macOS keychain write failed: security add-generic-password: %w%s", runErr, report)
	}
	if len(bytes.TrimSpace(stderr)) > 0 {
		return fmt.Errorf("macOS keychain write failed: security add-generic-password reported an error%s", report)
	}
	return nil
}

// withoutValue returns text with every occurrence of value taken out. It
// repeats the removal until none is left, because taking one occurrence out can
// join the bytes around it into another.
func withoutValue(text, value []byte) []byte {
	if len(value) == 0 {
		return text
	}
	for bytes.Contains(text, value) {
		text = bytes.ReplaceAll(text, value, nil)
	}
	return text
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
