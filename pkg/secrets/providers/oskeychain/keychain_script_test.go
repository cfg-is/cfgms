// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package oskeychain

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSecurityAddInvocation_ValueOnlyOnStdin checks that the key and the value
// reach the tool on stdin as one command line and never in its arguments.
func TestSecurityAddInvocation_ValueOnlyOnStdin(t *testing.T) {
	keyMarker := "KEYMARK" + randHex(t, 12)
	valueMarker := "VALMARK" + randHex(t, 12)
	key := "cfgms/session/" + keyMarker
	value := "secret-" + valueMarker

	var argsSeen [][]string
	for _, keychain := range []string{"", "/tmp/x/test.keychain-db"} {
		t.Run("keychain="+keychain, func(t *testing.T) {
			args, stdin, err := securityAddInvocation(key, []byte(value), keychain)
			require.NoError(t, err)
			assert.Equal(t, []string{"-i"}, args)
			for _, arg := range args {
				for _, secret := range []string{key, value, keyMarker, valueMarker} {
					assert.NotContains(t, arg, secret)
				}
			}
			assert.Contains(t, string(stdin), "add-generic-password")
			assert.Contains(t, string(stdin), key)
			assert.Contains(t, string(stdin), value)
			assert.True(t, bytes.HasSuffix(stdin, []byte("\n")))
			assert.Equal(t, 1, bytes.Count(stdin, []byte("\n")))
			argsSeen = append(argsSeen, args)
		})
	}
	require.Len(t, argsSeen, 2)
	assert.Equal(t, argsSeen[0], argsSeen[1])
}

// TestSecurityAddInvocation_RefusesNonPrintable checks that a key, value or
// keychain the tool cannot take on one quoted line is refused with nothing to
// run and with no secret in the error.
func TestSecurityAddInvocation_RefusesNonPrintable(t *testing.T) {
	marker := "MARK" + randHex(t, 12)
	cases := []struct {
		name     string
		key      string
		value    string
		keychain string
	}{
		{"value with NUL", "cfgms/session/k", "pre-" + marker + "\x00post", ""},
		{"value with CR", "cfgms/session/k", "pre-" + marker + "\rpost", ""},
		{"value with LF", "cfgms/session/k", "pre-" + marker + "\npost", ""},
		{"value with tab", "cfgms/session/k", "pre-" + marker + "\tpost", ""},
		{"value with 0xC3", "cfgms/session/k", "pre-" + marker + "\xc3post", ""},
		{"value with DEL", "cfgms/session/k", "pre-" + marker + "\x7fpost", ""},
		{"value with ESC", "cfgms/session/k", "pre-" + marker + "\x1bpost", ""},
		{"key with LF", "cfgms/session/k\nx", "plain-" + marker, ""},
		{"keychain with LF", "cfgms/session/k", "plain-" + marker, "/tmp/x\n/k.keychain-db"},
		{"keychain that is an option", "cfgms/session/k", "plain-" + marker, "-A"},
		{"relative keychain", "cfgms/session/k", "plain-" + marker, "relative/path.keychain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, stdin, err := securityAddInvocation(tc.key, []byte(tc.value), tc.keychain)
			require.Error(t, err)
			assert.Nil(t, args)
			assert.Nil(t, stdin)
			assert.NotContains(t, err.Error(), tc.value)
			assert.NotContains(t, err.Error(), marker)
		})
	}
}

// TestSecurityAddInvocation_QuotesKeyValueAndKeychain pins the exact command
// line for keys, values and keychains that need quoting.
func TestSecurityAddInvocation_QuotesKeyValueAndKeychain(t *testing.T) {
	cases := []struct {
		name     string
		key      string
		value    string
		keychain string
		want     string
	}{
		{"plain", "cfgms/session/k", "v1", "",
			`add-generic-password -U -s cfgms -a "cfgms/session/k" -w "v1"` + "\n"},
		{"leading and trailing space", "k", " v ", "",
			`add-generic-password -U -s cfgms -a "k" -w " v "` + "\n"},
		{"shell and quote characters", "k", `a"b'c\d$e#f;g`, "",
			`add-generic-password -U -s cfgms -a "k" -w "a\"b'c\\d$e#f;g"` + "\n"},
		{"only a backslash", "k", `\`, "",
			`add-generic-password -U -s cfgms -a "k" -w "\\"` + "\n"},
		{"ends in a backslash", "k", `abc\`, "",
			`add-generic-password -U -s cfgms -a "k" -w "abc\\"` + "\n"},
		{"starts with a double quote", "k", `"abc`, "",
			`add-generic-password -U -s cfgms -a "k" -w "\"abc"` + "\n"},
		{"empty value", "k", "", "",
			`add-generic-password -U -s cfgms -a "k" -w ""` + "\n"},
		{"value -w", "k", "-w", "",
			`add-generic-password -U -s cfgms -a "k" -w "-w"` + "\n"},
		{"key with space and quote", `a b"c`, "v", "",
			`add-generic-password -U -s cfgms -a "a b\"c" -w "v"` + "\n"},
		{"keychain with a space", "k", "v", "/tmp/my dir/k.keychain-db",
			`add-generic-password -U -s cfgms -a "k" -w "v" "/tmp/my dir/k.keychain-db"` + "\n"},
		{"space in the key, quote and backslash in the value", "a b", `x"y\z`, "",
			`add-generic-password -U -s cfgms -a "a b" -w "x\"y\\z"` + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, stdin, err := securityAddInvocation(tc.key, []byte(tc.value), tc.keychain)
			require.NoError(t, err)
			assert.Equal(t, []string{"-i"}, args)
			assert.Equal(t, tc.want, string(stdin))
		})
	}
}

// TestSecurityAddInvocation_EveryPrintableByte checks the quoting of every
// printable ASCII byte in one value.
func TestSecurityAddInvocation_EveryPrintableByte(t *testing.T) {
	value := make([]byte, 0, 95)
	for c := byte(0x20); c <= 0x7E; c++ {
		value = append(value, c)
	}
	require.Len(t, value, 95)

	want := []byte(`add-generic-password -U -s cfgms -a "k" -w "`)
	for _, c := range value {
		if c == '\\' || c == '"' {
			want = append(want, '\\')
		}
		want = append(want, c)
	}
	want = append(want, '"', '\n')

	_, stdin, err := securityAddInvocation("k", value, "")
	require.NoError(t, err)
	assert.Equal(t, string(want), string(stdin))
}

// TestSecurityAddInvocation_LineLimit checks the boundary of the command line
// length and the headroom for the largest value the Store passes.
func TestSecurityAddInvocation_LineLimit(t *testing.T) {
	n := securityLineLimit - len(`add-generic-password -U -s cfgms -a "k" -w ""`)

	value := bytes.Repeat([]byte("A"), n)
	args, stdin, err := securityAddInvocation("k", value, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"-i"}, args)
	assert.Len(t, stdin, securityLineLimit+1)

	value = bytes.Repeat([]byte("A"), n+1)
	args, stdin, err = securityAddInvocation("k", value, "")
	require.Error(t, err)
	assert.Nil(t, args)
	assert.Nil(t, stdin)
	assert.NotContains(t, err.Error(), string(value))

	raw := make([]byte, maxSecretSize*3/4)
	_, err = rand.Read(raw)
	require.NoError(t, err)
	maxValue := base64.StdEncoding.EncodeToString(raw)
	require.Len(t, maxValue, maxSecretSize)
	maxKey := strings.Repeat("k", maxKeyLength) + casVersionKeySuffix
	longKeychain := "/" + strings.Repeat("d", 1023)
	args, stdin, err = securityAddInvocation(maxKey, []byte(maxValue), longKeychain)
	require.NoError(t, err)
	assert.Equal(t, []string{"-i"}, args)
	assert.LessOrEqual(t, len(stdin), securityLineLimit+1)

	backslashes := bytes.Repeat([]byte(`\`), maxSecretSize)
	args, stdin, err = securityAddInvocation("k", backslashes, "")
	require.Error(t, err)
	assert.Nil(t, args)
	assert.Nil(t, stdin)
	assert.NotContains(t, err.Error(), string(backslashes))
}

// TestSecurityAddFailure pins when a finished add counts as failed and that
// the error never carries the value.
func TestSecurityAddFailure(t *testing.T) {
	sentinel := errors.New("exit status 50")
	marker := "MARK" + randHex(t, 12)
	value := "secret-" + marker
	leaky := "security: before " + value + " middle " + value + " after " + value + "\n"

	t.Run("success", func(t *testing.T) {
		assert.NoError(t, securityAddFailure(nil, nil, []byte(value)))
		assert.NoError(t, securityAddFailure(nil, []byte(""), []byte(value)))
		assert.NoError(t, securityAddFailure(nil, []byte(" \n\t\n"), []byte(value)))
	})

	t.Run("stderr with exit status 0", func(t *testing.T) {
		msg := "security: SecKeychainItemModifyContent: The user name or passphrase you entered is not correct."
		err := securityAddFailure(nil, []byte(msg+"\n"), []byte(value))
		require.Error(t, err)
		assert.Contains(t, err.Error(), msg)
	})

	t.Run("run error with two lines of stderr", func(t *testing.T) {
		stderr := "security: first line\nsecurity: second line\n"
		err := securityAddFailure(sentinel, []byte(stderr), []byte(value))
		require.Error(t, err)
		assert.ErrorIs(t, err, sentinel)
		assert.Contains(t, err.Error(), strings.TrimSpace(stderr))
	})

	t.Run("run error without stderr", func(t *testing.T) {
		err := securityAddFailure(sentinel, nil, []byte(value))
		require.Error(t, err)
		assert.ErrorIs(t, err, sentinel)
	})

	for _, runErr := range []error{nil, sentinel} {
		name := "value in stderr, no run error"
		if runErr != nil {
			name = "value in stderr, run error"
		}
		t.Run(name, func(t *testing.T) {
			err := securityAddFailure(runErr, []byte(leaky), []byte(value))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), value)
			assert.NotContains(t, err.Error(), marker)
			for _, word := range []string{"before", "middle", "after"} {
				assert.Contains(t, err.Error(), word)
			}
		})
	}

	t.Run("removal is repeated", func(t *testing.T) {
		err := securityAddFailure(nil, []byte("xaabby"), []byte("ab"))
		require.Error(t, err)
		assert.True(t, strings.HasSuffix(err.Error(), ": xy"), "got %q", err.Error())
	})

	t.Run("stderr is exactly the value", func(t *testing.T) {
		err := securityAddFailure(nil, []byte(value), []byte(value))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), value)
		assert.NotContains(t, err.Error(), marker)
	})

	t.Run("value in stderr as it was quoted", func(t *testing.T) {
		quotable := `se"cr\et-` + marker
		stderr := `security: saw "se\"cr\\et-` + marker + `" and ` + quotable + "\n"
		err := securityAddFailure(nil, []byte(stderr), []byte(quotable))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), marker)
		assert.Contains(t, err.Error(), "saw")
	})

	t.Run("empty value", func(t *testing.T) {
		err := securityAddFailure(nil, []byte("some text"), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "some text")
	})
}

// TestWithoutValue pins how every occurrence of the value is taken out of a
// text.
func TestWithoutValue(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		value string
		want  string
	}{
		{"no occurrence", "nothing here", "secret", "nothing here"},
		{"several occurrences", "a secret b secret c secret", "secret", "a  b  c "},
		{"join", "xaabby", "ab", "xy"},
		{"empty value", "some text", "", "some text"},
		{"text equal to value", "secret", "secret", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, string(withoutValue([]byte(tc.text), []byte(tc.value))))
		})
	}
}
