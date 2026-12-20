// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package legacytoken

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// testToken stands in for a registration token in a floor-installed service
// definition.
const testToken = "tok_floor_8f3a1c"

// TestValueFollows: the field after a bare --regtoken is its value unless
// there is none or it starts with "--"; a single dash does not end the value.
func TestValueFollows(t *testing.T) {
	for _, tc := range []struct {
		fields []string
		want   bool
	}{
		{[]string{"--regtoken", testToken}, true},
		{[]string{"--regtoken", "-" + testToken}, true},
		{[]string{"--regtoken", "--controller-url", "u"}, false},
		{[]string{"--regtoken"}, false},
		{[]string{"--controller-url", "u", "--regtoken"}, false},
	} {
		i := 0
		for i < len(tc.fields) && tc.fields[i] != Flag {
			i++
		}
		assert.Equal(t, tc.want, ValueFollows(tc.fields, i), "%q", tc.fields)
	}
}

func TestIsFlag(t *testing.T) {
	for field, want := range map[string]bool{
		"--regtoken":        true,
		"--regtoken=x":      true,
		"--regtoken-file":   false,
		"--regtoken-file=x": false,
		"-regtoken":         false,
		"regtoken":          false,
	} {
		assert.Equal(t, want, IsFlag(field), field)
	}
}

// TestReplaceValues_ValueStartingWithOneDash: a value starting with a single
// dash is the token value and is replaced.
func TestReplaceValues_ValueStartingWithOneDash(t *testing.T) {
	got, outcome := ReplaceValues([]string{"--regtoken", "-" + testToken, "--controller-url", "u"})
	assert.Equal(t, Removed, outcome)
	assert.Equal(t, []string{"--regtoken", Placeholder, "--controller-url", "u"}, got)
}

func TestRewriteLauncherArgv_Forms(t *testing.T) {
	const root = `C:\Program Files\CFGMS`
	for name, tc := range map[string]struct{ in, want []string }{
		"equals form": {
			[]string{"run", "--root", root, "--child-args=--regtoken " + testToken},
			[]string{"run", "--root", root, "--child-args=--regtoken " + Placeholder}},
		"single dash": {
			[]string{"run", "-child-args", "--regtoken " + testToken},
			[]string{"run", "-child-args", "--regtoken " + Placeholder}},
		"single dash equals form": {
			[]string{"run", "-child-args=--regtoken=" + testToken + " --controller-url u"},
			[]string{"run", "-child-args=--regtoken=" + Placeholder + " --controller-url u"}},
	} {
		in := append([]string(nil), tc.in...)
		got, outcome := RewriteLauncherArgv(in)
		assert.Equal(t, Removed, outcome, name)
		assert.Equal(t, tc.want, got, name)
		assert.Equal(t, tc.in, in, "%s: the input argv is not modified", name)
	}

	for name, argv := range map[string][]string{
		"token as launcher argument":        {"run", "--regtoken", testToken},
		"token in child args without value": {"run", "--child-args", "--regtoken"},
	} {
		got, outcome := RewriteLauncherArgv(argv)
		assert.Equal(t, Unrecognized, outcome, name)
		assert.Equal(t, argv, got, name)
	}

	got, outcome := RewriteLauncherArgv([]string{"run", "--child-args"})
	assert.Equal(t, None, outcome, "a trailing --child-args holds no pair")
	assert.Equal(t, []string{"run", "--child-args"}, got)
}

func TestContainsFlag(t *testing.T) {
	for s, want := range map[string]bool{
		"--regtoken x":                     true,
		"--regtoken=x":                     true,
		`"--regtoken x"`:                   true,
		"<string>--regtoken</string>":      true,
		"--regtoken-file /p":               false,
		"--regtoken-file=/p":               false,
		"--controller-url https://a/b":     false,
		"x--regtoken":                      false,
		"Environment=X=--regtoken t":       true,
		"--child-args \"--regtoken-file\"": false,
	} {
		assert.Equal(t, want, ContainsFlag(s), s)
	}
}

// TestRewriteChildArgs_NeverKeepsTheValue: whatever the outcome, a rewritten
// value never holds the token.
func TestRewriteChildArgs_NeverKeepsTheValue(t *testing.T) {
	for _, in := range []string{
		"--regtoken " + testToken,
		"--regtoken=" + testToken + " --controller-url u",
		"--controller-url u --regtoken " + testToken,
	} {
		got, outcome := RewriteChildArgs(in)
		assert.Equal(t, Removed, outcome, in)
		assert.False(t, strings.Contains(got, testToken), in)
	}
}
