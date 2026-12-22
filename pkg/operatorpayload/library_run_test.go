// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package operatorpayload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testScriptHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func testLibraryRun() LibraryRun {
	return LibraryRun{
		ScriptID:     "disk-report",
		ScriptSHA256: testScriptHash("echo hi"),
		Shell:        "bash",
		Parameters:   map[string]string{"path": "/var", "depth": "2"},
	}
}

func TestLibraryRunShell_IsNotAnyOtherShell(t *testing.T) {
	assert.Equal(t, "library-script-run", LibraryRunShell)
	for _, s := range []string{ActionShell, TerminalShell, WorkflowShell,
		"bash", "sh", "zsh", "powershell", "pwsh", "cmd", "python", "python3"} {
		assert.NotEqual(t, s, LibraryRunShell)
	}
}

func TestLibraryRunContent_ExactBytes(t *testing.T) {
	got, err := LibraryRunContent(LibraryRun{
		ScriptID:     "disk-report",
		ScriptSHA256: testScriptHash("echo hi"),
		Shell:        "bash",
		Parameters:   map[string]string{"zeta": "1", "alpha": "a<b>&c", "mid": "ü"},
	})
	require.NoError(t, err)
	want := `{"v":1,"script_id":"disk-report","script_sha256":"` + testScriptHash("echo hi") +
		`","shell":"bash","parameters":{"alpha":"a<b>&c","mid":"ü","zeta":"1"}}`
	assert.Equal(t, want, string(got))
}

func TestLibraryRunContent_Deterministic(t *testing.T) {
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	first, second := map[string]string{}, map[string]string{}
	for _, k := range keys {
		first[k] = "v-" + k
	}
	for i := len(keys) - 1; i >= 0; i-- {
		second[keys[i]] = "v-" + keys[i]
	}
	for i := 0; i < 20; i++ {
		r := testLibraryRun()
		r.Parameters = first
		a, err := LibraryRunContent(r)
		require.NoError(t, err)
		r.Parameters = second
		b, err := LibraryRunContent(r)
		require.NoError(t, err)
		assert.Equal(t, a, b)
	}
}

func TestLibraryRunContent_NilAndEmptyParametersMatch(t *testing.T) {
	r := testLibraryRun()
	r.Parameters = nil
	a, err := LibraryRunContent(r)
	require.NoError(t, err)
	r.Parameters = map[string]string{}
	b, err := LibraryRunContent(r)
	require.NoError(t, err)
	assert.Equal(t, a, b)
	assert.True(t, strings.HasSuffix(string(a), `"parameters":{}}`), string(a))
}

// Every field is bound: changing any one of them changes the bytes.
func TestLibraryRunContent_InjectiveOnEachField(t *testing.T) {
	base, err := LibraryRunContent(testLibraryRun())
	require.NoError(t, err)
	changes := map[string]func(*LibraryRun){
		"script id":       func(r *LibraryRun) { r.ScriptID = "disk-report-2" },
		"script hash":     func(r *LibraryRun) { r.ScriptSHA256 = testScriptHash("echo hi ") },
		"shell":           func(r *LibraryRun) { r.Shell = "sh" },
		"parameter value": func(r *LibraryRun) { r.Parameters = map[string]string{"path": "/etc", "depth": "2"} },
		"parameter added": func(r *LibraryRun) {
			r.Parameters = map[string]string{"path": "/var", "depth": "2", "extra": ""}
		},
		"parameter removed": func(r *LibraryRun) { r.Parameters = map[string]string{"path": "/var"} },
		"parameter renamed": func(r *LibraryRun) { r.Parameters = map[string]string{"path": "/var", "level": "2"} },
		"no parameters":     func(r *LibraryRun) { r.Parameters = nil },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			r := testLibraryRun()
			change(&r)
			got, err := LibraryRunContent(r)
			require.NoError(t, err)
			assert.NotEqual(t, base, got)
		})
	}

	// Moving text between fields does not collide: JSON quoting keeps the
	// boundaries.
	a, err := LibraryRunContent(LibraryRun{ScriptID: "a\",\"shell\":\"b", ScriptSHA256: testScriptHash("x"), Shell: "c"})
	require.NoError(t, err)
	b, err := LibraryRunContent(LibraryRun{ScriptID: "a", ScriptSHA256: testScriptHash("x"), Shell: "b\",\"shell\":\"c"})
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}

func TestLibraryRunContent_Rejects(t *testing.T) {
	cases := map[string]func(*LibraryRun){
		"empty script id":      func(r *LibraryRun) { r.ScriptID = "" },
		"empty shell":          func(r *LibraryRun) { r.Shell = "" },
		"empty hash":           func(r *LibraryRun) { r.ScriptSHA256 = "" },
		"short hash":           func(r *LibraryRun) { r.ScriptSHA256 = r.ScriptSHA256[:63] },
		"upper-case hash":      func(r *LibraryRun) { r.ScriptSHA256 = strings.ToUpper(r.ScriptSHA256) },
		"non-hex hash":         func(r *LibraryRun) { r.ScriptSHA256 = strings.Repeat("g", 64) },
		"empty param key":      func(r *LibraryRun) { r.Parameters = map[string]string{"": "x"} },
		"control in script id": func(r *LibraryRun) { r.ScriptID = "a\nb" },
		"control in shell":     func(r *LibraryRun) { r.Shell = "bash\x00" },
		"control in key":       func(r *LibraryRun) { r.Parameters = map[string]string{"p\r": "x"} },
		"control in value":     func(r *LibraryRun) { r.Parameters = map[string]string{"p": "x\x7f"} },
		"invalid utf8 value":   func(r *LibraryRun) { r.Parameters = map[string]string{"p": "x\xff"} },
		"invalid utf8 id":      func(r *LibraryRun) { r.ScriptID = "id\xff" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := testLibraryRun()
			mutate(&r)
			_, err := LibraryRunContent(r)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope))
		})
	}
}

// The same content under LibraryRunShell and under any other shell yields
// different signed bytes, so a signature for one purpose never verifies as another.
func TestLibraryRunShell_SignedBytesDifferFromOtherPurposes(t *testing.T) {
	content, err := LibraryRunContent(testLibraryRun())
	require.NoError(t, err)
	mk := func(shell string) Envelope {
		return Envelope{Content: content, Shell: shell, Targets: []string{"s1"}, Nonce: "n1",
			ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	}
	run, err := CanonicalBytes(mk(LibraryRunShell))
	require.NoError(t, err)
	runHash, err := ChallengeHash(mk(LibraryRunShell))
	require.NoError(t, err)
	for _, shell := range []string{ActionShell, TerminalShell, WorkflowShell, "bash", "powershell"} {
		other, err := CanonicalBytes(mk(shell))
		require.NoError(t, err)
		assert.NotEqual(t, run, other, shell)
		h, err := ChallengeHash(mk(shell))
		require.NoError(t, err)
		assert.NotEqual(t, runHash, h, shell)
	}
}
