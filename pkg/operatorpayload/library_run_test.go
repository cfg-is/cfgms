// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package operatorpayload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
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

// goldenLibraryRun is the run whose content testdata/library_run_content.golden
// holds. The golden file was written by the content format before
// ControllerParameters existed, so these bytes are what shipped stewards verify.
func goldenLibraryRun() LibraryRun {
	return LibraryRun{
		ScriptID:     "disk-report",
		ScriptSHA256: testScriptHash("echo hi"),
		Shell:        "bash",
		Parameters:   map[string]string{"zeta": "1", "alpha": "a<b>&c", "mid": "ü", "path": "/var/log"},
	}
}

// A run without controller-filled parameters (nil or empty) encodes byte for byte
// as before the field existed, so a shipped locked steward keeps verifying it.
func TestLibraryRunContent_GoldenBytesWithoutControllerParameters(t *testing.T) {
	want, err := os.ReadFile("testdata/library_run_content.golden")
	require.NoError(t, err)
	for name, names := range map[string][]string{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			r := goldenLibraryRun()
			r.ControllerParameters = names
			got, err := LibraryRunContent(r)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(got))
			assert.NotContains(t, string(got), "controller_parameters")
		})
	}
}

func TestLibraryRunContent_ControllerParametersExactBytes(t *testing.T) {
	r := testLibraryRun()
	r.Parameters = map[string]string{"path": "/var"}
	r.ControllerParameters = []string{"site_code", "asset_tag", "site_code", "Zone"}
	got, err := LibraryRunContent(r)
	require.NoError(t, err)
	want := `{"v":1,"script_id":"disk-report","script_sha256":"` + testScriptHash("echo hi") +
		`","shell":"bash","parameters":{"path":"/var"},"controller_parameters":["Zone","asset_tag","site_code"]}`
	assert.Equal(t, want, string(got))
}

// The order and repetition of the controller-parameter names never change the
// signed bytes, and the caller's slice is not reordered.
func TestLibraryRunContent_ControllerParametersOrderIndependent(t *testing.T) {
	a := testLibraryRun()
	a.ControllerParameters = []string{"c", "a", "b"}
	b := testLibraryRun()
	b.ControllerParameters = []string{"b", "c", "a", "a"}
	ga, err := LibraryRunContent(a)
	require.NoError(t, err)
	gb, err := LibraryRunContent(b)
	require.NoError(t, err)
	assert.Equal(t, ga, gb)
	assert.Equal(t, []string{"c", "a", "b"}, a.ControllerParameters, "the input slice is left as given")
}

// A name may not be both a value the person signed and one the controller fills.
func TestLibraryRunContent_ControllerParameterOverlapRefused(t *testing.T) {
	r := testLibraryRun()
	r.ControllerParameters = []string{"site_code", "path"}
	_, err := LibraryRunContent(r)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidEnvelope)
	assert.Contains(t, err.Error(), "both")
}

func TestLibraryRunContent_ControllerParameterNameRules(t *testing.T) {
	for name, bad := range map[string]string{
		"empty":        "",
		"control char": "site\ncode",
		"invalid utf8": "site\xff",
	} {
		t.Run(name, func(t *testing.T) {
			r := testLibraryRun()
			r.ControllerParameters = []string{"ok", bad}
			_, err := LibraryRunContent(r)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidEnvelope)
		})
	}
}

// Moving a name between the signed values and the controller-filled names, adding
// or removing one, always changes the bytes.
func TestLibraryRunContent_ControllerParametersInjective(t *testing.T) {
	base := testLibraryRun()
	base.ControllerParameters = []string{"site_code"}
	baseBytes, err := LibraryRunContent(base)
	require.NoError(t, err)
	none, err := LibraryRunContent(testLibraryRun())
	require.NoError(t, err)
	assert.NotEqual(t, none, baseBytes, "adding a controller-filled name changes the bytes")

	changes := map[string]func(*LibraryRun){
		"name renamed": func(r *LibraryRun) { r.ControllerParameters = []string{"site"} },
		"name added":   func(r *LibraryRun) { r.ControllerParameters = []string{"site_code", "asset_tag"} },
		"name removed": func(r *LibraryRun) { r.ControllerParameters = nil },
		"name moved to the signed values": func(r *LibraryRun) {
			r.Parameters = map[string]string{"path": "/var", "depth": "2", "site_code": ""}
			r.ControllerParameters = nil
		},
		"signed value moved to the controller": func(r *LibraryRun) {
			r.Parameters = map[string]string{"path": "/var"}
			r.ControllerParameters = []string{"site_code", "depth"}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			r := testLibraryRun()
			r.ControllerParameters = []string{"site_code"}
			change(&r)
			got, err := LibraryRunContent(r)
			require.NoError(t, err)
			assert.NotEqual(t, baseBytes, got)
		})
	}

	// A name cannot be smuggled across the list boundary: JSON quoting keeps it.
	a := testLibraryRun()
	a.ControllerParameters = []string{`a","b`}
	b := testLibraryRun()
	b.ControllerParameters = []string{"a", "b"}
	ga, err := LibraryRunContent(a)
	require.NoError(t, err)
	gb, err := LibraryRunContent(b)
	require.NoError(t, err)
	assert.NotEqual(t, ga, gb)
}
