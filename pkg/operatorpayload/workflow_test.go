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

var (
	testWorkflowHash   = strings.Repeat("ab", 32)
	testWorkflowExpiry = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
)

func testWorkflow() WorkflowVersion {
	return WorkflowVersion{TenantID: "root/msp-a/client-1", Name: "onboard<user>&co", Version: "3", ContentHash: testWorkflowHash}
}

func TestWorkflowEnvelope_GoldenBytes(t *testing.T) {
	e, err := WorkflowEnvelope(testWorkflow(), "nonce-1", testWorkflowExpiry)
	require.NoError(t, err)
	got, err := CanonicalBytes(e)
	require.NoError(t, err)

	want, err := os.ReadFile("testdata/workflow_canonical.golden")
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))

	content, err := os.ReadFile("testdata/workflow_content.golden")
	require.NoError(t, err)
	assert.Equal(t, string(content), string(e.Content))
}

func TestWorkflowEnvelope_AnyFieldChangesChallengeHash(t *testing.T) {
	base, err := WorkflowEnvelope(testWorkflow(), "n", testWorkflowExpiry)
	require.NoError(t, err)
	baseHash, err := ChallengeHash(base)
	require.NoError(t, err)

	mutations := map[string]func(*WorkflowVersion){
		"tenant":  func(w *WorkflowVersion) { w.TenantID = "root/msp-a/client-2" },
		"name":    func(w *WorkflowVersion) { w.Name = "other" },
		"version": func(w *WorkflowVersion) { w.Version = "4" },
		"hash":    func(w *WorkflowVersion) { w.ContentHash = strings.Repeat("cd", 32) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			mutate(&w)
			e, err := WorkflowEnvelope(w, "n", testWorkflowExpiry)
			require.NoError(t, err)
			h, err := ChallengeHash(e)
			require.NoError(t, err)
			assert.NotEqual(t, baseHash, h)
		})
	}
}

func TestWorkflowEnvelope_ChallengeHashDistinctFromOtherEnvelopes(t *testing.T) {
	e, err := WorkflowEnvelope(testWorkflow(), "n", testWorkflowExpiry)
	require.NoError(t, err)
	wfHash, err := ChallengeHash(e)
	require.NoError(t, err)

	for _, shell := range []string{ActionShell, TerminalShell, "bash", "powershell", "sh"} {
		other := e
		other.Shell = shell
		h, err := ChallengeHash(other)
		require.NoError(t, err)
		assert.NotEqual(t, wfHash, h, "shell %s", shell)
	}

	// Real action and terminal content built by their own constructors.
	actionContent, err := ActionContent(Action{Verb: "v", TargetKind: "k", TargetName: "n"})
	require.NoError(t, err)
	termContent, err := TerminalContent(testWorkflow().TenantID, "bash")
	require.NoError(t, err)
	for shell, content := range map[string][]byte{ActionShell: actionContent, TerminalShell: termContent} {
		h, err := ChallengeHash(Envelope{Content: content, Shell: shell, Targets: e.Targets, Nonce: "n", ExpiresAt: testWorkflowExpiry})
		require.NoError(t, err)
		assert.NotEqual(t, wfHash, h)
	}
}

func TestWorkflowEnvelope_TargetsIsTenant(t *testing.T) {
	e, err := WorkflowEnvelope(testWorkflow(), "n", testWorkflowExpiry)
	require.NoError(t, err)
	assert.Equal(t, []string{"root/msp-a/client-1"}, e.Targets)
	assert.Equal(t, WorkflowShell, e.Shell)
}

func TestWorkflowShell_NotScriptShell(t *testing.T) {
	assert.NotEqual(t, ActionShell, WorkflowShell)
	assert.NotEqual(t, TerminalShell, WorkflowShell)
	for _, s := range []string{"bash", "sh", "powershell", "pwsh", "cmd", "zsh"} {
		assert.NotEqual(t, s, WorkflowShell)
	}
}

func TestWorkflowEnvelope_Rejects(t *testing.T) {
	cases := map[string]func(*WorkflowVersion){
		"empty tenant":       func(w *WorkflowVersion) { w.TenantID = "" },
		"empty name":         func(w *WorkflowVersion) { w.Name = "" },
		"empty version":      func(w *WorkflowVersion) { w.Version = "" },
		"empty hash":         func(w *WorkflowVersion) { w.ContentHash = "" },
		"pipe in tenant":     func(w *WorkflowVersion) { w.TenantID = "a|b" },
		"comma in tenant":    func(w *WorkflowVersion) { w.TenantID = "a,b" },
		"control in name":    func(w *WorkflowVersion) { w.Name = "a\nb" },
		"control in version": func(w *WorkflowVersion) { w.Version = "1\x00" },
		"control in tenant":  func(w *WorkflowVersion) { w.TenantID = "a\tb" },
		"invalid utf8":       func(w *WorkflowVersion) { w.Name = "n\xff" },
		"short hash":         func(w *WorkflowVersion) { w.ContentHash = "abcd" },
		"non-hex hash":       func(w *WorkflowVersion) { w.ContentHash = strings.Repeat("zz", 32) },
		"uppercase hash":     func(w *WorkflowVersion) { w.ContentHash = strings.Repeat("AB", 32) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			mutate(&w)
			_, err := WorkflowContent(w)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope))
			_, err = WorkflowEnvelope(w, "n", testWorkflowExpiry)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope))
		})
	}
}

func TestWorkflowEnvelope_RejectsBadEnvelopeFields(t *testing.T) {
	_, err := WorkflowEnvelope(testWorkflow(), "", testWorkflowExpiry)
	assert.True(t, errors.Is(err, ErrInvalidEnvelope))
	_, err = WorkflowEnvelope(testWorkflow(), "a|b", testWorkflowExpiry)
	assert.True(t, errors.Is(err, ErrInvalidEnvelope))
	_, err = WorkflowEnvelope(testWorkflow(), "n", time.Time{})
	assert.True(t, errors.Is(err, ErrInvalidEnvelope))
}

func TestWorkflowContent_ExactForm(t *testing.T) {
	got, err := WorkflowContent(WorkflowVersion{TenantID: "t", Name: "n", Version: "1", ContentHash: testWorkflowHash})
	require.NoError(t, err)
	assert.Equal(t, `{"v":1,"tenant_id":"t","name":"n","version":"1","content_hash":"`+testWorkflowHash+`"}`, string(got))
}

func testBindings() []WorkflowScriptBinding {
	return []WorkflowScriptBinding{
		{ScriptID: "b-script", ScriptVersion: "1.0.0", ApprovalHash: strings.Repeat("11", 32)},
		{ScriptID: "a-script", ScriptVersion: "2.1.0", ApprovalHash: strings.Repeat("22", 32)},
	}
}

func workflowChallenge(t *testing.T, w WorkflowVersion) (Envelope, [32]byte) {
	t.Helper()
	e, err := WorkflowEnvelope(w, "n", testWorkflowExpiry)
	require.NoError(t, err)
	h, err := ChallengeHash(e)
	require.NoError(t, err)
	return e, h
}

func TestWorkflowEnvelope_ScriptBindingsChangeContent(t *testing.T) {
	baseEnv, baseHash := workflowChallenge(t, testWorkflow())

	bound := testWorkflow()
	bound.ScriptBindings = testBindings()
	env, hash := workflowChallenge(t, bound)
	assert.NotEqual(t, baseHash, hash)
	assert.NotEqual(t, string(baseEnv.Content), string(env.Content))
	assert.Contains(t, string(env.Content), `"script_bindings"`)

	mutations := map[string]func([]WorkflowScriptBinding) []WorkflowScriptBinding{
		"hash": func(b []WorkflowScriptBinding) []WorkflowScriptBinding {
			b[0].ApprovalHash = strings.Repeat("33", 32)
			return b
		},
		"version": func(b []WorkflowScriptBinding) []WorkflowScriptBinding { b[0].ScriptVersion = "1.0.1"; return b },
		"id":      func(b []WorkflowScriptBinding) []WorkflowScriptBinding { b[0].ScriptID = "c-script"; return b },
		"removed": func(b []WorkflowScriptBinding) []WorkflowScriptBinding { return b[:1] },
		"added": func(b []WorkflowScriptBinding) []WorkflowScriptBinding {
			return append(b, WorkflowScriptBinding{ScriptID: "z", ScriptVersion: "1.0.0", ApprovalHash: strings.Repeat("44", 32)})
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.ScriptBindings = mutate(testBindings())
			_, h := workflowChallenge(t, w)
			assert.NotEqual(t, hash, h)
		})
	}
}

func TestWorkflowEnvelope_ScriptBindingOrderDoesNotChangeBytes(t *testing.T) {
	a := testWorkflow()
	a.ScriptBindings = testBindings()
	b := testWorkflow()
	b.ScriptBindings = testBindings()
	b.ScriptBindings[0], b.ScriptBindings[1] = b.ScriptBindings[1], b.ScriptBindings[0]

	ea, ha := workflowChallenge(t, a)
	eb, hb := workflowChallenge(t, b)
	assert.Equal(t, string(ea.Content), string(eb.Content))
	assert.Equal(t, ha, hb)
	assert.Equal(t, "b-script", a.ScriptBindings[0].ScriptID, "the caller's slice is not reordered")
}

func TestWorkflowEnvelope_NoBindingsIsByteIdenticalToBefore(t *testing.T) {
	want, err := os.ReadFile("testdata/workflow_content.golden")
	require.NoError(t, err)
	for name, bindings := range map[string][]WorkflowScriptBinding{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.ScriptBindings = bindings
			e, _ := workflowChallenge(t, w)
			assert.Equal(t, string(want), string(e.Content))
			assert.NotContains(t, string(e.Content), "script_bindings")
		})
	}
}

func TestWorkflowEnvelope_ScriptBindingsRefused(t *testing.T) {
	good := WorkflowScriptBinding{ScriptID: "a", ScriptVersion: "1.0.0", ApprovalHash: strings.Repeat("11", 32)}
	with := func(mut func(*WorkflowScriptBinding)) []WorkflowScriptBinding {
		b := good
		mut(&b)
		return []WorkflowScriptBinding{b}
	}
	cases := map[string][]WorkflowScriptBinding{
		"duplicate":      {good, good},
		"empty id":       with(func(b *WorkflowScriptBinding) { b.ScriptID = "" }),
		"empty version":  with(func(b *WorkflowScriptBinding) { b.ScriptVersion = "" }),
		"empty hash":     with(func(b *WorkflowScriptBinding) { b.ApprovalHash = "" }),
		"short hash":     with(func(b *WorkflowScriptBinding) { b.ApprovalHash = "abcd" }),
		"uppercase hash": with(func(b *WorkflowScriptBinding) { b.ApprovalHash = strings.Repeat("AB", 32) }),
		"non-hex hash":   with(func(b *WorkflowScriptBinding) { b.ApprovalHash = strings.Repeat("zz", 32) }),
		"control char":   with(func(b *WorkflowScriptBinding) { b.ScriptID = "a\nb" }),
	}
	for name, bindings := range cases {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.ScriptBindings = bindings
			_, err := WorkflowEnvelope(w, "n", testWorkflowExpiry)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
			_, err = WorkflowContent(w)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
		})
	}
}

func testCallBindings() []WorkflowCallBinding {
	return []WorkflowCallBinding{
		{Name: "b-child", Version: "1.0.0", ContentHash: strings.Repeat("33", 32)},
		{Name: "a-child", Version: "2.1.0", ContentHash: strings.Repeat("44", 32)},
	}
}

func TestWorkflowEnvelope_WorkflowBindingsExactForm(t *testing.T) {
	w := WorkflowVersion{TenantID: "t", Name: "n", Version: "1", ContentHash: testWorkflowHash,
		WorkflowBindings: testCallBindings()}
	got, err := WorkflowContent(w)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1,"tenant_id":"t","name":"n","version":"1","content_hash":"`+testWorkflowHash+`",`+
		`"workflow_bindings":[{"name":"a-child","version":"2.1.0","content_hash":"`+strings.Repeat("44", 32)+`"},`+
		`{"name":"b-child","version":"1.0.0","content_hash":"`+strings.Repeat("33", 32)+`"}]}`, string(got))

	w.ScriptBindings = []WorkflowScriptBinding{{ScriptID: "s", ScriptVersion: "1", ApprovalHash: strings.Repeat("11", 32)}}
	got, err = WorkflowContent(w)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1,"tenant_id":"t","name":"n","version":"1","content_hash":"`+testWorkflowHash+`",`+
		`"script_bindings":[{"script_id":"s","script_version":"1","approval_hash":"`+strings.Repeat("11", 32)+`"}],`+
		`"workflow_bindings":[{"name":"a-child","version":"2.1.0","content_hash":"`+strings.Repeat("44", 32)+`"},`+
		`{"name":"b-child","version":"1.0.0","content_hash":"`+strings.Repeat("33", 32)+`"}]}`, string(got))
}

func TestWorkflowEnvelope_WorkflowBindingsChangeContent(t *testing.T) {
	baseEnv, baseHash := workflowChallenge(t, testWorkflow())

	bound := testWorkflow()
	bound.WorkflowBindings = testCallBindings()
	env, hash := workflowChallenge(t, bound)
	assert.NotEqual(t, baseHash, hash)
	assert.NotEqual(t, string(baseEnv.Content), string(env.Content))
	assert.Contains(t, string(env.Content), `"workflow_bindings"`)

	mutations := map[string]func([]WorkflowCallBinding) []WorkflowCallBinding{
		"hash": func(b []WorkflowCallBinding) []WorkflowCallBinding {
			b[0].ContentHash = strings.Repeat("55", 32)
			return b
		},
		"version": func(b []WorkflowCallBinding) []WorkflowCallBinding { b[0].Version = "1.0.1"; return b },
		"name":    func(b []WorkflowCallBinding) []WorkflowCallBinding { b[0].Name = "c-child"; return b },
		"removed": func(b []WorkflowCallBinding) []WorkflowCallBinding { return b[:1] },
		"added": func(b []WorkflowCallBinding) []WorkflowCallBinding {
			return append(b, WorkflowCallBinding{Name: "z", Version: "1.0.0", ContentHash: strings.Repeat("66", 32)})
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.WorkflowBindings = mutate(testCallBindings())
			_, h := workflowChallenge(t, w)
			assert.NotEqual(t, hash, h)
		})
	}
}

func TestWorkflowEnvelope_WorkflowBindingOrderDoesNotChangeBytes(t *testing.T) {
	a := testWorkflow()
	a.WorkflowBindings = testCallBindings()
	b := testWorkflow()
	b.WorkflowBindings = testCallBindings()
	b.WorkflowBindings[0], b.WorkflowBindings[1] = b.WorkflowBindings[1], b.WorkflowBindings[0]

	ea, ha := workflowChallenge(t, a)
	eb, hb := workflowChallenge(t, b)
	assert.Equal(t, string(ea.Content), string(eb.Content))
	assert.Equal(t, ha, hb)
	assert.Equal(t, "b-child", a.WorkflowBindings[0].Name, "the caller's slice is not reordered")
}

// An envelope published before workflow bindings existed (none, or script bindings
// only) signs exactly the bytes it always did, so its stored assertion still verifies.
func TestWorkflowEnvelope_NoWorkflowBindingsIsByteIdenticalToBefore(t *testing.T) {
	want, err := os.ReadFile("testdata/workflow_content.golden")
	require.NoError(t, err)
	wantCanonical, err := os.ReadFile("testdata/workflow_canonical.golden")
	require.NoError(t, err)
	for name, bindings := range map[string][]WorkflowCallBinding{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.WorkflowBindings = bindings
			e, err := WorkflowEnvelope(w, "nonce-1", testWorkflowExpiry)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(e.Content))
			canonical, err := CanonicalBytes(e)
			require.NoError(t, err)
			assert.Equal(t, string(wantCanonical), string(canonical))
			assert.NotContains(t, string(e.Content), "workflow_bindings")

			w.ScriptBindings = []WorkflowScriptBinding{{ScriptID: "s", ScriptVersion: "1", ApprovalHash: strings.Repeat("11", 32)}}
			got, err := WorkflowContent(w)
			require.NoError(t, err)
			assert.Equal(t, `{"v":1,"tenant_id":"root/msp-a/client-1","name":"onboard<user>&co","version":"3","content_hash":"`+
				testWorkflowHash+`","script_bindings":[{"script_id":"s","script_version":"1","approval_hash":"`+
				strings.Repeat("11", 32)+`"}]}`, string(got), "a script-bound envelope is unchanged")
		})
	}
}

func TestWorkflowEnvelope_WorkflowBindingsRefused(t *testing.T) {
	good := WorkflowCallBinding{Name: "child", Version: "1.0.0", ContentHash: strings.Repeat("11", 32)}
	with := func(mut func(*WorkflowCallBinding)) []WorkflowCallBinding {
		b := good
		mut(&b)
		return []WorkflowCallBinding{b}
	}
	other := good
	other.Version = "2.0.0"
	cases := map[string][]WorkflowCallBinding{
		"duplicate":          {good, good},
		"duplicate name":     {good, other},
		"empty name":         with(func(b *WorkflowCallBinding) { b.Name = "" }),
		"empty version":      with(func(b *WorkflowCallBinding) { b.Version = "" }),
		"empty hash":         with(func(b *WorkflowCallBinding) { b.ContentHash = "" }),
		"short hash":         with(func(b *WorkflowCallBinding) { b.ContentHash = "abcd" }),
		"uppercase hash":     with(func(b *WorkflowCallBinding) { b.ContentHash = strings.Repeat("AB", 32) }),
		"non-hex hash":       with(func(b *WorkflowCallBinding) { b.ContentHash = strings.Repeat("zz", 32) }),
		"control char":       with(func(b *WorkflowCallBinding) { b.Name = "a\nb" }),
		"control in version": with(func(b *WorkflowCallBinding) { b.Version = "1\x00" }),
		"invalid utf8":       with(func(b *WorkflowCallBinding) { b.Name = "n\xff" }),
		"script-run name":    with(func(b *WorkflowCallBinding) { b.Name = ScriptRunWorkflowPrefix + "inventory" }),
	}
	for name, bindings := range cases {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.WorkflowBindings = bindings
			_, err := WorkflowEnvelope(w, "n", testWorkflowExpiry)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
			_, err = WorkflowContent(w)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
		})
	}
}

// A binding of a version that calls no workflow carries no bindings_hash and signs
// exactly the bytes a binding signed before the field existed.
func TestWorkflowEnvelope_LeafBindingIsByteIdenticalToBefore(t *testing.T) {
	w := WorkflowVersion{TenantID: "t", Name: "n", Version: "1", ContentHash: testWorkflowHash,
		WorkflowBindings: testCallBindings()}
	got, err := WorkflowContent(w)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1,"tenant_id":"t","name":"n","version":"1","content_hash":"`+testWorkflowHash+`",`+
		`"workflow_bindings":[{"name":"a-child","version":"2.1.0","content_hash":"`+strings.Repeat("44", 32)+`"},`+
		`{"name":"b-child","version":"1.0.0","content_hash":"`+strings.Repeat("33", 32)+`"}]}`, string(got))
	assert.NotContains(t, string(got), "bindings_hash")
}

func TestWorkflowEnvelope_BindingsHashExactFormAndChangesEnvelope(t *testing.T) {
	leaf := testWorkflow()
	leaf.WorkflowBindings = testCallBindings()
	_, leafHash := workflowChallenge(t, leaf)

	calling := testWorkflow()
	calling.WorkflowBindings = testCallBindings()
	calling.WorkflowBindings[1].BindingsHash = strings.Repeat("77", 32)
	env, callingHash := workflowChallenge(t, calling)
	assert.NotEqual(t, leafHash, callingHash)
	assert.Contains(t, string(env.Content), `{"name":"a-child","version":"2.1.0","content_hash":"`+
		strings.Repeat("44", 32)+`","bindings_hash":"`+strings.Repeat("77", 32)+`"}`)

	other := testWorkflow()
	other.WorkflowBindings = testCallBindings()
	other.WorkflowBindings[1].BindingsHash = strings.Repeat("78", 32)
	_, otherHash := workflowChallenge(t, other)
	assert.NotEqual(t, callingHash, otherHash)
}

func TestWorkflowEnvelope_BindingsHashRefused(t *testing.T) {
	for name, h := range map[string]string{
		"short":     "abcd",
		"uppercase": strings.Repeat("AB", 32),
		"non-hex":   strings.Repeat("zz", 32),
		"control":   strings.Repeat("ab", 31) + "a\n",
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorkflow()
			w.WorkflowBindings = []WorkflowCallBinding{{Name: "child", Version: "1.0.0",
				ContentHash: strings.Repeat("11", 32), BindingsHash: h}}
			_, err := WorkflowEnvelope(w, "n", testWorkflowExpiry)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
			_, err = WorkflowBindingsHash(w.WorkflowBindings)
			assert.True(t, errors.Is(err, ErrInvalidEnvelope), "got %v", err)
		})
	}
}

func TestWorkflowBindingsHash(t *testing.T) {
	for name, empty := range map[string][]WorkflowCallBinding{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			h, err := WorkflowBindingsHash(empty)
			require.NoError(t, err)
			assert.Empty(t, h)
		})
	}

	bindings := testCallBindings()
	h, err := WorkflowBindingsHash(bindings)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(`[{"name":"a-child","version":"2.1.0","content_hash":"` + strings.Repeat("44", 32) + `"},` +
		`{"name":"b-child","version":"1.0.0","content_hash":"` + strings.Repeat("33", 32) + `"}]`))
	assert.Equal(t, hex.EncodeToString(sum[:]), h, "sha256 of the sorted canonical JSON, lowercase hex")
	assert.Equal(t, "b-child", bindings[0].Name, "the caller's slice is not reordered")

	reordered := []WorkflowCallBinding{bindings[1], bindings[0]}
	h2, err := WorkflowBindingsHash(reordered)
	require.NoError(t, err)
	assert.Equal(t, h, h2)

	mutations := map[string]func(b []WorkflowCallBinding){
		"version":       func(b []WorkflowCallBinding) { b[0].Version = "1.0.1" },
		"content hash":  func(b []WorkflowCallBinding) { b[0].ContentHash = strings.Repeat("55", 32) },
		"bindings hash": func(b []WorkflowCallBinding) { b[0].BindingsHash = strings.Repeat("66", 32) },
		"name":          func(b []WorkflowCallBinding) { b[0].Name = "c-child" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b := testCallBindings()
			mutate(b)
			got, err := WorkflowBindingsHash(b)
			require.NoError(t, err)
			assert.NotEqual(t, h, got)
		})
	}

	_, err = WorkflowBindingsHash([]WorkflowCallBinding{bindings[0], bindings[0]})
	assert.True(t, errors.Is(err, ErrInvalidEnvelope), "a list the envelope refuses has no hash: %v", err)
}
