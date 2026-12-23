// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package script

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The signed parameter values are the run inputs and the static defaults, never a
// DNA value or an admin binding.
func TestLockedRunParameters_InputsAndDefaultsOnly(t *testing.T) {
	meta := &ScriptMetadata{Parameters: []ScriptParameter{
		{Name: "zone", Required: true},
		{Name: "level", Default: 3},
		{Name: "site", DNAPath: "network.site_code", Default: "hq"},
		{Name: "owner", DNAPath: "owner.name", Required: true},
		{Name: "unset"},
	}}
	got := LockedRunParameters(meta, map[string]string{"zone": "eu", "extra": "x"})
	assert.Equal(t, map[string]string{"zone": "eu", "level": "3", "site": "hq", "extra": "x"}, got)
	assert.Equal(t, map[string]string{"a": "b"}, LockedRunParameters(nil, map[string]string{"a": "b"}))
	assert.Empty(t, LockedRunParameters(nil, nil))
}

// A person's run splits into the values the person signs (run inputs and static
// defaults) and the names of the DNA-bound parameters the controller fills at
// dispatch: every DNA-bound parameter (dna_path or admin binding) given no run input,
// whether or not it has a default, so the steward is given the same value an
// unsigned run gets. A DNA-bound parameter given a run input is signed.
func TestPersonRunParameters_SplitsSignedAndControllerFilled(t *testing.T) {
	meta := &ScriptMetadata{Parameters: []ScriptParameter{
		{Name: "zone", Required: true},
		{Name: "level", Default: 3},
		{Name: "site", DNAPath: "network.site_code", Default: "hq"},
		{Name: "owner", DNAPath: "owner.name", Required: true},
		{Name: "region", DNAPath: "geo.region"},
		{Name: "rack", Default: "r1"},
		{Name: "unset"},
	}}
	bindings := map[string]string{"rack": "dc.rack", "undeclared": "x.y"}
	signed, controller := PersonRunParameters(meta, bindings, map[string]string{"zone": "eu", "region": "emea", "extra": "x"})
	assert.Equal(t, map[string]string{"zone": "eu", "level": "3", "region": "emea", "extra": "x"}, signed)
	assert.Equal(t, []string{"owner", "rack", "site"}, controller, "sorted; a binding of an undeclared name binds nothing")

	signed, controller = PersonRunParameters(&ScriptMetadata{Parameters: []ScriptParameter{{Name: "zone"}}}, nil, map[string]string{"zone": "eu"})
	assert.Equal(t, map[string]string{"zone": "eu"}, signed)
	assert.Nil(t, controller, "no DNA-bound parameter: no controller-filled names")
	signed, controller = PersonRunParameters(nil, nil, nil)
	assert.Empty(t, signed)
	assert.Nil(t, controller)
}

func TestDeclaresDNABoundParameter(t *testing.T) {
	plain := &ScriptMetadata{Parameters: []ScriptParameter{{Name: "zone"}}}
	assert.False(t, DeclaresDNABoundParameter(plain, nil))
	assert.False(t, DeclaresDNABoundParameter(nil, map[string]string{"zone": "a.b"}))
	assert.False(t, DeclaresDNABoundParameter(plain, map[string]string{"other": "a.b"}), "a binding of an undeclared name binds nothing")
	assert.True(t, DeclaresDNABoundParameter(plain, map[string]string{"zone": "a.b"}))
	assert.True(t, DeclaresDNABoundParameter(&ScriptMetadata{Parameters: []ScriptParameter{{Name: "s", DNAPath: "x"}}}, nil))
}

func TestPersonRunSignature_RoundTripsThroughMetadata(t *testing.T) {
	sig := &PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: "s", ScriptSHA256: "h", Shell: "bash", Parameters: map[string]string{"a": "b"},
		Targets: []string{"d1"}, Nonce: "n", ExpiresAt: time.Now().UTC().Truncate(time.Second), Algorithm: "rsa-sha256",
	}, DNABound: true, WebAuthnManifest: "m"}
	meta := map[string]interface{}{}
	StampPersonRunSignature(meta, sig)
	e := &QueuedExecution{Metadata: meta}
	got, ok := e.PersonRunSignature()
	require.True(t, ok)
	assert.Equal(t, sig, got)

	StampPersonRunSignature(meta, nil)
	for _, bad := range []interface{}{"", "not json", `{"script_id":"s"}`, 7} {
		_, ok := (&QueuedExecution{Metadata: map[string]interface{}{MetaPersonRunSignature: bad}}).PersonRunSignature()
		assert.False(t, ok, bad)
	}
	_, ok = (&QueuedExecution{}).PersonRunSignature()
	assert.False(t, ok)
}

// The run origin an entry records never carries the run signature.
func TestWithOrigin_DropsTheRunSignature(t *testing.T) {
	o := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct", RunSignature: &business.RunSignature{Nonce: "n"}}
	got, ok := (&QueuedExecution{}).WithOrigin(o).RunOrigin()
	require.True(t, ok)
	assert.Nil(t, got.RunSignature)
	assert.NotNil(t, o.RunSignature, "the caller's origin is unchanged")
}

// The retry of an idempotent run never carries the person's run signature: the
// person signed one run, and the attempt that ran spent it. Other Metadata is copied.
func TestRetryCopy_DropsThePersonRunSignature(t *testing.T) {
	meta := map[string]interface{}{"retry_count": 0, "label": "x"}
	StampPersonRunSignature(meta, &PersonRunSignature{RunSignature: business.RunSignature{ScriptID: "s", Nonce: "n"}})
	e := &QueuedExecution{ExecutionID: "first", Metadata: meta}
	_, ok := e.PersonRunSignature()
	require.True(t, ok)

	retry := e.RetryCopy("retry-1")
	_, ok = retry.PersonRunSignature()
	assert.False(t, ok)
	assert.NotContains(t, retry.Metadata, MetaPersonRunSignature)
	assert.Equal(t, "x", retry.Metadata["label"])
	_, ok = e.PersonRunSignature()
	assert.True(t, ok, "the entry retried is unchanged")
}
