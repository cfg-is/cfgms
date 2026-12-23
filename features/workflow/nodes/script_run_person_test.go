// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Epic #6900: the run step records the person's verified run signature on the queue
// entries of that person's run now, so the dispatcher can send it to a locked
// steward. It records one only for the run that records an operator principal, and
// only when the signature is over exactly the run the step starts.

// personRunSignature is an X.509 run signature over the fixture's run of vs with
// the literal values params, signed for targets.
func personRunSignature(vs *script.VersionedScript, params map[string]string, targets ...string) *business.RunSignature {
	sum := sha256.Sum256([]byte(vs.Content))
	return &business.RunSignature{
		ScriptID: vs.Metadata.ID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: string(vs.Metadata.Shell),
		Parameters: script.LockedRunParameters(vs.Metadata, params), Targets: targets, Nonce: "nonce-1",
		ExpiresAt: time.Now().Add(4 * time.Minute).UTC().Truncate(time.Second),
		Algorithm: "rsa-sha256", Value: "c2ln", PublicKey: "operator certificate",
	}
}

// runWithSignature starts the fixture's published run workflow with the inputs
// targets=all and param_zone=eu as by, with a person origin carrying sig, and
// returns the entries queued per device.
func (f *runStepFixture) runWithSignature(t *testing.T, vw *workflow.VersionedWorkflow, by workflow.RunInitiator,
	kind string, sig *business.RunSignature) map[string]*script.QueuedExecution {
	t.Helper()
	origin := business.RunOrigin{Kind: kind, ID: "acct-alice", StartedAt: time.Now().UTC(), RunSignature: sig}
	exec, err := f.startAs(vw, by, origin)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	out := map[string]*script.QueuedExecution{}
	for _, device := range []string{paramDeviceA, paramDeviceB} {
		peek := f.queue.PeekForDevice(device)
		require.Len(t, peek, 1)
		out[device] = peek[0]
	}
	return out
}

// libraryVersion reads version 1.0.0 of script id from tenant's library.
func (f *runStepFixture) libraryVersion(t *testing.T, tenant, id string) *script.VersionedScript {
	t.Helper()
	lib, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	vs, err := lib.Get(id, "1.0.0")
	require.NoError(t, err)
	return vs
}

func TestRunStep_PersonRunSignatureRecordedOnTheEntries(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	vs := f.libraryVersion(t, rsRunTenant, "inventory")
	sig := personRunSignature(vs, map[string]string{"zone": "eu"}, paramDeviceA, paramDeviceB)

	entries := f.runWithSignature(t, vw, workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, business.RunOriginPerson, sig)

	for device, e := range entries {
		got, ok := e.PersonRunSignature()
		require.True(t, ok, device)
		assert.Equal(t, *sig, got.RunSignature, device)
		assert.True(t, got.DNABound, "the fixture script's site parameter names a dna_path")
		assert.Empty(t, got.WebAuthnManifest)
		origin, recorded := e.RunOrigin()
		require.True(t, recorded)
		assert.Nil(t, origin.RunSignature, "the stored origin (and the relay grant made from it) never carries the signature")
	}
}

func TestRunStep_PersonRunSignatureNotRecorded(t *testing.T) {
	user := workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}
	eu := map[string]string{"zone": "eu"}
	for name, tc := range map[string]struct {
		by     workflow.RunInitiator
		kind   string
		params map[string]string
		mutate func(*business.RunSignature)
	}{
		"signed over another parameter value": {user, business.RunOriginPerson, map[string]string{"zone": "us"}, nil},
		"signed over another interpreter": {user, business.RunOriginPerson, eu,
			func(s *business.RunSignature) { s.Shell = "powershell" }},
		"signed over another script id": {user, business.RunOriginPerson, eu,
			func(s *business.RunSignature) { s.ScriptID = "another-script" }},
		"signed over another script hash": {user, business.RunOriginPerson, eu, func(s *business.RunSignature) {
			sum := sha256.Sum256([]byte("#!/bin/bash\necho other bytes\n"))
			s.ScriptSHA256 = hex.EncodeToString(sum[:])
		}},
		"an API key's run": {workflow.RunInitiator{Kind: workflow.RunInitiatorAPIKey, ID: "key-1"}, business.RunOriginAPIKey, eu, nil},
		"a run a script starts through the relay": {workflow.RunInitiator{Kind: workflow.RunInitiatorRelay, ID: "relay:dev-a:exec-1"},
			business.RunOriginPerson, eu, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunStepFixture(t, true)
			vw := f.publishedRunWorkflow(t)
			sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), tc.params, paramDeviceA, paramDeviceB)
			if tc.mutate != nil {
				tc.mutate(sig)
			}
			for device, e := range f.runWithSignature(t, vw, tc.by, tc.kind, sig) {
				_, ok := e.PersonRunSignature()
				assert.False(t, ok, device)
			}
		})
	}
}

// A WebAuthn signature records, on each signed device's entry, that device's roster
// manifest; a device the signature does not name, or whose manifest cannot be
// built, gets none.
func TestRunStep_WebAuthnPersonRunRecordsEachDevicesManifest(t *testing.T) {
	f := newRunStepFixture(t, true)
	f.executor.SetOperatorManifestLookup(func(_ context.Context, stewardID string) (string, error) {
		if stewardID == paramDeviceB {
			return "", errors.New("no manifest")
		}
		return "manifest-for-" + stewardID, nil
	})
	vw := f.publishedRunWorkflow(t)
	sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), map[string]string{"zone": "eu"}, paramDeviceA, paramDeviceB)
	sig.Algorithm, sig.Value, sig.PublicKey = "", "", ""
	sig.WebAuthnAuthenticatorData, sig.WebAuthnClientDataJSON, sig.WebAuthnSignature, sig.WebAuthnCredentialID = "YQ==", "Yg==", "Yw==", "ZA=="

	entries := f.runWithSignature(t, vw, workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, business.RunOriginPerson, sig)

	a, ok := entries[paramDeviceA].PersonRunSignature()
	require.True(t, ok)
	assert.Equal(t, "manifest-for-"+paramDeviceA, a.WebAuthnManifest)
	b, ok := entries[paramDeviceB].PersonRunSignature()
	require.True(t, ok)
	assert.Empty(t, b.WebAuthnManifest, "the dispatcher sends a locked steward without one nothing")
}

// Without a manifest lookup a WebAuthn run signature is not recorded at all.
func TestRunStep_WebAuthnPersonRunNeedsAManifestLookup(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), map[string]string{"zone": "eu"}, paramDeviceA)
	sig.Algorithm, sig.Value, sig.PublicKey = "", "", ""
	sig.WebAuthnSignature = "Yw=="
	for device, e := range f.runWithSignature(t, vw, workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, business.RunOriginPerson, sig) {
		_, ok := e.PersonRunSignature()
		assert.False(t, ok, device)
	}
}
