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
// entries of that person's run now, so the dispatcher sends it to every target. It
// records one only for the run that records an operator principal; a signature on
// that run that is not over exactly the run the step starts, or does not name every
// device it queues, refuses the step with nothing queued.

// personRunSignature is an X.509 run signature over the fixture's run of vs with
// the literal values params and no admin binding, signed for targets.
func personRunSignature(vs *script.VersionedScript, params map[string]string, targets ...string) *business.RunSignature {
	sum := sha256.Sum256([]byte(vs.Content))
	signed, controller := script.PersonRunParameters(vs.Metadata, nil, params)
	return &business.RunSignature{
		ScriptID: vs.Metadata.ID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: string(vs.Metadata.Shell),
		Parameters: signed, ControllerParameters: controller, Targets: targets, Nonce: "nonce-1",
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

// refusedWithSignature starts the fixture's published run workflow as a person
// whose origin carries sig, and requires that the step was refused with
// errPersonRunNotSigned (or msg) and nothing was queued.
func (f *runStepFixture) refusedWithSignature(t *testing.T, vw *workflow.VersionedWorkflow, sig *business.RunSignature, msg string) {
	t.Helper()
	origin := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice", StartedAt: time.Now().UTC(), RunSignature: sig}
	exec, err := f.startAs(vw, workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, origin)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), msg)
	for _, device := range []string{paramDeviceA, paramDeviceB} {
		assert.Empty(t, f.queue.PeekForDevice(device), "nothing was queued")
	}
}

// A person's run now whose signature is not over exactly the run the step starts,
// or does not name every device it queues, is refused with nothing queued: an
// unsigned entry of a person's run now must never reach a steward.
func TestRunStep_PersonRunNotSignedForThisRunIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		params  map[string]string
		targets []string
		mutate  func(*business.RunSignature)
	}{
		"signed over another parameter value": {map[string]string{"zone": "us"}, []string{paramDeviceA, paramDeviceB}, nil},
		"signed over another interpreter": {nil, []string{paramDeviceA, paramDeviceB},
			func(s *business.RunSignature) { s.Shell = "powershell" }},
		"signed over another script id": {nil, []string{paramDeviceA, paramDeviceB},
			func(s *business.RunSignature) { s.ScriptID = "another-script" }},
		"signed over another script hash": {nil, []string{paramDeviceA, paramDeviceB}, func(s *business.RunSignature) {
			sum := sha256.Sum256([]byte("#!/bin/bash\necho other bytes\n"))
			s.ScriptSHA256 = hex.EncodeToString(sum[:])
		}},
		"signed without the controller-filled names": {nil, []string{paramDeviceA, paramDeviceB},
			func(s *business.RunSignature) { s.ControllerParameters = nil }},
		"signed with another controller-filled name": {nil, []string{paramDeviceA, paramDeviceB},
			func(s *business.RunSignature) { s.ControllerParameters = []string{"site", "zone"} }},
		"signed with the DNA value as a signed value": {nil, []string{paramDeviceA, paramDeviceB}, func(s *business.RunSignature) {
			s.Parameters["site"], s.ControllerParameters = "site-a", nil
		}},
		"a device the signature does not name": {nil, []string{paramDeviceA}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunStepFixture(t, true)
			vw := f.publishedRunWorkflow(t)
			params := tc.params
			if params == nil {
				params = map[string]string{"zone": "eu"}
			}
			sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), params, tc.targets...)
			if tc.mutate != nil {
				tc.mutate(sig)
			}
			f.refusedWithSignature(t, vw, sig, "sign the run again; nothing was queued")
		})
	}
}

// A signature on a run that is not a person's run now (an API key's run, a run a
// script starts through the relay, a workflow other than the script's own
// script-run workflow) fails closed: the step is refused with nothing queued, never
// queued without the signature.
func TestRunStep_PersonRunSignatureOnAnotherRunIsRefused(t *testing.T) {
	eu := map[string]string{"zone": "eu"}
	for name, tc := range map[string]struct {
		by   workflow.RunInitiator
		kind string
	}{
		"an API key's run": {workflow.RunInitiator{Kind: workflow.RunInitiatorAPIKey, ID: "key-1"}, business.RunOriginAPIKey},
		"a run a script starts through the relay": {workflow.RunInitiator{Kind: workflow.RunInitiatorRelay, ID: "relay:dev-a:exec-1"},
			business.RunOriginPerson},
		"a person's run with no account id": {workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, business.RunOriginPerson},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunStepFixture(t, true)
			vw := f.publishedRunWorkflow(t)
			sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), eu, paramDeviceA, paramDeviceB)
			id := "acct-alice"
			if name == "a person's run with no account id" {
				id = ""
			}
			origin := business.RunOrigin{Kind: tc.kind, ID: id, StartedAt: time.Now().UTC(), RunSignature: sig}
			exec, err := f.startAs(vw, tc.by, origin)
			require.NoError(t, err)
			waitExecution(t, exec)
			require.Equal(t, workflow.StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.GetError(), "sign the run again; nothing was queued")
			for _, device := range []string{paramDeviceA, paramDeviceB} {
				assert.Empty(t, f.queue.PeekForDevice(device), "nothing was queued")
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

// Without a manifest lookup a WebAuthn run signature cannot be carried: the step
// is refused with nothing queued.
func TestRunStep_WebAuthnPersonRunNeedsAManifestLookup(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	sig := personRunSignature(f.libraryVersion(t, rsRunTenant, "inventory"), map[string]string{"zone": "eu"}, paramDeviceA, paramDeviceB)
	sig.Algorithm, sig.Value, sig.PublicKey = "", "", ""
	sig.WebAuthnSignature = "Yw=="
	f.refusedWithSignature(t, vw, sig, "no operator manifest lookup is configured; nothing was queued")
}
