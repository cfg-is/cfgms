// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Epic #6900: a library script reaches a locked steward only with the person's
// signature over that run, forwarded intact. The dispatcher does not verify the
// signature (the steward does); these tests check what it sends and what it
// refuses to send. features/steward/commands/locked_person_run_test.go runs the
// params the dispatcher builds through the real locked steward verifier.

var personRunExpiry = time.Now().Add(4 * time.Minute).UTC().Truncate(time.Second)

// signedRun is a person's X.509 run signature over the harness library script for
// targets, as the run step records it.
func signedRun(targets ...string) *script.PersonRunSignature {
	return &script.PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: "lib-script", ScriptSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Shell: "bash", Parameters: map[string]string{"zone": "eu"},
		Targets: targets, Nonce: "nonce-1", ExpiresAt: personRunExpiry,
		Algorithm: "rsa-sha256", Value: "cnVuLXNpZw==", PublicKey: "operator certificate",
	}}
}

// webAuthnSignedRun is signedRun with a WebAuthn proof and the device's manifest.
func webAuthnSignedRun(manifest string, targets ...string) *script.PersonRunSignature {
	sig := signedRun(targets...)
	sig.Algorithm, sig.Value, sig.PublicKey = "", "", ""
	sig.WebAuthnAuthenticatorData, sig.WebAuthnClientDataJSON = "YXV0aA==", "Y2xpZW50"
	sig.WebAuthnSignature, sig.WebAuthnCredentialID = "c2ln", "Y3JlZA=="
	sig.WebAuthnManifest = manifest
	return sig
}

// startSignedRun queues what a person's run now with sig queues for device, with
// params as the run's resolved parameter values, and returns the run ID.
func (h *lockdownHarness) startSignedRun(t *testing.T, device string, sig *script.PersonRunSignature, params map[string]string) string {
	t.Helper()
	return h.startSignedRunPinned(t, device, h.libraryPin(t, "tenant-a", "lib-script"), sig, params)
}

// startSignedRunPinned is startSignedRun for a library script already stored, run
// at pin, so a test can start several runs of one script version.
func (h *lockdownHarness) startSignedRunPinned(t *testing.T, device string, pin run.ScriptRunPin, sig *script.PersonRunSignature, params map[string]string) string {
	t.Helper()
	h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return nil, nil })
	spec := run.ScriptStep{
		Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: device, TenantID: "tenant-a"}},
		TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "lib-script", Shell: script.ShellBash,
		Pin:               pin,
		Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
		OperatorPrincipal: "alice", PersonRun: sig, Params: params,
	}
	if sig != nil && sig.WebAuthnManifest != "" {
		spec.PersonRunManifests = map[string]string{device: sig.WebAuthnManifest}
	}
	runID, err := run.StartScriptStep(context.Background(), h.manager, h.q, spec)
	require.NoError(t, err)
	return runID
}

func TestDispatcher_PersonRun_LockedStewardGetsTheSignedRun(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
	h.pred.lock("locked-1")
	// The run's resolved values hold one the person did not sign.
	h.startSignedRun(t, "locked-1", signedRun("locked-1", "other-1"), map[string]string{"zone": "eu", "unsigned": "x"})

	h.d.dispatchForDevice(context.Background(), "locked-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu"}, p["parameters"], "exactly the signed values")
	assert.Equal(t, []string{"locked-1", "other-1"}, p["targets"])
	assert.Equal(t, "nonce-1", p["nonce"])
	assert.Equal(t, personRunExpiry.Format(time.RFC3339), p["expires_at"])
	assert.Equal(t, "rsa-sha256", p["run_signature_algorithm"])
	assert.Equal(t, "cnVuLXNpZw==", p["run_signature_value"])
	assert.Equal(t, "operator certificate", p["run_signature_public_key"])
	assert.Equal(t, "rsa-sha256", p["signature_algorithm"], "the publisher signature keys keep the publisher's signature")
	assert.Equal(t, "c2ln", p["signature_value"])
	assert.NotContains(t, p, "webauthn_signature")
	assert.NotContains(t, p, "execution_context")
}

func TestDispatcher_PersonRun_LockedStewardGetsAWebAuthnRunWithItsManifest(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
	h.pred.lock("locked-1")
	h.startSignedRun(t, "locked-1", webAuthnSignedRun(`{"manifest":"locked-1"}`, "locked-1"), map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "locked-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, "YXV0aA==", p["webauthn_authenticator_data"])
	assert.Equal(t, "Y2xpZW50", p["webauthn_client_data_json"])
	assert.Equal(t, "c2ln", p["webauthn_signature"])
	assert.Equal(t, "Y3JlZA==", p["webauthn_credential_id"])
	assert.Equal(t, `{"manifest":"locked-1"}`, p["webauthn_manifest"])
	assert.NotContains(t, p, "run_signature_value")
}

// A library script for a locked steward that cannot be signed for it is sent
// nothing: its job ends with the controller's code and text, the entry is removed
// and the device slot is free.
func TestDispatcher_PersonRun_LockedRunNotSentWithoutASignatureForTheSteward(t *testing.T) {
	const unsignedText = "a locked steward runs a library script only when the person who runs it signs that run"
	const dnaText = "a DNA-bound parameter cannot be signed for a locked steward"
	dnaBound := signedRun("locked-1")
	dnaBound.DNABound = true
	for name, tc := range map[string]struct {
		sig  *script.PersonRunSignature
		code string
		text string
	}{
		"no run signature":                        {nil, run.ResultCodeLockedRunUnsigned, unsignedText},
		"signed for other stewards":               {signedRun("other-1"), run.ResultCodeLockedRunUnsigned, unsignedText},
		"webauthn without the steward manifest":   {webAuthnSignedRun("", "locked-1"), run.ResultCodeLockedRunUnsigned, unsignedText},
		"a DNA-bound parameter in the signed run": {dnaBound, run.ResultCodeLockedRunDNAParameter, dnaText},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
			h.pred.lock("locked-1")
			runID := h.startSignedRun(t, "locked-1", tc.sig, nil)

			h.d.dispatchForDevice(context.Background(), "locked-1")

			assert.Zero(t, h.cp.sentCount())
			job := h.onlyJob(t, runID)
			assert.Equal(t, tc.code, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, tc.text, job.Stderr)
			assert.Equal(t, tc.text, run.JobResultDetail(job))
			assert.Empty(t, h.q.PeekForDevice("locked-1"), "the entry is removed, not re-queued")
			assert.False(t, h.lockHeld("locked-1"))
		})
	}
}

// The retry of an idempotent run that cannot reach its locked steward follows an
// attempt that ran: the job fails without the code, and its text says so.
func TestDispatcher_PersonRun_RetryDoesNotClaimNothingWasSent(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
	runID := h.startSignedRun(t, "locked-1", nil, nil)
	entries := h.q.PeekForDevice("locked-1")
	require.Len(t, entries, 1)
	require.NoError(t, h.q.CancelExecution("locked-1", entries[0].ExecutionID))
	retry := entries[0].RetryCopy("retry-1")
	retry.Metadata["retry_count"] = 1
	require.NoError(t, h.q.QueueExecution("locked-1", retry))
	h.pred.lock("locked-1")

	h.d.dispatchForDevice(context.Background(), "locked-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, "retry not sent: an earlier attempt ran on the device and failed; "+
		"a locked steward runs a library script only when the person who runs it signs that run", job.Stderr)
}

// The retry of a signed run's idempotent attempt does not carry the person's
// signature (RetryCopy drops it: the attempt that ran spent its nonce), so a locked
// steward is sent nothing and the job's text says an earlier attempt ran.
func TestDispatcher_PersonRun_RetryOfASignedRunIsNotSentToALockedSteward(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
	runID := h.startSignedRun(t, "locked-1", signedRun("locked-1"), map[string]string{"zone": "eu"})
	entries := h.q.PeekForDevice("locked-1")
	require.Len(t, entries, 1)
	_, signed := entries[0].PersonRunSignature()
	require.True(t, signed, "the first attempt carries the signature")
	require.NoError(t, h.q.CancelExecution("locked-1", entries[0].ExecutionID))
	retry := entries[0].RetryCopy("retry-1")
	retry.Metadata["retry_count"] = 1
	require.NoError(t, h.q.QueueExecution("locked-1", retry))
	h.pred.lock("locked-1")

	h.d.dispatchForDevice(context.Background(), "locked-1")

	assert.Zero(t, h.cp.sentCount(), "the signature is not replayed on the retry")
	job := h.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, "retry not sent: an earlier attempt ran on the device and failed; "+
		"a locked steward runs a library script only when the person who runs it signs that run", job.Stderr)
	assert.Empty(t, h.q.PeekForDevice("locked-1"))
}

// A person's signature that expired before the run reached its locked steward is
// not sent (the steward would refuse it): the job ends locked_run_unsigned with the
// text that the signature expired and the run must be started again.
func TestDispatcher_PersonRun_ExpiredSignatureIsNotSentToALockedSteward(t *testing.T) {
	assert.Equal(t, run.LockedRunSignatureExpiredDetail, lockedRunExpiredText, "the retry text and the job text say the same")
	for name, sig := range map[string]*script.PersonRunSignature{
		"x509":     signedRun("locked-1"),
		"webauthn": webAuthnSignedRun(`{"manifest":"locked-1"}`, "locked-1"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
			h.pred.lock("locked-1")
			sig.ExpiresAt = time.Now().Add(-time.Second).UTC()
			runID := h.startSignedRun(t, "locked-1", sig, map[string]string{"zone": "eu"})

			h.d.dispatchForDevice(context.Background(), "locked-1")

			assert.Zero(t, h.cp.sentCount())
			job := h.onlyJob(t, runID)
			assert.Equal(t, run.ResultCodeLockedRunUnsigned, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, run.LockedRunSignatureExpiredDetail, job.Stderr)
			assert.Equal(t, run.LockedRunSignatureExpiredDetail, run.JobResultDetail(job))
			assert.Empty(t, h.q.PeekForDevice("locked-1"), "the entry is removed, not re-queued")
			assert.False(t, h.lockHeld("locked-1"))
		})
	}
}

// An unlocked target ignores the signature: its command is exactly the one an
// unsigned run gets, with the run's resolved parameter values and no person proof.
func TestDispatcher_PersonRun_UnlockedStewardCommandUnchanged(t *testing.T) {
	sent := func(sig *script.PersonRunSignature) map[string]interface{} {
		h := newLockdownHarness(t, true)
		h.connectDeclared(t, "open-1", controlplaneTypes.FeatureLockedLibraryRun)
		h.startSignedRun(t, "open-1", sig, map[string]string{"zone": "eu", "site": "from-dna"})
		h.d.dispatchForDevice(context.Background(), "open-1")
		require.Equal(t, 1, h.cp.sentCount())
		return h.cp.lastSent().Command.Params
	}
	signed, unsigned := sent(signedRun("open-1")), sent(nil)

	for _, p := range []map[string]interface{}{signed, unsigned} {
		delete(p, "execution_id")
	}
	assert.Equal(t, unsigned, signed)
	assert.Equal(t, map[string]string{"zone": "eu", "site": "from-dna"}, signed["parameters"])
	for _, k := range []string{"run_signature_algorithm", "run_signature_value", "run_signature_public_key",
		"nonce", "expires_at", "targets", "webauthn_signature"} {
		assert.NotContains(t, signed, k)
	}
}

// BuildLockedLibraryRunParams refuses an entry that records no signature.
func TestBuildLockedLibraryRunParams_NeedsASignature(t *testing.T) {
	_, err := BuildLockedLibraryRunParams(&script.QueuedExecution{ExecutionID: "e", ScriptRef: "lib-script",
		Metadata: map[string]interface{}{}}, &script.PreparedExecution{ScriptContent: "echo"})
	assert.ErrorIs(t, err, errNoPersonRunSignature)
}
