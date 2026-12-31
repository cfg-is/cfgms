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

// Epic #6900: a person's run now of a library script reaches every steward with the
// person's signature over that run, forwarded intact: a locked steward only with
// it, an unlocked one only when it declares it verifies one. The dispatcher does not
// verify the signature (the steward does); these tests check what it sends and what
// it refuses to send. features/steward/commands/locked_person_run_test.go runs the
// params the dispatcher builds through the real steward verifiers.

// personRunExpiry is the expiry of a run signature a test builds now: 4 minutes
// ahead, within the 5 minutes an envelope may be valid for.
func personRunExpiry() time.Time {
	return time.Now().Add(4 * time.Minute).UTC().Truncate(time.Second)
}

// signedRun is a person's X.509 run signature over the harness library script for
// targets, as the run step records it, expiring personRunExpiry from now.
func signedRun(targets ...string) *script.PersonRunSignature {
	return &script.PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: "lib-script", ScriptSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Shell: "bash", Parameters: map[string]string{"zone": "eu"},
		Targets: targets, Nonce: "nonce-1", ExpiresAt: personRunExpiry(),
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
	sig := signedRun("locked-1", "other-1")
	h.startSignedRun(t, "locked-1", sig, map[string]string{"zone": "eu", "unsigned": "x"})

	h.d.dispatchForDevice(context.Background(), "locked-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu"}, p["parameters"], "exactly the signed values")
	assert.Equal(t, []string{"locked-1", "other-1"}, p["targets"])
	assert.Equal(t, "nonce-1", p["nonce"])
	assert.Equal(t, sig.ExpiresAt.Format(time.RFC3339), p["expires_at"])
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

// A copy of a person's run that lacks the signature (as a retry copy does) is never
// sent to an unlocked steward as an unsigned run: the entry still records the
// operator principal that marks a person's run, so it is removed and the job ends
// with a text that says an earlier attempt ran and the run is sent only signed.
func TestDispatcher_PersonRun_RetryOfASignedRunIsNotSentToAnUnlockedSteward(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	runID := h.startSignedRun(t, "open-1", signedRun("open-1"), map[string]string{"zone": "eu"})
	entries := h.q.PeekForDevice("open-1")
	require.Len(t, entries, 1)
	require.NoError(t, h.q.CancelExecution("open-1", entries[0].ExecutionID))
	retry := entries[0].RetryCopy("retry-1")
	retry.Metadata["retry_count"] = 1
	_, signed := retry.PersonRunSignature()
	require.False(t, signed, "the retry copy does not carry the signature")
	require.NoError(t, h.q.QueueExecution("open-1", retry))

	h.d.dispatchForDevice(context.Background(), "open-1")

	assert.Zero(t, h.cp.sentCount(), "a person's run is never sent unsigned")
	job := h.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, script.RetryNotDeliveredText(script.ReasonPersonRunUnsigned), job.Stderr)
	assert.Empty(t, h.q.PeekForDevice("open-1"))
	assert.False(t, h.lockHeld("open-1"))
}

// A person's run whose entry carries no signature is not sent to an unlocked
// steward on its first attempt either: the job ends not_delivered.
func TestDispatcher_PersonRun_UnsignedPersonRunIsNotSentToAnUnlockedSteward(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	runID := h.startSignedRun(t, "open-1", nil, map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "open-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Equal(t, run.ResultCodeNotDelivered, job.ResultCode)
	assert.Equal(t, script.ReasonPersonRunUnsigned, job.Stderr)
	assert.Empty(t, h.q.PeekForDevice("open-1"))
	assert.False(t, h.lockHeld("open-1"))
}

// isPersonRun marks an entry that records a person's run signature, readable or
// not, and a library script entry whose operator principal the dispatcher honours
// (what a retry copy keeps); nothing else.
func TestIsPersonRun(t *testing.T) {
	step := func(meta map[string]interface{}) *script.QueuedExecution {
		m := map[string]interface{}{"workflow_name": "script-run-lib-script", script.MetaPinAPIScope: "step"}
		for k, v := range meta {
			m[k] = v
		}
		return &script.QueuedExecution{ScriptRef: "lib-script", Metadata: m}
	}
	assert.True(t, isPersonRun(step(map[string]interface{}{script.MetaOperatorPrincipal: "alice"})))
	assert.True(t, isPersonRun(step(map[string]interface{}{script.MetaPersonRunSignature: "{not json"})))
	assert.False(t, isPersonRun(step(nil)), "a schedule's or an API key's run")
	assert.False(t, isPersonRun(&script.QueuedExecution{Metadata: map[string]interface{}{script.MetaOperatorPrincipal: "alice"}}),
		"an inline command")
	assert.False(t, isPersonRun(nil))
}

// A failed attempt of a person's idempotent run is never re-queued, to a locked or
// an unlocked steward: the person signed one attempt. The job ends with that
// attempt's result.
func TestDispatcher_PersonRun_FailedAttemptIsNotRetried(t *testing.T) {
	for name, locked := range map[string]bool{"unlocked": false, "locked": true} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.connectDeclared(t, "dev-1", controlplaneTypes.FeaturePersonRunVerified, controlplaneTypes.FeatureLockedLibraryRun)
			if locked {
				h.pred.lock("dev-1")
			}
			h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return nil, nil })
			runID, err := run.StartScriptStep(context.Background(), h.manager, h.q, run.ScriptStep{
				Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: "dev-1", TenantID: "tenant-a"}},
				TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "lib-script", Shell: script.ShellBash,
				Pin:               h.libraryPin(t, "tenant-a", "lib-script"),
				ScriptMeta:        &script.ScriptMetadata{ID: "lib-script", Idempotent: true},
				Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
				OperatorPrincipal: "alice", PersonRun: signedRun("dev-1"), Params: map[string]string{"zone": "eu"},
			})
			require.NoError(t, err)
			first := h.onlyJob(t, runID)

			h.d.dispatchForDevice(context.Background(), "dev-1")
			require.Equal(t, 1, h.cp.sentCount())
			require.NoError(t, h.cp.injectCompletion(context.Background(), "dev-1", first.ExecutionID, 1))

			require.Eventually(t, func() bool { return h.onlyJob(t, runID).Status.IsTerminal() }, 2*time.Second, 10*time.Millisecond)
			job := h.onlyJob(t, runID)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, 1, job.ExitCode, "the attempt's result")
			assert.NotContains(t, job.Stderr, "retry", "the job ends with the attempt's result, not a retry's")
			assert.Empty(t, job.ResultCode)
			assert.Equal(t, 0, h.q.GetQueueDepth("dev-1"), "nothing is re-queued")
			assert.Equal(t, 1, h.cp.sentCount(), "only the signed attempt was sent")
		})
	}
}

// A person's signature that expired before the run reached its locked steward is
// not sent (the steward would refuse it): the job ends "expired" with the text that
// the signature expired and the run must be started again.
func TestDispatcher_PersonRun_ExpiredSignatureIsNotSentToALockedSteward(t *testing.T) {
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
			assert.Equal(t, run.ResultCodeExpired, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, run.RunSignatureExpiredDetail, job.Stderr)
			assert.Equal(t, run.RunSignatureExpiredDetail, run.JobResultDetail(job))
			assert.Empty(t, h.q.PeekForDevice("locked-1"), "the entry is removed, not re-queued")
			assert.False(t, h.lockHeld("locked-1"))
		})
	}
}

// dnaSignedRun is signedRun for a run whose site parameter the controller fills.
func dnaSignedRun(targets ...string) *script.PersonRunSignature {
	sig := signedRun(targets...)
	sig.ControllerParameters, sig.DNABound = []string{"site"}, true
	return sig
}

// An unlocked steward that declares it verifies a person's run gets the person's
// proof, the signed envelope coordinates, the signed values plus the value the
// controller resolved for each controller-filled name (and no other resolved
// value), the controller-filled names, and the publisher signature it still
// verifies.
func TestDispatcher_PersonRun_UnlockedStewardGetsTheSignedRun(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	sig := dnaSignedRun("open-1")
	h.startSignedRun(t, "open-1", sig, map[string]string{"zone": "eu", "site": "from-dna", "unsigned": "x"})

	h.d.dispatchForDevice(context.Background(), "open-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu", "site": "from-dna"}, p["parameters"])
	assert.Equal(t, []string{"site"}, p["controller_parameters"])
	assert.Equal(t, []string{"open-1"}, p["targets"])
	assert.Equal(t, "nonce-1", p["nonce"])
	assert.Equal(t, sig.ExpiresAt.Format(time.RFC3339), p["expires_at"])
	assert.Equal(t, "rsa-sha256", p["run_signature_algorithm"])
	assert.Equal(t, "cnVuLXNpZw==", p["run_signature_value"])
	assert.Equal(t, "operator certificate", p["run_signature_public_key"])
	assert.Equal(t, "rsa-sha256", p["signature_algorithm"], "the publisher signature keys keep the publisher's signature")
	assert.Equal(t, "c2ln", p["signature_value"])
	assert.NotContains(t, p, "execution_context")
}

// A run with no controller-filled name sends no controller_parameters, and a
// WebAuthn proof goes with the steward's manifest.
func TestDispatcher_PersonRun_UnlockedStewardGetsAWebAuthnRun(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	h.startSignedRun(t, "open-1", webAuthnSignedRun(`{"manifest":"open-1"}`, "open-1"), map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "open-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu"}, p["parameters"])
	assert.NotContains(t, p, "controller_parameters")
	assert.Equal(t, "c2ln", p["webauthn_signature"])
	assert.Equal(t, `{"manifest":"open-1"}`, p["webauthn_manifest"])
	assert.NotContains(t, p, "run_signature_value")
}

// A controller-filled name the device resolved no value for is sent no value: the
// steward runs the script without it, as a run no person signed would.
func TestDispatcher_PersonRun_UnresolvedControllerParameterIsNotInvented(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	h.startSignedRun(t, "open-1", dnaSignedRun("open-1"), map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "open-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu"}, p["parameters"])
	assert.Equal(t, []string{"site"}, p["controller_parameters"])
}

// An unlocked steward whose settled connection does not declare that it verifies
// a person's run is sent nothing: the job ends run_unsupported with the
// controller's text, the entry is removed and the device slot is free.
func TestDispatcher_PersonRun_UnlockedStewardTooOldIsNamed(t *testing.T) {
	const text = "this steward's version cannot verify a person's run of a library script; update the steward"
	for name, settle := range map[string]func(t *testing.T, h *lockdownHarness){
		"declares only the locked run feature": func(t *testing.T, h *lockdownHarness) {
			h.connectDeclared(t, "old-1", controlplaneTypes.FeatureLockedLibraryRun)
		},
		"floor profile": func(t *testing.T, h *lockdownHarness) { settleFloor(h.connect(t, "old-1")) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			settle(t, h)
			runID := h.startSignedRun(t, "old-1", signedRun("old-1"), map[string]string{"zone": "eu"})

			h.d.dispatchForDevice(context.Background(), "old-1")

			assert.Zero(t, h.cp.sentCount())
			job := h.onlyJob(t, runID)
			assert.Equal(t, run.ResultCodeRunUnsupported, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, text, job.Stderr)
			assert.Equal(t, text, run.JobResultDetail(job))
			assert.Empty(t, h.q.PeekForDevice("old-1"), "the entry is removed, not re-queued")
			assert.False(t, h.lockHeld("old-1"))
		})
	}
}

// When an unlocked steward's capabilities cannot be read, a person's run is not
// sent, its job is not ended and the entry is left dispatched for a later cycle.
func TestDispatcher_PersonRun_UnlockedUnreadableCapabilitiesKeepsEntry(t *testing.T) {
	h := newLockdownHarness(t, true)
	runID := h.startSignedRun(t, "gone-1", signedRun("gone-1"), map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "gone-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.False(t, job.Status.IsTerminal())
	assert.False(t, h.lockHeld("gone-1"))
	entries := h.q.PeekForDevice("gone-1")
	require.Len(t, entries, 1)
	assert.Equal(t, script.QueueStateDispatched, entries[0].State)
}

// A person's signature that expired before the run reached its unlocked steward
// is not sent: as for a locked steward, the job ends "expired" with the text that
// the signature expired, and it is not logged as a locked-steward refusal.
func TestDispatcher_PersonRun_ExpiredSignatureIsNotSentToAnUnlockedSteward(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "open-1", controlplaneTypes.FeaturePersonRunVerified)
	sig := signedRun("open-1")
	sig.ExpiresAt = time.Now().Add(-time.Second).UTC()
	runID := h.startSignedRun(t, "open-1", sig, map[string]string{"zone": "eu"})

	h.d.dispatchForDevice(context.Background(), "open-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Equal(t, run.ResultCodeExpired, job.ResultCode)
	assert.Equal(t, run.RunSignatureExpiredDetail, job.Stderr)
	assert.Equal(t, run.RunSignatureExpiredDetail, run.JobResultDetail(job))
	assert.Empty(t, h.q.PeekForDevice("open-1"))
	assert.False(t, h.lockHeld("open-1"))
	_, neutral := h.logs.FindWarn("Execution not sent: the person's run signature expired before it reached the steward")
	assert.True(t, neutral)
	_, locked := h.logs.FindWarn("Execution refused: a library script for a locked steward cannot be sent")
	assert.False(t, locked, "an unlocked target's expiry is not logged as a locked-steward refusal")
}

// A library run that is not a person's run (a schedule, an event, a grant, an API
// key: no operator principal and no person's signature) is sent to an unlocked
// steward as before, whatever it declares: the run's resolved values and no person
// proof.
func TestDispatcher_PersonRun_UnsignedRunToAnUnlockedStewardUnchanged(t *testing.T) {
	h := newLockdownHarness(t, true)
	settleFloor(h.connect(t, "open-1"))
	h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return nil, nil })
	_, err := run.StartScriptStep(context.Background(), h.manager, h.q, run.ScriptStep{
		Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: "open-1", TenantID: "tenant-a"}},
		TenantID: "tenant-a", CreatedBy: "trigger:nightly", ScriptRef: "lib-script", Shell: script.ShellBash,
		Pin:      h.libraryPin(t, "tenant-a", "lib-script"),
		Workflow: &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
		Params:   map[string]string{"zone": "eu", "site": "from-dna"},
	})
	require.NoError(t, err)

	h.d.dispatchForDevice(context.Background(), "open-1")

	require.Equal(t, 1, h.cp.sentCount())
	p := h.cp.lastSent().Command.Params
	assert.Equal(t, map[string]string{"zone": "eu", "site": "from-dna"}, p["parameters"])
	for _, k := range []string{"run_signature_algorithm", "run_signature_value", "run_signature_public_key",
		"nonce", "expires_at", "targets", "webauthn_signature", "controller_parameters"} {
		assert.NotContains(t, p, k)
	}
}

// BuildLockedLibraryRunParams refuses an entry that records no signature.
func TestBuildLockedLibraryRunParams_NeedsASignature(t *testing.T) {
	_, err := BuildLockedLibraryRunParams(&script.QueuedExecution{ExecutionID: "e", ScriptRef: "lib-script",
		Metadata: map[string]interface{}{}}, &script.PreparedExecution{ScriptContent: "echo"})
	assert.ErrorIs(t, err, errNoPersonRunSignature)
}

// BuildPersonRunParams refuses an entry that records no signature.
func TestBuildPersonRunParams_NeedsASignature(t *testing.T) {
	_, err := BuildPersonRunParams(&script.QueuedExecution{ExecutionID: "e", ScriptRef: "lib-script",
		Metadata: map[string]interface{}{}}, &script.PreparedExecution{ScriptContent: "echo"})
	assert.ErrorIs(t, err, errNoPersonRunSignature)
}
