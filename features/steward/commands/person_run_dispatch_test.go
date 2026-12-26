// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// Epic #6900, end to end in one process: every person's run now of a library script
// reaches its steward with the person's signature. A run of a script with a
// DNA-bound parameter goes through the controller's real run step, queue, library
// and dispatcher to the real unlocked steward handler, which verifies the person's
// signature (and the publisher's) and runs the script with the value the
// controller filled from the device's DNA. A steward too old to verify it, and a
// locked steward (which runs only signed values), are sent nothing.

// dnaPersonRun is a run whose person signs greeting and leaves site_code to the
// controller, which fills it from the device's network.site_code.
type dnaPersonRun struct {
	r   libRun
	dev personRunDevice
}

func newDNAPersonRun(t *testing.T) dnaPersonRun {
	r := newControllerFilledRun(t)
	return dnaPersonRun{r: r, dev: personRunDevice{
		params: map[string]string{"greeting": "hello-unlocked"},
		declared: []script.ScriptParameter{
			{Name: "greeting", Type: "string", Required: true},
			{Name: "site_code", Type: "string", DNAPath: "network.site_code"},
		},
		dna: map[string]string{"network.site_code": r.controller["site_code"]},
	}}
}

// x509Signature is the run signature the run step records for the run, with the
// unlocked steward's trusted operator's X.509 proof.
func (d dnaPersonRun) x509Signature(t *testing.T, f *unlockedRunFx) *script.PersonRunSignature {
	t.Helper()
	proof := f.x509Params(t, "proof", d.r, f.op)
	sig := personRunSignature(d.r)
	sig.ControllerParameters, sig.DNABound = d.r.controllerNames(), true
	sig.Algorithm = proof["run_signature_algorithm"].(string)
	sig.Value = proof["run_signature_value"].(string)
	sig.PublicKey = proof["run_signature_public_key"].(string)
	return sig
}

// publisherSignature is the publisher's signature over the run's script, by the
// key the unlocked steward trusts.
func (d dnaPersonRun) publisherSignature(t *testing.T, f *unlockedRunFx) *script.ScriptSignature {
	t.Helper()
	return &script.ScriptSignature{Algorithm: "rsa-sha256", Signature: sigTestSignRSASHA256(t, f.pub, []byte(d.r.body)),
		PublicKey: sigTestPubKeyPEM(f.pub)}
}

func TestPersonRunDispatch_UnlockedStewardRunsTheSignedRunWithTheDNAValue(t *testing.T) {
	f := newUnlockedRunFx(t, false)
	d := newDNAPersonRun(t)
	c := newPersonRunControllerFor(t, newLockedFx(t, false), personRunSteward{
		features: []string{cpTypes.FeaturePersonRunVerified}, publisher: d.publisherSignature(t, f)})

	c.start(t, d.r, d.x509Signature(t, f), d.dev)
	sc := c.awaitSent(t)
	assert.Equal(t, map[string]string{"greeting": "hello-unlocked", "site_code": "dna-site-42"}, sc.Command.Params["parameters"])
	assert.Equal(t, []string{"site_code"}, sc.Command.Params["controller_parameters"])

	require.NoError(t, f.h.HandleCommand(context.Background(), sc))
	f.h.Wait()
	f.requireRanWith(t, "greeting=hello-unlocked site=dna-site-42")
}

// An optional DNA-bound parameter the device has no value for: the person signed
// that the controller fills site_code, the controller resolves none for this device
// and sends no value, and the unlocked steward runs the signed run without it, as a
// run no person signed would run.
func TestPersonRunDispatch_UnlockedStewardRunsWithoutAnOptionalDNAValueTheDeviceLacks(t *testing.T) {
	f := newUnlockedRunFx(t, false)
	d := newDNAPersonRun(t)
	d.dev.dna = map[string]string{}
	c := newPersonRunControllerFor(t, newLockedFx(t, false), personRunSteward{
		features: []string{cpTypes.FeaturePersonRunVerified}, publisher: d.publisherSignature(t, f)})

	c.start(t, d.r, d.x509Signature(t, f), d.dev)
	sc := c.awaitSent(t)
	assert.Equal(t, map[string]string{"greeting": "hello-unlocked"}, sc.Command.Params["parameters"],
		"no value is invented for a name the device resolved none for")
	assert.Equal(t, []string{"site_code"}, sc.Command.Params["controller_parameters"])

	require.NoError(t, f.h.HandleCommand(context.Background(), sc))
	f.h.Wait()
	out := f.requireRanWith(t, "greeting=hello-unlocked")
	assert.NotContains(t, out, "dna-site-42")
}

// endedJob waits for the run's only job to end and returns it.
func (c *personRunController) endedJob(t *testing.T, runID string) *run.JobRecord {
	t.Helper()
	var job *run.JobRecord
	require.Eventually(t, func() bool {
		jobs, err := c.manager.ListRunJobs(context.Background(), runID)
		if err != nil || len(jobs) != 1 {
			return false
		}
		job = jobs[0]
		return job.Status.IsTerminal()
	}, 10*time.Second, 10*time.Millisecond, "the job ends")
	return job
}

// A steward that is sent nothing: an unlocked one too old to verify the person's
// signature (run_unsupported), and a locked one, which runs only values the person
// signed (locked_run_dna_parameter).
func TestPersonRunDispatch_StewardThatCannotRunTheSignedRunIsSentNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		steward personRunSteward
		code    string
	}{
		"unlocked steward without the feature": {personRunSteward{features: []string{cpTypes.FeatureLockedLibraryRun}},
			run.ResultCodeRunUnsupported},
		"locked steward": {personRunSteward{locked: true, features: []string{cpTypes.FeatureLockedLibraryRun, cpTypes.FeaturePersonRunVerified}},
			run.ResultCodeLockedRunDNAParameter},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnlockedRunFx(t, false)
			d := newDNAPersonRun(t)
			tc.steward.publisher = d.publisherSignature(t, f)
			c := newPersonRunControllerFor(t, newLockedFx(t, false), tc.steward)

			job := c.endedJob(t, c.start(t, d.r, d.x509Signature(t, f), d.dev))

			assert.Equal(t, tc.code, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Empty(t, c.sent, "nothing was sent")
		})
	}
}
