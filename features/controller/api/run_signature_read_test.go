// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Epic #6900: the run reads say who signed a person's run now and with which kind
// of signature. The run now goes through the real execute route over the run
// signature fixture; the read goes through the real GET /runs/{run_id} and GET
// /runs handlers.

// runReadFields are the fields of a run read this test checks, with presence.
type runReadFields struct {
	RunID         string  `json:"run_id"`
	CreatedBy     string  `json:"created_by"`
	SignatureKind *string `json:"signature_kind"`
	SignedBy      *string `json:"signed_by"`
}

// runIDOf is the run the finished execution started.
func runIDOf(t *testing.T, exec *workflow.WorkflowExecution) string {
	t.Helper()
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	runID, _ := exec.GetVariables()["run_id"].(string)
	require.NotEmpty(t, runID, "the execution names its run")
	return runID
}

// readRun is GET /runs/{run_id} of runID as a workflow reader of the run tenant.
func (f *runSigFixture) readRun(t *testing.T, runID string) runReadFields {
	t.Helper()
	reader := wfEditor("rsig-reader", publishTenant)
	rec := f.runRoute(t, reader, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data runReadFields `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	require.Equal(t, runID, env.Data.RunID)
	return env.Data
}

// listedRun is runID as GET /runs lists it to a steward:read-scripts reader.
func (f *runSigFixture) listedRun(t *testing.T, runID string) runReadFields {
	t.Helper()
	reader := wfEditor("rsig-lister", publishTenant, "steward:read-scripts")
	rec := f.serve(t, reader, http.MethodGet, "/api/v1/runs", "/api/v1/runs", "", "",
		f.srv.requirePermission("steward", "read-scripts"), f.srv.handleListRuns)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data []runReadFields `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	for _, r := range env.Data {
		if r.RunID == runID {
			return r
		}
	}
	require.Failf(t, "run not listed", "GET /runs does not list %s", runID)
	return runReadFields{}
}

func assertSignedRead(t *testing.T, got runReadFields, signer, kind string) {
	t.Helper()
	assert.Equal(t, signer, got.CreatedBy)
	require.NotNil(t, got.SignatureKind, "signature_kind is present")
	assert.Equal(t, kind, *got.SignatureKind)
	require.NotNil(t, got.SignedBy, "signed_by is present")
	assert.Equal(t, signer, *got.SignedBy, "the signer is the person who started the run")
}

func TestRunSignature_RunReadsNameTheSignerAndTheKind(t *testing.T) {
	for name, tc := range map[string]struct {
		sign func(f *runSigFixture, t *testing.T) *RunSignatureRequest
		kind string
	}{
		"certificate": {func(f *runSigFixture, t *testing.T) *RunSignatureRequest {
			return f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, business.RunSignatureKindCertificate},
		"passkey": {func(f *runSigFixture, t *testing.T) *RunSignatureRequest {
			return f.webAuthnRequest(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, business.RunSignatureKindPasskey},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			runID := runIDOf(t, f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", tc.sign(f, t))))

			assertSignedRead(t, f.readRun(t, runID), f.tech.ID, tc.kind)
			assertSignedRead(t, f.listedRun(t, runID), f.tech.ID, tc.kind)
		})
	}
}

// A run that carries no person's signature (an API key's run now) reads with
// neither field.
func TestRunSignature_UnsignedRunReadsNeitherField(t *testing.T) {
	f := newRunSigFixture(t)
	key, err := f.srv.generateEphemeralKey("rsig-read-key", []string{"workflow:execute"}, time.Hour, publishTenant)
	require.NoError(t, err)
	apiKey := &Principal{ID: key.ID, Name: "rsig-read-key", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine,
		TenantID: publishTenant, Permissions: []string{"workflow:execute"}}
	runID := runIDOf(t, f.finished(t, f.executeWithTap(t, apiKey, f.name, f.runNowRequest(nil), false)))

	for name, got := range map[string]runReadFields{"GET /runs/{run_id}": f.readRun(t, runID), "GET /runs": f.listedRun(t, runID)} {
		assert.Nil(t, got.SignatureKind, "%s: no signature_kind", name)
		assert.Nil(t, got.SignedBy, "%s: no signed_by", name)
	}
}
