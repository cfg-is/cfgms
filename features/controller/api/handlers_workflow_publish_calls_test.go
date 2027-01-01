// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
//
// A publication signs the exact version of every workflow it calls (Epic #6490). These
// tests drive the real publish ceremony (publishFixture, shareFixture) with a synthetic
// authenticator over the real config store.
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// storeNamed stores version of name in the fixture's tenant with one task step.
func (f *publishFixture) storeNamed(t *testing.T, name, version string) *workflow.VersionedWorkflow {
	t.Helper()
	vw := publishTestWorkflow(version)
	vw.Name = name
	vw.Steps = []workflow.Step{{Name: name + "-step", Type: workflow.StepTypeTask}}
	require.NoError(t, f.store.StoreWorkflow(context.Background(), vw))
	return vw
}

// storedNamed reads version of name back from the fixture's tenant.
func (f *publishFixture) storedNamed(t *testing.T, name, version string) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := f.store.GetWorkflow(context.Background(), name, *sv)
	require.NoError(t, err)
	return vw
}

// publishedChild stores child at version and publishes it through the ceremony.
func (f *publishFixture) publishedChild(t *testing.T, version string) *workflow.VersionedWorkflow {
	t.Helper()
	f.storeNamed(t, "child", version)
	rec := f.publishNamed(t, "child", version)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return f.storedNamed(t, "child", version)
}

// composingStep is a composite step whose components call n distinct workflows.
func composingStep(n int) workflow.Step {
	components := make([]workflow.WorkflowComponent, 0, n)
	for i := 0; i < n; i++ {
		components = append(components, workflow.WorkflowComponent{Name: fmt.Sprintf("c-%03d", i), WorkflowName: fmt.Sprintf("child-%03d", i)})
	}
	return workflow.Step{Name: "compose", Type: workflow.StepTypeComposite, Composite: &workflow.CompositeConfig{Components: components}}
}

func publishCallStep(child string) workflow.Step {
	return workflow.Step{Name: "call-" + child, Type: workflow.StepTypeWorkflow,
		WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: child}}
}

func expectedWorkflowBinding(t *testing.T, vw *workflow.VersionedWorkflow) workflow.WorkflowBinding {
	t.Helper()
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	return workflow.WorkflowBinding{Name: vw.Name, Version: vw.SemanticVersion.String(), ContentHash: hash}
}

func TestWorkflowPublish_CallingVersionBindsEachCalledWorkflow(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	child := f.publishedChild(t, "1.0.0")
	f.storeNamed(t, "child", "2.0.0") // newer, never published: not bound
	f.seedSteps(t, "1.0.0", workflow.Step{Name: "wrap", Type: workflow.StepTypeSequential,
		Steps: []workflow.Step{publishCallStep("child")}})
	want := []workflow.WorkflowBinding{expectedWorkflowBinding(t, child)}

	rec := f.call(t, "begin", "1.0.0", "calls-sess", publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begin struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &begin))
	assert.Equal(t, want, begin.Data.WorkflowBindings, "begin shows the publisher what the tap binds")

	fin := f.call(t, "finish", "1.0.0", "calls-sess", publishTenant,
		f.assertion(t, begin.Data.Assertion.Response.Challenge.String(), 0x05))
	require.Equal(t, http.StatusOK, fin.Code, fin.Body.String())
	var finish struct {
		Data WorkflowPublishFinishResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(fin.Body.Bytes(), &finish))
	assert.Equal(t, want, finish.Data.WorkflowBindings)

	published := f.stored(t, "1.0.0")
	require.NotNil(t, published.Publication)
	assert.Equal(t, want, published.Publication.WorkflowBindings)
	require.NoError(t, f.verify(t, published))

	assert.Equal(t, want, f.auditedWorkflowBindings(t), "the audit event carries the signed workflow bindings")

	tampered := f.stored(t, "1.0.0")
	tampered.Publication.WorkflowBindings[0].Version = "2.0.0"
	assert.ErrorIs(t, f.verify(t, tampered), workflow.ErrPublicationInvalid, "a changed binding no longer verifies")
}

// auditedWorkflowBindings is the workflow_bindings of the last workflow.publish audit
// event of publish-wf.
func (f *publishFixture) auditedWorkflowBindings(t *testing.T) []workflow.WorkflowBinding {
	t.Helper()
	require.NoError(t, f.server.auditManager.Flush(context.Background()))
	entries, err := f.server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{})
	require.NoError(t, err)
	var audited []workflow.WorkflowBinding
	for _, e := range entries {
		if e.Action == workflowPublishAuditAction && e.Details["name"] == "publish-wf" {
			raw, err := json.Marshal(e.Details["workflow_bindings"])
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &audited))
		}
	}
	return audited
}

// publishedMiddle stores and publishes grandchild@1.0.0 (one task step) and
// middle@1.0.0, which calls grandchild, and returns both as stored.
func (f *publishFixture) publishedMiddle(t *testing.T) (grandchild, middle *workflow.VersionedWorkflow) {
	t.Helper()
	f.storeNamed(t, "grandchild", "1.0.0")
	rec := f.publishNamed(t, "grandchild", "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	vw := publishTestWorkflow("1.0.0")
	vw.Name = "middle"
	vw.Steps = []workflow.Step{publishCallStep("grandchild")}
	require.NoError(t, f.store.StoreWorkflow(context.Background(), vw))
	rec = f.publishNamed(t, "middle", "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return f.storedNamed(t, "grandchild", "1.0.0"), f.storedNamed(t, "middle", "1.0.0")
}

// TestWorkflowPublish_BindingOfACallingVersionFixesItsBindings: publishing a version
// that calls middle (which calls grandchild) and grandchild binds middle with the hash of
// middle's own workflow bindings and grandchild, which calls nothing, with none. Begin,
// finish, the stored publication and the audit event carry the same bindings, and the
// publication verifies.
func TestWorkflowPublish_BindingOfACallingVersionFixesItsBindings(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	grandchild, middle := f.publishedMiddle(t)
	leaf := expectedWorkflowBinding(t, grandchild)
	require.Equal(t, []workflow.WorkflowBinding{leaf}, middle.Publication.WorkflowBindings)
	ownHash, err := operatorpayload.WorkflowBindingsHash(middle.Publication.WorkflowBindings)
	require.NoError(t, err)
	middleBinding := expectedWorkflowBinding(t, middle)
	middleBinding.BindingsHash = ownHash
	want := []workflow.WorkflowBinding{leaf, middleBinding}
	f.seedSteps(t, "1.0.0", publishCallStep("middle"), publishCallStep("grandchild"))

	rec := f.call(t, "begin", "1.0.0", "fixes-sess", publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begin struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &begin))
	assert.Equal(t, want, begin.Data.WorkflowBindings)
	assert.Equal(t, 1, bytes.Count(rec.Body.Bytes(), []byte(`"bindings_hash":"`+ownHash+`"`)),
		"only the binding of the calling version carries a bindings hash")

	fin := f.call(t, "finish", "1.0.0", "fixes-sess", publishTenant,
		f.assertion(t, begin.Data.Assertion.Response.Challenge.String(), 0x05))
	require.Equal(t, http.StatusOK, fin.Code, fin.Body.String())
	var finish struct {
		Data WorkflowPublishFinishResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(fin.Body.Bytes(), &finish))
	assert.Equal(t, want, finish.Data.WorkflowBindings)
	published := f.stored(t, "1.0.0")
	assert.Equal(t, want, published.Publication.WorkflowBindings)
	require.NoError(t, f.verify(t, published))
	assert.Equal(t, want, f.auditedWorkflowBindings(t))
}

// TestWorkflowPublish_CalledVersionsBindingsChangedBetweenBeginAndFinishRefused: when
// the version being published calls middle and middle@1.0.0 is published again between
// begin and finish binding a newer grandchild, finish is refused 409 VERSION_CHANGED and
// nothing is stored.
func TestWorkflowPublish_CalledVersionsBindingsChangedBetweenBeginAndFinishRefused(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.publishedMiddle(t)
	f.seedSteps(t, "1.0.0", publishCallStep("middle"))
	challenge := f.begin(t, "1.0.0", "middle-change-sess")

	f.storeNamed(t, "grandchild", "1.1.0")
	require.Equal(t, http.StatusOK, f.publishNamed(t, "grandchild", "1.1.0").Code)
	require.Equal(t, http.StatusOK, f.publishNamed(t, "middle", "1.0.0").Code)

	fin := f.call(t, "finish", "1.0.0", "middle-change-sess", publishTenant, f.assertion(t, challenge, 0x05))
	require.Equal(t, http.StatusConflict, fin.Code, fin.Body.String())
	assert.Equal(t, "VERSION_CHANGED", publishErrorCode(t, fin))
	assert.Nil(t, f.stored(t, "1.0.0").Publication, "nothing is stored")
}

func TestWorkflowPublish_NonCallingVersionReturnsEmptyWorkflowBindings(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	rec := f.call(t, "begin", "1.0.0", "plain-calls-sess", publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"workflow_bindings":[]`)

	fin := f.publish(t, "1.0.0")
	require.Equal(t, http.StatusOK, fin.Code, fin.Body.String())
	assert.Contains(t, fin.Body.String(), `"workflow_bindings":[]`)
	assert.Nil(t, f.stored(t, "1.0.0").Publication.WorkflowBindings)
}

func TestWorkflowPublish_UnresolvedCalledWorkflowRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		setup   func(t *testing.T, f *publishFixture)
		step    workflow.Step
		message string
	}{
		"called workflow never published": {
			setup: func(t *testing.T, f *publishFixture) { f.storeNamed(t, "child", "1.0.0") },
			step:  publishCallStep("child"), message: `workflow \"child\" has no published version that verifies`,
		},
		"called workflow not stored": {
			step: publishCallStep("child"), message: `workflow \"child\" has no published version that verifies`,
		},
		"called workflow's only publication no longer verifies": {
			setup: func(t *testing.T, f *publishFixture) {
				child := f.publishedChild(t, "1.0.0")
				child.Steps[0].Name = "edited after publishing"
				require.NoError(t, f.store.StoreWorkflow(context.Background(), child))
			},
			step: publishCallStep("child"), message: `workflow \"child\" has no published version that verifies`,
		},
		"called workflow's only published version is deprecated": {
			setup: func(t *testing.T, f *publishFixture) {
				child := f.publishedChild(t, "1.0.0")
				child.Deprecated = true
				require.NoError(t, f.store.StoreWorkflow(context.Background(), child))
			},
			step: publishCallStep("child"), message: `workflow \"child\" has no published version that verifies`,
		},
		"calls more distinct workflows than a publication binds": {
			step:    composingStep(workflow.MaxBoundWorkflowCalls + 1),
			message: "more than the 64 a publication binds",
		},
		"called by workflow_path": {
			step: workflow.Step{Name: "call", Type: workflow.StepTypeWorkflow,
				WorkflowCall: &workflow.WorkflowCallConfig{WorkflowPath: "workflows/child.yaml"}},
			message: "workflow_path",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPublishFixture(t)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			f.seedSteps(t, "1.0.0", tc.step)

			rec := f.call(t, "begin", "1.0.0", "unbound-sess", publishTenant, nil)
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "WORKFLOW_REFERENCE_UNRESOLVED", publishErrorCode(t, rec))
			assert.Contains(t, rec.Body.String(), tc.message)

			// No ceremony was created: finish on the same web session finds none.
			fin := f.call(t, "finish", "1.0.0", "unbound-sess", publishTenant, bytes.NewReader([]byte("{}")))
			assert.Equal(t, http.StatusBadRequest, fin.Code)
			assert.Equal(t, "NO_ACTIVE_PUBLISH_SESSION", publishErrorCode(t, fin))
			assert.Nil(t, f.stored(t, "1.0.0").Publication, "nothing is stored")
		})
	}
}

func TestWorkflowPublish_CalledWorkflowChangedBetweenBeginAndFinishRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(t *testing.T, f *publishFixture)
		status int
		code   string
	}{
		"a newer version of it published": {
			change: func(t *testing.T, f *publishFixture) { f.publishedChild(t, "1.1.0") },
			status: http.StatusConflict, code: "VERSION_CHANGED",
		},
		"its publication withdrawn": {
			change: func(t *testing.T, f *publishFixture) { f.storeNamed(t, "child", "1.0.0") },
			status: http.StatusConflict, code: "WORKFLOW_REFERENCE_UNRESOLVED",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPublishFixture(t)
			f.publishedChild(t, "1.0.0")
			f.seedSteps(t, "1.0.0", publishCallStep("child"))

			challenge := f.begin(t, "1.0.0", "callee-change-sess")
			tc.change(t, f)

			fin := f.call(t, "finish", "1.0.0", "callee-change-sess", publishTenant, f.assertion(t, challenge, 0x05))
			require.Equal(t, tc.status, fin.Code, fin.Body.String())
			assert.Equal(t, tc.code, publishErrorCode(t, fin))
			assert.Nil(t, f.stored(t, "1.0.0").Publication, "nothing is stored")
		})
	}
}

// legacyPublish stores on name@version in tenantID a Publication made as the controller
// made one before workflow bindings existed: the tenant's publisher signed the envelope
// with no workflow_bindings, so none are stored.
func (f *shareFixture) legacyPublish(t *testing.T, tenantID, name, version string) {
	t.Helper()
	legacyPublishIn(t, workflow.NewWorkflowStore(f.cs, tenantID), f.publisher(t, tenantID), tenantID, name, version)
}

// legacyPublishIn is legacyPublish of name@version held by ws (in tenantID), signed by p.
func legacyPublishIn(t *testing.T, ws *workflow.WorkflowStore, p *sharePublisher, tenantID, name, version string) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := ws.GetWorkflow(context.Background(), name, *sv)
	require.NoError(t, err)
	expires := time.Now().Add(operatorpayload.WorkflowEnvelopeMaxTTL).UTC().Truncate(time.Second)
	env, hash, err := workflow.PublicationEnvelope(tenantID, vw, nil, nil, "legacy-nonce", expires)
	require.NoError(t, err)
	challenge, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	p.counter++
	a := webauthntest.Assert(t, p.priv, p.credID, tvRPID, tvOrigin, base64.RawURLEncoding.EncodeToString(challenge[:]),
		webauthntest.WithSignCount(p.counter), webauthntest.WithFlags(0x05))
	b64 := base64.RawURLEncoding.EncodeToString
	vw.Publication = &workflow.Publication{
		ContentHash: hash, Nonce: "legacy-nonce", ExpiresAt: expires,
		CredentialID: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON: b64(a.ClientDataJSON), Signature: b64(a.Signature),
		SignerAccountID: p.accountID, SignedAt: time.Now().UTC(),
	}
	require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
}

// A calling version published before workflow bindings existed is refused at a person's
// manual run, with nothing started, until it is published again; once published again
// through the ceremony it binds its call and verifies. The same legacy publication of a
// version that calls nothing still verifies: its signed bytes did not change.
func TestWorkflowPublish_CallingVersionPublishedWithoutBindingsRefusesManualRun(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond))
	f.publish(t, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "report", "1.0.0", publishCallStep("child"))
	f.legacyPublish(t, mrMSP, "report", "1.0.0")
	caller := shareClient("tech", mrMSP)

	started := f.executionsIn(t, mrMSP)
	rec := f.do(t, http.MethodPost, "/workflows/report/execute", caller, []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
	assert.Equal(t, started, f.executionsIn(t, mrMSP), "nothing started")

	report := func() *workflow.VersionedWorkflow {
		vw, err := workflow.NewWorkflowStore(f.cs, mrMSP).GetWorkflow(context.Background(), "report", workflow.SemanticVersion{Major: 1})
		require.NoError(t, err)
		return vw
	}
	assert.ErrorIs(t, f.srv.VerifyWorkflowPublication(context.Background(), mrMSP, report()), workflow.ErrPublicationInvalid)

	f.publish(t, mrMSP, "report", "1.0.0")
	republished := report()
	require.Len(t, republished.Publication.WorkflowBindings, 1)
	assert.Equal(t, "child", republished.Publication.WorkflowBindings[0].Name)
	assert.NoError(t, f.srv.VerifyWorkflowPublication(context.Background(), mrMSP, republished),
		"published again, the calling version verifies")

	f.store(t, mrMSP, "plain", "1.0.0", delayStep("plain-step", time.Millisecond))
	f.legacyPublish(t, mrMSP, "plain", "1.0.0")
	plain, err := workflow.NewWorkflowStore(f.cs, mrMSP).GetWorkflow(context.Background(), "plain", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	assert.NoError(t, f.srv.VerifyWorkflowPublication(context.Background(), mrMSP, plain),
		"a legacy publication of a version that calls nothing still verifies")
}
