// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllercommands "github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/dispatcher"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Epic #6900, end to end in one process: a person's signed run of a library script
// goes through the controller's real run step (run.StartScriptStep), the real
// execution queue and library, and the real dispatcher with a lockdown predicate
// and a capability resolver over a real connection registry, over the in-process
// control plane, to the real locked steward verifier, which runs it. The test lives
// here because the locked steward harness (newLockedHarness) is test code of this
// package; the controller packages it uses are importable from here.

// personRunPredicate reports every steward as locked, or none.
type personRunPredicate struct{ locked bool }

func (p personRunPredicate) IsLockedDown(context.Context, string) (bool, error) {
	return p.locked, nil
}

// nopConnSender is the transport of the registry connection the capability
// resolver reads; the test sends nothing through it.
type nopConnSender struct{}

func (nopConnSender) SendMsg(interface{}) error { return nil }

// personRunController is the controller half: run manager, queue, library and a
// dispatcher whose commands arrive on sent.
type personRunController struct {
	manager *run.Manager
	queue   *script.ExecutionQueue
	library *script.TenantScriptRepository
	d       *dispatcher.Dispatcher
	sent    chan *cpTypes.SignedCommand
	// publisher is the publisher signature of the scripts it publishes.
	publisher *script.ScriptSignature
}

// personRunSteward is the steward the controller half sends to: whether it is
// locked, the features its connection declares, and the publisher signature its
// library entry carries.
type personRunSteward struct {
	locked    bool
	features  []string
	publisher *script.ScriptSignature
}

// newPersonRunController is the controller half for a locked steward that declared
// the locked library run feature.
func newPersonRunController(t *testing.T, fx *lockedFx) *personRunController {
	t.Helper()
	return newPersonRunControllerFor(t, fx, personRunSteward{locked: true, features: []string{cpTypes.FeatureLockedLibraryRun},
		// The publisher's signature; a locked steward ignores it.
		publisher: &script.ScriptSignature{Algorithm: "rsa-sha256", Signature: "c2ln", PublicKey: "pem"}})
}

func newPersonRunControllerFor(t *testing.T, fx *lockedFx, steward personRunSteward) *personRunController {
	t.Helper()
	ctx := context.Background()
	db, err := sqlitefile.Open(filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := run.NewRunStoreSQL(db)
	require.NoError(t, store.Init(ctx))

	library, err := script.NewTenantScriptRepository(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	q := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, nil, library, time.Hour)
	t.Cleanup(q.Stop)
	q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return nil, nil })

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": lockedStewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	sent := make(chan *cpTypes.SignedCommand, 4)
	require.NoError(t, client.SubscribeCommands(ctx, lockedStewardID, func(_ context.Context, sc *cpTypes.SignedCommand) error {
		sent <- sc
		return nil
	}))

	// The steward is connected and declared steward.features.
	conns := registry.NewRegistry()
	conn := &registry.StewardConnection{StewardID: lockedStewardID, Sender: nopConnSender{}, ConnectionID: "conn-locked", ConnectedAt: time.Now()}
	require.NoError(t, conns.Register(conn))
	conn.SettleDeclaredCapabilities(cpTypes.FloorProfile().CommandTypes, cpTypes.SupportedSigningPayloadVersions(), steward.features)

	d, err := dispatcher.New(&dispatcher.Config{
		Queue: q, ControlPlane: server, Signer: fx.signer, RequireSignedAdhoc: true,
		SigningVersions: controllercommands.NewCapabilityResolver(conns, nil, logging.NewNoopLogger(),
			controllercommands.WithCapabilityResolveWait(50*time.Millisecond)),
		Lockdown: personRunPredicate{locked: steward.locked}, PollInterval: 24 * time.Hour, Logger: logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	manager := run.NewManager(store, q)
	manager.SetDeviceLockReleaser(d)
	d.SetRunCompletionSink(manager)
	require.NoError(t, d.Start(ctx))
	t.Cleanup(d.Stop)
	return &personRunController{manager: manager, queue: q, library: library, d: d, sent: sent, publisher: steward.publisher}
}

// publish stores r's script as version 1.0.0 of the tenant library, declaring
// params, and returns the pin a run now of it carries.
func (c *personRunController) publish(t *testing.T, r libRun, params []script.ScriptParameter) run.ScriptRunPin {
	t.Helper()
	lib, err := c.library.ForTenant("tenant-a")
	require.NoError(t, err)
	require.NoError(t, lib.Create(&script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID: r.scriptID, Name: r.scriptID, Version: &script.Version{Major: 1},
			Shell: script.ShellType(r.shell), Platform: []string{"linux", "windows", "darwin"}, Parameters: params,
		},
		Content:   r.body,
		Signature: c.publisher,
	}))
	vs, err := lib.Get(r.scriptID, "1.0.0")
	require.NoError(t, err)
	return run.ScriptRunPin{
		OwnerTenant: "tenant-a", Version: vs.Metadata.Version.String(),
		ApprovalHash: script.ScriptApprovalHash("tenant-a", vs), ContentHash: vs.Hash,
	}
}

// runNow starts what a person's run now of r with sig starts (the run's resolved
// values are params) and returns the command the dispatcher sends the steward.
func (c *personRunController) runNow(t *testing.T, r libRun, sig *script.PersonRunSignature, params map[string]string) *cpTypes.SignedCommand {
	t.Helper()
	c.start(t, r, sig, personRunDevice{params: params})
	return c.awaitSent(t)
}

// personRunDevice is how the run's device and the script's declared parameters
// look: the literal values the run is given, the declared parameters and the
// device's DNA.
type personRunDevice struct {
	params   map[string]string
	declared []script.ScriptParameter
	dna      map[string]string
}

// start starts what a person's run now of r with sig starts for dev, the
// controller resolving each parameter (ResolveParams) as the run step does, lets
// the dispatcher dispatch it, and returns the run ID.
func (c *personRunController) start(t *testing.T, r libRun, sig *script.PersonRunSignature, dev personRunDevice) string {
	t.Helper()
	pin := c.publish(t, r, dev.declared)
	spec := run.ScriptStep{
		Step:     script.NewStepCapability(),
		Devices:  []fleet.StewardResult{{ID: lockedStewardID, TenantID: "tenant-a", DNAAttributes: dev.dna}},
		TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: r.scriptID, Shell: script.ShellType(r.shell),
		Pin:               pin,
		Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-" + r.scriptID},
		OperatorPrincipal: "alice", PersonRun: sig, Params: dev.params,
	}
	if dev.declared != nil {
		lib, err := c.library.ForTenant("tenant-a")
		require.NoError(t, err)
		vs, err := lib.Get(r.scriptID, "1.0.0")
		require.NoError(t, err)
		spec.ScriptMeta = vs.Metadata
	}
	if sig.WebAuthnManifest != "" {
		spec.PersonRunManifests = map[string]string{lockedStewardID: sig.WebAuthnManifest}
	}
	runID, err := run.StartScriptStep(context.Background(), c.manager, c.queue, spec)
	require.NoError(t, err)
	c.d.OnHeartbeat(lockedStewardID)
	return runID
}

// awaitSent returns the command the dispatcher sends the steward.
func (c *personRunController) awaitSent(t *testing.T) *cpTypes.SignedCommand {
	t.Helper()
	select {
	case sc := <-c.sent:
		require.Equal(t, cpTypes.CommandExecuteScript, sc.Command.Type)
		return sc
	case <-time.After(10 * time.Second):
		t.Fatal("the dispatcher sent the locked steward nothing")
		return nil
	}
}

// personRunSignature is the run signature the run step records for r, without a proof.
func personRunSignature(r libRun) *script.PersonRunSignature {
	sum := sha256.Sum256([]byte(r.body))
	return &script.PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: r.scriptID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: r.shell, Parameters: r.params,
		Targets: r.targets, Nonce: r.nonce, ExpiresAt: r.expires.UTC().Truncate(time.Second),
	}}
}

// deliver hands the command the dispatcher sent to the locked steward, as the
// transport does with the controller's signer chain attached, and waits for it.
func (lh *lockedHarness) deliver(t *testing.T, sc *cpTypes.SignedCommand) {
	t.Helper()
	sc.SignerChainPEM = lh.fx.chainPEM
	require.NoError(t, lh.handle(sc))
	lh.h.Wait()
}

func TestLockedPersonRun_X509SignedRunNowRunsOnTheLockedSteward(t *testing.T) {
	fx := newLockedFx(t, false)
	lh := newLockedHarness(t, fx, harnessOpts{})
	c := newPersonRunController(t, fx)
	r := newLibRun(t)
	canonical, err := operatorpayload.CanonicalBytes(r.envelope(t))
	require.NoError(t, err)
	sig := personRunSignature(r)
	sig.Algorithm = "rsa-sha256"
	sig.Value = sigTestSignWithCert(t, fx.operator.PrivateKeyPEM, canonical)
	sig.PublicKey = string(fx.operator.CertificatePEM)

	// The run's resolved values replace the signed one; only the signed value is sent.
	sc := c.runNow(t, r, sig, map[string]string{"greeting": "controller-resolved", "extra": "x"})
	assert.Equal(t, map[string]string{"greeting": "hello-locked"}, sc.Command.Params["parameters"])

	lh.deliver(t, sc)
	lh.requireRanWith(t, "greeting=hello-locked")
	assert.Zero(t, lh.trust.RefusalCount("library_script"))
}

func TestLockedPersonRun_WebAuthnSignedRunNowRunsOnTheLockedSteward(t *testing.T) {
	fx := newLockedFx(t, false)
	lh := newLockedHarness(t, fx, harnessOpts{})
	c := newPersonRunController(t, fx)
	r := newLibRun(t)
	priv, pub := webauthntest.NewKey(t)
	credID := []byte("cred-person-run")
	manifest := sigTestSignManifest(t, fx.signing, []authorizedWebAuthnCredential{{
		Kind: authorizedWebAuthnCredentialKind, CredentialID: credID, PublicKey: pub, RootScope: true, Grants: []string{operatorPayloadSignGrant},
	}})
	proof := sigTestWebAuthnAssertionParams(t, priv, credID, manifest, r.content(t), operatorpayload.LibraryRunShell, r.targets, r.nonce, r.expires)
	sig := personRunSignature(r)
	sig.WebAuthnAuthenticatorData = proof["webauthn_authenticator_data"].(string)
	sig.WebAuthnClientDataJSON = proof["webauthn_client_data_json"].(string)
	sig.WebAuthnSignature = proof["webauthn_signature"].(string)
	sig.WebAuthnCredentialID = proof["webauthn_credential_id"].(string)
	sig.WebAuthnManifest = proof["webauthn_manifest"].(string)

	lh.deliver(t, c.runNow(t, r, sig, r.params))
	lh.requireRanWith(t, "greeting=hello-locked")
	assert.Zero(t, lh.trust.RefusalCount("library_script"))
}

// A signature by a certificate the steward does not trust is sent intact and
// refused by the steward: the dispatcher forwards, it does not vouch.
func TestLockedPersonRun_ForeignSignatureRefusedByTheSteward(t *testing.T) {
	fx := newLockedFx(t, false)
	lh := newLockedHarness(t, fx, harnessOpts{})
	foreign := newLockedFx(t, false)
	c := newPersonRunController(t, fx)
	r := newLibRun(t)
	canonical, err := operatorpayload.CanonicalBytes(r.envelope(t))
	require.NoError(t, err)
	sig := personRunSignature(r)
	sig.Algorithm = "rsa-sha256"
	sig.Value = sigTestSignWithCert(t, foreign.operator.PrivateKeyPEM, canonical)
	sig.PublicKey = string(foreign.operator.CertificatePEM)

	sc := c.runNow(t, r, sig, r.params)
	sc.SignerChainPEM = fx.chainPEM
	lh.requireLibraryRefused(t, sc, "library_script")
}
