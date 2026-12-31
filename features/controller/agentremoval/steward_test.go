// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/commands"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

type startingRemover struct{ ids chan string }

func (r startingRemover) Start(_ context.Context, executionID string) (func(), func() error, error) {
	r.ids <- executionID
	return func() {}, func() error { return nil }, nil
}

// The signed command of the service is run by the real steward handler, and the
// event it answers with starts the removal.
func TestStewardHandlerStartsTheRemoval(t *testing.T) {
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Removal Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	signing, err := ca.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "removal-test", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{CertificatePEM: signing.CertificatePEM, PrivateKeyPEM: signing.PrivateKeyPEM})
	require.NoError(t, err)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: signing.CertificatePEM})
	require.NoError(t, err)

	f := newFixture(t)
	publisher, err := commands.New(&commands.Config{ControlPlane: f.plane, Signer: signer, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	f.service = f.newService(publisher)
	client := f.ready()

	ctx := context.Background()
	require.NoError(t, f.plane.SubscribeEvents(ctx, nil, f.service.HandleEvent))
	handler, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: stewardID,
		OnStatus:  func(ctx context.Context, event *cpTypes.Event) { assert.NoError(t, client.PublishEvent(ctx, event)) },
		Logger:    logging.NewNoopLogger(),
		Verifier:  verifier,
	})
	require.NoError(t, err)
	remover := startingRemover{ids: make(chan string, 1)}
	handler.SetRemover(remover)
	handler.RegisterStewardActionHandler()
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, handler.HandleCommand))

	removal := f.request(agentremoval.Signature{})
	select {
	case id := <-remover.ids:
		assert.Equal(t, removal.ID, id)
	case <-time.After(30 * time.Second):
		t.Fatal("the steward did not start the removal")
	}
	require.Eventually(t, func() bool { return f.removal().State == business.StewardRemovalStarted },
		30*time.Second, 10*time.Millisecond)
	handler.Wait()
}
