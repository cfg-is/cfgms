// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// TestWebAuthnRoster_EachGrantAuthorizesOnlyItsOwnPurpose takes the manifest the
// controller really signs for a steward and gives it to the real verifier of a steward,
// with the same passkey signing the opening of a table and an inline script.
func TestWebAuthnRoster_EachGrantAuthorizesOnlyItsOwnPurpose(t *testing.T) {
	const stewardID = "steward-grants"
	both := []string{OperatorPayloadSignGrant, OpenRiskyTableGrant}
	tests := []struct {
		name   string
		req    AccountRequest
		change func(*account)
		grants []string // none: the account is not on the roster
	}{
		{"signs payloads", AccountRequest{TenantID: "msp-a", Permissions: []string{OperatorPayloadSignGrant}}, nil, both[:1]},
		{"opens tables", AccountRequest{TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant}}, nil, both[1:]},
		{"both", AccountRequest{TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant, OperatorPayloadSignGrant}}, nil, both},
		{"root scope", AccountRequest{RootScope: true}, nil, both},
		{"root agent", AccountRequest{RootScope: true}, func(a *account) {
			a.AllowSoftwareAuthenticator = true
			// Each credential of a root agent account needs a recorded attestation.
			a.Credentials[0].AttestationFormat, a.Credentials[0].TPMAttestation = "tpm", &TPMAttestationRecord{EKSerial: "1"}
		}, both[:1]},
		{"tenant agent", AccountRequest{TenantID: "msp-a", Permissions: both}, func(a *account) { a.AllowSoftwareAuthenticator = true }, both[:1]},
		{"disabled", AccountRequest{TenantID: "msp-a", Permissions: both}, func(a *account) { a.Disabled = true }, nil},
		{"disabled root scope", AccountRequest{RootScope: true}, func(a *account) { a.Disabled = true }, nil},
		{"another permission", AccountRequest{TenantID: "msp-a", Permissions: []string{"rbac:create-query-set", "osquery:execute"}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, certMgr := setupManifestServerWithoutAccount(t)
			seedTenantTree(t, server)
			require.NoError(t, server.controllerService.RegisterSteward(stewardID, "client-1", "", "active"))
			tt.req.Username = "grant-user"
			createManifestAccount(t, server, tt.req)
			key, pub := generateSyntheticCredential(t)
			credID := []byte("grant-cred")
			injectSignCredential(t, server, tt.req.Username, credID, pub, 0)
			if tt.change != nil {
				acct, err := server.getAccount(context.Background(), tt.req.Username)
				require.NoError(t, err)
				tt.change(acct)
				require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
				server.cacheAccount(acct)
			}

			manifest, err := server.buildWebAuthnManifestForSteward(context.Background(), stewardID)
			require.NoError(t, err)
			var roster SignedRevocationManifest
			require.NoError(t, json.Unmarshal([]byte(manifest), &roster))
			if tt.grants == nil {
				require.Empty(t, roster.Manifest.AuthorizedWebAuthnCredentials)
			} else {
				require.Len(t, roster.Manifest.AuthorizedWebAuthnCredentials, 1)
				assert.Equal(t, tt.grants, roster.Manifest.AuthorizedWebAuthnCredentials[0].Grants)
			}

			steward, ran := newGrantSteward(t, certMgr, stewardID)
			assertion := func(env operatorpayload.Envelope) *webauthntest.Assertion {
				challenge, err := operatorpayload.ChallengeHash(env)
				require.NoError(t, err)
				return webauthntest.Assert(t, key, credID, tvRPID, tvOrigin, base64.RawURLEncoding.EncodeToString(challenge[:]))
			}
			expires := time.Now().Add(time.Minute)

			env, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{TenantID: "msp-a", QuerySetID: "set-1", Table: "file"}, "nonce-open", expires)
			require.NoError(t, err)
			a := assertion(env)
			err = steward.VerifyTableOpening(&transportpb.OsqueryTableOpening{
				Table: "file", QuerySetId: "set-1", TenantId: "msp-a", Nonce: env.Nonce, ExpiresAt: expires.UTC().Format(time.RFC3339),
				CredentialId: credID, AuthenticatorData: a.AuthenticatorData, ClientDataJson: a.ClientDataJSON, Signature: a.Signature,
			}, manifest)
			assertVerified(t, slices.Contains(tt.grants, OpenRiskyTableGrant), err)

			env = operatorpayload.Envelope{Content: []byte("echo hi"), Shell: "bash", Targets: []string{stewardID}, Nonce: "nonce-script", ExpiresAt: expires}
			a = assertion(env)
			b64 := base64.StdEncoding.EncodeToString
			signed, err := cpTypes.SignCommand(&cpTypes.Command{
				ID: "script", Type: cpTypes.CommandExecuteScript, StewardID: stewardID, Timestamp: time.Now(),
				Params: map[string]interface{}{
					"script_content": b64(env.Content), "shell": env.Shell, "targets": env.Targets, "nonce": env.Nonce,
					"expires_at":                  expires.UTC().Format(time.RFC3339),
					"webauthn_authenticator_data": b64(a.AuthenticatorData), "webauthn_client_data_json": b64(a.ClientDataJSON),
					"webauthn_signature": b64(a.Signature), "webauthn_credential_id": b64(credID), "webauthn_manifest": manifest,
				},
			}, controllerSigner(t, certMgr))
			require.NoError(t, err)
			err = steward.HandleCommand(context.Background(), signed)
			steward.Wait()
			mayRun := slices.Contains(tt.grants, OperatorPayloadSignGrant)
			assertVerified(t, mayRun, err)
			assert.Equal(t, mayRun, len(ran) == 1)
		})
	}
}

// controllerSigner signs commands with the current signing certificate of certMgr.
func controllerSigner(t *testing.T, certMgr *cert.Manager) signature.Signer {
	t.Helper()
	current, err := certMgr.GetCurrentCertForPurpose(cert.PurposeSigning)
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{
		CertificatePEM: current.CertificatePEM, PrivateKeyPEM: current.PrivateKeyPEM})
	require.NoError(t, err)
	return signer
}

// newGrantSteward returns the command handler of a steward in client-1 that trusts the CA
// of certMgr and its current signing certificate, and a channel with one value for each
// script it accepted.
func newGrantSteward(t *testing.T, certMgr *cert.Manager, stewardID string) (*stewardcommands.Handler, <-chan struct{}) {
	t.Helper()
	caPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)
	roots, err := cert.CertPoolFromPEM(caPEM)
	require.NoError(t, err)
	current, err := certMgr.GetCurrentCertForPurpose(cert.PurposeSigning)
	require.NoError(t, err)
	signing, err := cert.ParseCertificateFromPEM(current.CertificatePEM)
	require.NoError(t, err)
	verifier, err := signature.NewMultiVerifier([]*x509.Certificate{signing})
	require.NoError(t, err)
	h, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: stewardID, TenantID: "client-1", Logger: logging.NewNoopLogger(),
		OnStatus:          func(context.Context, *cpTypes.Event) {},
		ControllerCARoots: roots, Verifier: verifier, RevocationVerifier: operatorroster.NewRevocationVerifier(roots),
	})
	require.NoError(t, err)
	ran := make(chan struct{}, 1)
	h.RegisterHandler(cpTypes.CommandExecuteScript, func(context.Context, *cpTypes.Command) error {
		ran <- struct{}{}
		return nil
	})
	return h, ran
}

func assertVerified(t *testing.T, want bool, err error) {
	t.Helper()
	if want {
		assert.NoError(t, err)
		return
	}
	assert.ErrorIs(t, err, stewardcommands.ErrUnauthenticatedCommand)
}

// TestX509Roster_OpenRiskyTableGrantListsNoCertificate: a certificate signs operator
// payloads only, so its owner needs that grant.
func TestX509Roster_OpenRiskyTableGrantListsNoCertificate(t *testing.T) {
	server, certMgr := setupManifestServerWithoutAccount(t)
	seedTenantTree(t, server)
	createManifestAccount(t, server, AccountRequest{Username: "opener", TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant}})
	createManifestAccount(t, server, AccountRequest{Username: "both", TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant, OperatorPayloadSignGrant}})
	opener, both := accountIDOf(t, server, "opener"), accountIDOf(t, server, "both")
	issueRosterCert(t, certMgr, opener, boundSigningMarker(opener))
	listed := issueRosterCert(t, certMgr, both, boundSigningMarker(both))

	signers, err := server.buildAuthorizedX509Signers(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{listed}, rosterSerials(signers))
	assert.Equal(t, []string{OperatorPayloadSignGrant}, signers[0].Grants)
}

func TestAccountHoldsTableOpening(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)
	opener := func(change func(*account)) *account {
		a := &account{ID: "a", Username: "a", TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant}}
		if change != nil {
			change(a)
		}
		return a
	}
	tests := []struct {
		name   string
		acct   *account
		tenant string
		want   bool
	}{
		{"own tenant", opener(nil), "msp-a", true},
		{"tenant below", opener(nil), "client-1", true},
		{"other tenant", opener(nil), "msp-b", false},
		{"tenant with a similar name", opener(nil), "msp-ab", false},
		{"tenant above", opener(nil), testRootTenantID, false},
		{"no tenant", opener(nil), "", false},
		{"only the signing grant", opener(func(a *account) { a.Permissions = []string{OperatorPayloadSignGrant} }), "msp-a", false},
		{"disabled", opener(func(a *account) { a.Disabled = true }), "msp-a", false},
		{"root scope", &account{ID: "r", RootScope: true}, "msp-b", true},
		{"root scope, no tenant", &account{ID: "r", RootScope: true}, "", false},
		{"disabled root scope", &account{ID: "r", RootScope: true, Disabled: true}, "msp-b", false},
		{"root agent", &account{ID: "r", RootScope: true, AllowSoftwareAuthenticator: true}, "msp-b", false},
		{"tenant agent", opener(func(a *account) { a.AllowSoftwareAuthenticator = true }), "msp-a", false},
		{"no account", nil, "msp-a", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, server.accountHoldsTableOpening(context.Background(), tt.acct, tt.tenant))
		})
	}
	assert.True(t, isKnownPermission(OpenRiskyTableGrant))
	assert.False(t, rootAgentPermitted(OpenRiskyTableGrant))
}
