// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

func publishSample() *VersionedWorkflow {
	return &VersionedWorkflow{
		Workflow:        Workflow{Name: "wf", Version: "1.0.0", Steps: []Step{{Name: "s1", Type: StepTypeTask}}},
		SemanticVersion: SemanticVersion{Major: 1},
	}
}

func noAccount(context.Context, string) (PublicationSigner, error) { return nil, nil }

// notRevoked is a revocation lookup for a signer whose set-up was never revoked.
func notRevoked(context.Context, string) (time.Time, bool, error) { return time.Time{}, false, nil }

func TestPublicationEnvelope_BindsTenantVersionAndContent(t *testing.T) {
	exp := time.Unix(1_800_000_000, 0).UTC()
	vw := publishSample()
	base, hash, err := PublicationEnvelope("tenant-a", vw, nil, nil, "n", exp)
	require.NoError(t, err)
	assert.Equal(t, []string{"tenant-a"}, base.Targets)

	again, hash2, err := PublicationEnvelope("tenant-a", vw, nil, nil, "n", exp)
	require.NoError(t, err)
	assert.Equal(t, base, again)
	assert.Equal(t, hash, hash2)

	other, _, err := PublicationEnvelope("tenant-b", vw, nil, nil, "n", exp)
	require.NoError(t, err)
	assert.NotEqual(t, base.Targets, other.Targets)
	assert.NotEqual(t, base.Content, other.Content)

	vw.Steps[0].Name = "edited"
	edited, hash3, err := PublicationEnvelope("tenant-a", vw, nil, nil, "n", exp)
	require.NoError(t, err)
	assert.NotEqual(t, hash, hash3)
	assert.NotEqual(t, base.Content, edited.Content)
}

func TestVerifyPublication_Refusals(t *testing.T) {
	ctx := context.Background()
	vw := publishSample()

	err := VerifyPublication(ctx, "tenant-a", vw, noAccount, notRevoked)
	assert.ErrorIs(t, err, ErrPublicationInvalid, "an unpublished version is refused")

	exp := time.Unix(1_800_000_000, 0).UTC()
	_, hash, err := PublicationEnvelope("tenant-a", vw, nil, nil, "n", exp)
	require.NoError(t, err)
	vw.Publication = &Publication{ContentHash: hash, Nonce: "n", ExpiresAt: exp, SignerAccountID: "acct"}

	err = VerifyPublication(ctx, "tenant-a", vw, noAccount, notRevoked)
	assert.ErrorIs(t, err, ErrPublicationInvalid, "a signer account that no longer exists is refused")

	err = VerifyPublication(ctx, "tenant-a", vw, nil, nil)
	assert.ErrorIs(t, err, ErrPublicationInvalid, "an unwired verifier fails closed")

	vw.Steps[0].Name = "edited"
	err = VerifyPublication(ctx, "tenant-a", vw, noAccount, notRevoked)
	assert.ErrorIs(t, err, ErrPublicationInvalid, "an edited version is refused")
}

func TestPublication_SurvivesStorageRoundTripAndDoesNotChangeTheHash(t *testing.T) {
	vw := publishSample()
	before, err := CanonicalWorkflowHash(vw)
	require.NoError(t, err)

	vw.Publication = &Publication{
		ContentHash: before, Nonce: "n", ExpiresAt: time.Unix(1_800_000_000, 0).UTC(),
		CredentialID: "c", AuthenticatorData: "a", ClientDataJSON: "d", Signature: "s",
		SignerAccountID: "acct", SignedAt: time.Unix(1_800_000_100, 0).UTC(),
	}
	after, err := CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the Publication is not part of the form it signs")

	data, err := yaml.Marshal(vw)
	require.NoError(t, err)
	var back VersionedWorkflow
	require.NoError(t, yaml.Unmarshal(data, &back))
	require.NotNil(t, back.Publication)
	assert.True(t, vw.Publication.ExpiresAt.Equal(back.Publication.ExpiresAt))
	assert.Equal(t, vw.Publication.Signature, back.Publication.Signature)
}

func TestVerifyPublication_BindingsAreSigned(t *testing.T) {
	hashA := strings.Repeat("aa", 32)
	hashB := strings.Repeat("bb", 32)
	signed := []ScriptBinding{
		{ScriptID: "s1", ScriptVersion: "1.0.0", ApprovalHash: hashA},
		{ScriptID: "s2", ScriptVersion: "2.0.0", ApprovalHash: hashB},
	}
	pub := newEnginePublisher(t)
	vw := versionOf(Workflow{Name: "bound", Steps: []Step{scriptStep("a"), scriptStep("b")}}, 1)

	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	env, hash, err := PublicationEnvelope(approvalTestTenant, vw, signed, nil, "nonce-1", expires)
	require.NoError(t, err)
	challenge, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	sig, err := ecdsa.SignASN1(rand.Reader, pub.key, challenge[:])
	require.NoError(t, err)
	vw.Publication = &Publication{
		ContentHash: hash, Nonce: "nonce-1", ExpiresAt: expires, ScriptBindings: signed,
		Signature: base64.RawURLEncoding.EncodeToString(sig), SignerAccountID: pub.accountID, SignedAt: time.Now().UTC(),
	}
	verify := func() error {
		return VerifyPublication(context.Background(), approvalTestTenant, vw,
			func(context.Context, string) (PublicationSigner, error) { return pub, nil }, notRevoked)
	}
	require.NoError(t, verify())

	mutations := map[string][]ScriptBinding{
		"changed hash": {{ScriptID: "s1", ScriptVersion: "1.0.0", ApprovalHash: hashB}, signed[1]},
		"added":        append(append([]ScriptBinding(nil), signed...), ScriptBinding{ScriptID: "s3", ScriptVersion: "1.0.0", ApprovalHash: hashA}),
		"removed":      signed[:1],
		"none":         nil,
	}
	for name, bindings := range mutations {
		t.Run(name, func(t *testing.T) {
			saved := vw.Publication.ScriptBindings
			t.Cleanup(func() { vw.Publication.ScriptBindings = saved })
			vw.Publication.ScriptBindings = bindings
			err := verify()
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrPublicationInvalid), "got %v", err)
		})
	}
}

// TestPublicationRevoked is the revocation rule at its exact boundary: a Publication is
// revoked when its ceremony expiry is no later than the revocation plus the ceremony TTL.
func TestPublicationRevoked(t *testing.T) {
	revokedAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	// The last expiry a revocation at revokedAt reaches: a ceremony begun at it, or within
	// the skew allowance after it.
	reach := operatorpayload.WorkflowEnvelopeMaxTTL + PublicationRevocationSkew
	cases := []struct {
		name    string
		expires time.Time
		revoked bool
	}{
		{"ceremony long before the revocation", revokedAt.Add(-24 * time.Hour), true},
		{"ceremony expired at the revocation", revokedAt, true},
		{"ceremony begun just before, tap after the revocation", revokedAt.Add(operatorpayload.WorkflowEnvelopeMaxTTL - time.Second), true},
		{"ceremony begun exactly at the revocation", revokedAt.Add(operatorpayload.WorkflowEnvelopeMaxTTL), true},
		{"ceremony begun within the skew allowance after it", revokedAt.Add(operatorpayload.WorkflowEnvelopeMaxTTL + 30*time.Second), true},
		{"ceremony begun at the end of the skew allowance", revokedAt.Add(reach), true},
		{"ceremony begun a nanosecond past the skew allowance", revokedAt.Add(reach + time.Nanosecond), false},
		{"ceremony begun a second past the skew allowance", revokedAt.Add(reach + time.Second), false},
		{"ceremony long after the revocation", revokedAt.Add(24 * time.Hour), false},
		{"no expiry recorded", time.Time{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.revoked, PublicationRevoked(&Publication{ExpiresAt: tc.expires}, revokedAt))
		})
	}
	assert.Equal(t, time.Minute, PublicationRevocationSkew, "the skew allowance is fixed at one minute")
	// The expiry is compared as an instant: a time zone does not move it.
	local := revokedAt.Add(reach).In(time.FixedZone("UTC+5", 5*3600))
	assert.True(t, PublicationRevoked(&Publication{ExpiresAt: local}, revokedAt))
}

// TestSetUpRevocationReaches: a revocation reaches what the person made before it and up
// to the skew allowance after it, and nothing later; an instant is compared, not a zone.
func TestSetUpRevocationReaches(t *testing.T) {
	revokedAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		madeAt  time.Time
		reaches bool
	}{
		{"made long before", revokedAt.Add(-24 * time.Hour), true},
		{"made at the revocation", revokedAt, true},
		{"made within the allowance", revokedAt.Add(30 * time.Second), true},
		{"made at the end of the allowance", revokedAt.Add(PublicationRevocationSkew), true},
		{"made a nanosecond past it", revokedAt.Add(PublicationRevocationSkew + time.Nanosecond), false},
		{"made long after", revokedAt.Add(24 * time.Hour), false},
		{"no time recorded", time.Time{}, true},
		{"another zone, same instant", revokedAt.Add(PublicationRevocationSkew).In(time.FixedZone("UTC+5", 5*3600)), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.reaches, SetUpRevocationReaches(tc.madeAt, revokedAt))
		})
	}
}

// TestVerifyPublication_SignerRevocation: a verified Publication stops verifying once
// what its signer set up was revoked after its ceremony, keeps verifying for a
// revocation before its ceremony, and fails closed when the revocation cannot be read
// or no reader is wired. The signer lookup is not asked about a revoked Publication.
func TestVerifyPublication_SignerRevocation(t *testing.T) {
	pub := newEnginePublisher(t)
	vw := versionOf(Workflow{Name: "revocable", Steps: []Step{scriptStep("a")}}, 1)
	pub.publish(t, vw)
	expires := vw.Publication.ExpiresAt
	ttl := operatorpayload.WorkflowEnvelopeMaxTTL
	var lookedUp []string
	signer := func(_ context.Context, id string) (PublicationSigner, error) {
		lookedUp = append(lookedUp, id)
		return pub, nil
	}
	revokedAt := func(at time.Time) PublicationRevocationLookup {
		return func(_ context.Context, id string) (time.Time, bool, error) {
			require.Equal(t, pub.accountID, id, "the revocation is read for the signer")
			return at, true, nil
		}
	}
	verify := func(lookup PublicationRevocationLookup) error {
		return VerifyPublication(context.Background(), approvalTestTenant, vw, signer, lookup)
	}

	require.NoError(t, verify(notRevoked))
	require.NoError(t, verify(revokedAt(expires.Add(-ttl-PublicationRevocationSkew).Add(-time.Second))), "a revocation more than the skew allowance before the ceremony began does not reach it")

	lookedUp = nil
	err := verify(revokedAt(expires.Add(-ttl - PublicationRevocationSkew)))
	require.ErrorIs(t, err, ErrPublicationInvalid, "a revocation up to the skew allowance before the ceremony began reaches it")
	assert.Empty(t, lookedUp, "a revoked Publication is refused before the signer is looked up")
	require.ErrorIs(t, verify(revokedAt(expires.Add(time.Hour))), ErrPublicationInvalid, "a later revocation reaches it too")

	failing := func(context.Context, string) (time.Time, bool, error) {
		return time.Time{}, false, errors.New("store unavailable")
	}
	require.ErrorIs(t, verify(failing), ErrPublicationInvalid, "an unreadable revocation fails closed")
	require.ErrorIs(t, VerifyPublication(context.Background(), approvalTestTenant, vw, signer, nil), ErrPublicationInvalid,
		"no revocation reader fails closed")
}
