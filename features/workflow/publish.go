// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// PublishPermission is the permission a person must hold, in the workflow's tenant, to
// publish a version (the publish ceremony checks it when it begins). A stored
// Publication does not depend on it afterwards: the signer losing it, or being disabled
// or deleted, does not stop the Publication; revoking what the signer set up does
// (PublicationRevocationLookup).
const PublishPermission = "workflow:publish"

// ErrPublicationInvalid is returned, wrapped, whenever a workflow version has no
// Publication or its Publication does not verify. Callers must refuse every cause alike;
// the causes below are also wrapped so that a refusal can say why
// (DescribePublicationFailure).
var ErrPublicationInvalid = errors.New("workflow publication is not valid")

// ErrPublicationCallsNotBound is wrapped, beside ErrPublicationInvalid, when a stored
// Publication's workflow bindings do not name exactly the workflows the version calls:
// for example a calling version published before publications signed the workflows
// they call.
var ErrPublicationCallsNotBound = errors.New("a called workflow is not bound")

// ErrPublicationRevoked is wrapped, beside ErrPublicationInvalid, when an administrator's
// revocation of what the signer set up reaches the Publication (PublicationRevoked).
var ErrPublicationRevoked = errors.New("what the signer set up was revoked")

// ErrPublicationCheckUnavailable is wrapped, beside ErrPublicationInvalid, when the
// revocation record or the signer account could not be read, or it could not be decided
// whether the signing credential is permitted: the Publication does not verify, and its
// signature was not found wrong.
var ErrPublicationCheckUnavailable = errors.New("the publication could not be checked")

// PublicationSigner is the signer account as the controller holds it right now: the live
// account, or the record the controller keeps of a deleted one. It verifies a stored
// assertion using only the credential registered to that account. Whether the account is
// enabled, or what it may do now, plays no part.
type PublicationSigner interface {
	// VerifyAssertion checks the stored assertion against envelope under the account's
	// registered credential key, including origin, rpIdHash, user presence and user
	// verification. It fails when the credential is no longer registered to the account
	// or its type is no longer permitted. The error wraps ErrPublicationCheckUnavailable
	// when it could not be decided whether that credential is permitted.
	VerifyAssertion(envelope operatorpayload.Envelope, p *Publication) error
}

// PublicationAccountLookup resolves the signer account by ID. It returns (nil, nil) when
// the controller holds no record of the account.
type PublicationAccountLookup func(ctx context.Context, accountID string) (PublicationSigner, error)

// PublicationRevocationLookup reads, fresh, the time an administrator last revoked what
// the person signerID set up. found is false when that was never done. An error means
// the answer is unknown, and the Publication does not verify.
type PublicationRevocationLookup func(ctx context.Context, signerID string) (revokedAt time.Time, found bool, err error)

// PublicationRevocationSkew is the fixed allowance PublicationRevoked adds for clock
// skew between controller nodes: the node that stores a revocation and the node that
// began a ceremony may disagree on the time by up to about this much.
const PublicationRevocationSkew = time.Minute

// PublicationRevoked reports whether a revocation of what the signer set up, made at
// revokedAt, revokes p: p's ceremony expiry is no later than revokedAt plus
// operatorpayload.WorkflowEnvelopeMaxTTL plus PublicationRevocationSkew. The controller
// sets a ceremony's expiry to at most its begin plus that TTL, so every Publication whose
// ceremony began before the revocation, or within about a minute after it, is revoked,
// including one whose tap landed after it. The same person publishing again after that
// is not revoked by it, and verifies. The expiry is inside the signed envelope, so it
// cannot be moved after the tap; SignedAt is not, so it is not used.
func PublicationRevoked(p *Publication, revokedAt time.Time) bool {
	return SetUpRevocationReaches(p.ExpiresAt.Add(-operatorpayload.WorkflowEnvelopeMaxTTL), revokedAt)
}

// SetUpRevocationReaches is the one rule for whether a revocation of what a person set
// up, made at revokedAt, reaches something that person made at madeAt: it does unless
// madeAt is later than revokedAt plus PublicationRevocationSkew. madeAt must be a time
// the person cannot choose: the earliest a Publication's ceremony could have begun (its
// signed expiry less the ceremony TTL), or a time the controller wrote when it stored
// the person's record.
func SetUpRevocationReaches(madeAt, revokedAt time.Time) bool {
	return !madeAt.After(revokedAt.Add(PublicationRevocationSkew))
}

// PublicationEnvelope builds the envelope an admin signs to publish vw in tenantID: the
// tenant, name, version, the CURRENT canonical hash of the version, the script bindings
// (ResolveScriptBindings) and the workflow bindings (ResolveWorkflowBindings), with the
// given nonce and ceremony expiry. It returns the hash alongside.
func PublicationEnvelope(tenantID string, vw *VersionedWorkflow, bindings []ScriptBinding, workflows []WorkflowBinding, nonce string, expiresAt time.Time) (operatorpayload.Envelope, string, error) {
	hash, err := CanonicalWorkflowHash(vw)
	if err != nil {
		return operatorpayload.Envelope{}, "", fmt.Errorf("canonical workflow hash: %w", err)
	}
	env, err := operatorpayload.WorkflowEnvelope(operatorpayload.WorkflowVersion{
		TenantID:         tenantID,
		Name:             vw.Name,
		Version:          vw.SemanticVersion.String(),
		ContentHash:      hash,
		ScriptBindings:   bindings,
		WorkflowBindings: workflows,
	}, nonce, expiresAt)
	if err != nil {
		return operatorpayload.Envelope{}, "", err
	}
	return env, hash, nil
}

// VerifyPublication re-verifies vw's stored Publication. It rebuilds the envelope from
// the stored nonce and expiry and the current canonical hash of vw in tenantID, then
// verifies the assertion under the signer account's registered credential. It runs at
// every evaluation, caches nothing, and applies no maximum age. It fails when the version
// has no Publication, was edited or moved to another tenant since it was signed, its
// stored script or workflow bindings differ from the ones signed, its stored workflow
// bindings do not name exactly the workflows the version calls (calledWorkflowNames: a
// calling version published before workflow bindings existed names none, so it does not
// verify until it is published again), the controller holds no record of
// the signer account, the signer's credential is no longer registered to it (or its type
// is no longer permitted), or an administrator revoked what the signer set up
// (PublicationRevoked). The signer's account being disabled or losing workflow:publish
// does not stop it.
func VerifyPublication(ctx context.Context, tenantID string, vw *VersionedWorkflow, accountLookup PublicationAccountLookup, revocationLookup PublicationRevocationLookup) error {
	if vw == nil || vw.Publication == nil {
		return fmt.Errorf("%w: version is not published", ErrPublicationInvalid)
	}
	if accountLookup == nil || revocationLookup == nil {
		return fmt.Errorf("%w: verifier is not wired", ErrPublicationInvalid)
	}
	if !workflowBindingsMatchCalls(vw, vw.Publication.WorkflowBindings) {
		return fmt.Errorf("%w: %w", ErrPublicationInvalid, ErrPublicationCallsNotBound)
	}
	env, err := publishedEnvelope(tenantID, vw)
	if err != nil {
		return err
	}
	return verifyPublicationSigner(ctx, env, vw.Publication, accountLookup, revocationLookup)
}

// publishedEnvelope rebuilds the envelope vw's Publication signed, from the stored nonce,
// expiry, script bindings and workflow bindings and the CURRENT canonical hash of vw in
// tenantID. It fails,
// wrapping ErrPublicationInvalid, when the version changed since it was published; a
// changed binding fails later, when the assertion does not verify over the envelope.
func publishedEnvelope(tenantID string, vw *VersionedWorkflow) (operatorpayload.Envelope, error) {
	p := vw.Publication
	env, hash, err := PublicationEnvelope(tenantID, vw, p.ScriptBindings, p.WorkflowBindings, p.Nonce, p.ExpiresAt)
	if err != nil {
		return operatorpayload.Envelope{}, fmt.Errorf("%w: %v", ErrPublicationInvalid, err)
	}
	if p.ContentHash != hash {
		return operatorpayload.Envelope{}, fmt.Errorf("%w: version changed since it was published", ErrPublicationInvalid)
	}
	return env, nil
}

// verifyPublicationSigner checks the signer side of p against env: no revocation of what
// the signer set up revokes p, the controller holds a record of the signer account, and
// the stored assertion verifies under its registered credential. Every failure wraps
// ErrPublicationInvalid.
func verifyPublicationSigner(ctx context.Context, env operatorpayload.Envelope, p *Publication, accountLookup PublicationAccountLookup, revocationLookup PublicationRevocationLookup) error {
	if p.SignerAccountID == "" {
		return fmt.Errorf("%w: no signer account", ErrPublicationInvalid)
	}
	revokedAt, found, err := revocationLookup(ctx, p.SignerAccountID)
	if err != nil {
		return fmt.Errorf("%w: signer revocation lookup failed: %w: %v", ErrPublicationInvalid, ErrPublicationCheckUnavailable, err)
	}
	if found && PublicationRevoked(p, revokedAt) {
		return fmt.Errorf("%w: %w", ErrPublicationInvalid, ErrPublicationRevoked)
	}
	signer, err := accountLookup(ctx, p.SignerAccountID)
	if err != nil {
		return fmt.Errorf("%w: signer lookup failed: %w: %v", ErrPublicationInvalid, ErrPublicationCheckUnavailable, err)
	}
	if signer == nil {
		return fmt.Errorf("%w: signer account is unavailable", ErrPublicationInvalid)
	}
	if err := signer.VerifyAssertion(env, p); err != nil {
		return fmt.Errorf("%w: %w", ErrPublicationInvalid, err)
	}
	return nil
}
