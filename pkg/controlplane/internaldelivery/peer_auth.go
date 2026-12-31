// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package internaldelivery

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
)

// StewardCertOrganization is the Subject Organization stamped into every
// steward client certificate at registration
// (features/controller/api/handlers_registration.go). Steward leaves are
// signed by the same controller CA the internal delivery listener trusts, so
// the delivery service must reject them on identity, not on trust anchor.
const StewardCertOrganization = "CFGMS Stewards"

// NodeIDSource returns the IDs of the controller nodes that may forward to this node,
// this node's own ID included: a race between the routing table and a disconnect can make
// a node forward to itself. It ends with ctx. With an error, the IDs are those that are
// known without the cluster membership.
type NodeIDSource func(ctx context.Context) ([]string, error)

// PeerAuthorizer authorizes inbound internal-delivery RPCs by the verified
// mTLS peer certificate. The client CA pool of the delivery listener is wider
// than "cluster peer nodes": it holds the controller CA, which also signs every
// steward client certificate and every mTLS admin certificate, and the HA peer
// CA. A TLS handshake proves "holds a certificate of the controller CA", and
// this check says which of them is a controller node.
//
// There are two steps:
//   - Authorize, for every RPC: the CommonName is the ID of a cluster node, as
//     pkg/ha's Raft transport requires on its own listener (verifyPeerCN), and
//     the certificate is not that of a steward or of an operator.
//   - authorizeNode, for RunLiveQuery: Authorize, the certificate carries the
//     cluster node marker (cert.SetClusterNodeMarker), and the signing CA of the
//     cluster issued it (WithNodeCA). The operator-origin marker of a forwarded
//     command is restored for such a caller only.
//
// A refusal is codes.PermissionDenied. A nil authorizer, a nil node-ID source
// and an empty cluster membership refuse every call.
type PeerAuthorizer struct {
	clusterNodeIDs NodeIDSource
	isNodeCA       func(issuer *x509.Certificate) bool
	logger         logging.Logger
	denied         *LogPause
}

// NewPeerAuthorizer constructs a PeerAuthorizer. clusterNodeIDs is evaluated on
// every call rather than snapshotted, so nodes joining or leaving the cluster
// take effect without restarting the delivery listener.
func NewPeerAuthorizer(clusterNodeIDs NodeIDSource, logger logging.Logger) *PeerAuthorizer {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &PeerAuthorizer{clusterNodeIDs: clusterNodeIDs, logger: logger, denied: NewLogPause(nil)}
}

// WithNodeCA sets what reports whether a certificate is that of the CA that signs the
// certificates of the nodes (cert.Manager.IsSigningCA). Without it authorizeNode
// refuses every caller.
func (a *PeerAuthorizer) WithNodeCA(isNodeCA func(issuer *x509.Certificate) bool) *PeerAuthorizer {
	a.isNodeCA = isNodeCA
	return a
}

// UnaryInterceptor is the grpc.UnaryServerInterceptor that gates every internal
// delivery RPC on Authorize. Register it with
// grpc.UnaryInterceptor(authorizer.UnaryInterceptor) when constructing the
// delivery gRPC server.
func (a *PeerAuthorizer) UnaryInterceptor(ctx context.Context, req interface{}, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	if err := a.Authorize(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

// peerNode is the caller of an RPC that passed Authorize.
type peerNode struct {
	// id is the cluster node ID in its verified certificate.
	id string
	// marked is true when that certificate carries the cluster node marker and the
	// signing CA of the cluster issued it.
	marked bool
}

// Authorize reports whether ctx carries a verified mTLS peer identity belonging
// to a known cluster node. The returned error is always a
// codes.PermissionDenied status with a caller-safe message; the specific reason
// is logged, never returned, so the answer says nothing about the cluster
// membership or the contents of the certificate.
func (a *PeerAuthorizer) Authorize(ctx context.Context) error {
	_, err := a.identify(ctx)
	return err
}

// authorizeNode is Authorize for an RPC that also needs a marked certificate.
func (a *PeerAuthorizer) authorizeNode(ctx context.Context) (peerNode, error) {
	caller, err := a.identify(ctx)
	if err != nil {
		return peerNode{}, err
	}
	if !caller.marked {
		return peerNode{}, a.deny("peer certificate has no cluster node marker of the signing CA", caller.id)
	}
	return caller, nil
}

// identify is Authorize, and returns who the caller is. It reads the cluster
// membership once.
func (a *PeerAuthorizer) identify(ctx context.Context) (peerNode, error) {
	if a == nil {
		return peerNode{}, status.Error(codes.PermissionDenied, "caller is not an authorized cluster peer node")
	}

	chain, reason := verifiedPeerChain(ctx)
	if chain == nil {
		return peerNode{}, a.deny(reason, "")
	}
	leaf := chain[0]
	cn := leaf.Subject.CommonName
	if reason := otherIdentity(leaf); reason != "" {
		return peerNode{}, a.deny(reason, cn)
	}
	if a.clusterNodeIDs == nil {
		return peerNode{}, a.deny("no cluster membership source configured", cn)
	}
	nodeIDs, err := a.clusterNodeIDs(ctx)
	if !slices.Contains(nodeIDs, cn) {
		if err != nil {
			return peerNode{}, a.deny("the cluster membership could not be read", cn)
		}
		return peerNode{}, a.deny("peer certificate CommonName is not a known cluster node ID", cn)
	}
	return peerNode{id: cn, marked: cert.HasClusterNodeMarker(leaf) && a.issuedByNodeCA(chain)}, nil
}

// operatorExtensions are those of a certificate of an operator.
var operatorExtensions = []struct {
	oid    asn1.ObjectIdentifier
	reason string
}{
	{cert.AdminMarkerOID, "admin certificate presented to the internal delivery endpoint"},
	{cert.RootScopeMarkerOID, "root-scope certificate presented to the internal delivery endpoint"},
	{cert.PayloadSigningMarkerOID, "payload-signing certificate presented to the internal delivery endpoint"},
	{cert.AccountBindingOID, "certificate of an account presented to the internal delivery endpoint"},
}

// otherIdentity returns why leaf is not the certificate of a controller node, whatever
// the name in it is, or "". The controller CA signs all of these certificates. An
// operator certificate is known by its extension, a steward certificate by its
// Organization.
func otherIdentity(leaf *x509.Certificate) string {
	for _, operator := range operatorExtensions {
		if slices.ContainsFunc(leaf.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(operator.oid) }) {
			return operator.reason
		}
	}
	if slices.Contains(leaf.Subject.Organization, StewardCertOrganization) {
		return "steward certificate presented to the internal delivery endpoint"
	}
	if leaf.Subject.CommonName == "" {
		return "peer certificate has no CommonName"
	}
	return ""
}

// issuedByNodeCA reports whether the direct issuer in the verified chain is the CA that
// signs the certificates of the nodes.
func (a *PeerAuthorizer) issuedByNodeCA(chain []*x509.Certificate) bool {
	return a.isNodeCA != nil && len(chain) > 1 && a.isNodeCA(chain[1])
}

// deny logs the concrete reason (sanitized), once a minute for each reason and name, and
// returns the single opaque PermissionDenied status every rejection shares.
func (a *PeerAuthorizer) deny(reason, commonName string) error {
	if a.denied.First(reason + "\n" + commonName) {
		a.logger.Warn("internaldelivery: rejected unauthorized delivery RPC; more of them in the next minute are not logged",
			"reason", logging.SanitizeLogValue(reason),
			"peer_common_name", logging.SanitizeLogValue(commonName))
	}
	return status.Error(codes.PermissionDenied, "caller is not an authorized cluster peer node")
}

// verifiedPeerChain returns the chain the TLS stack itself verified, the leaf
// first. VerifiedChains — not PeerCertificates — is deliberate: it is only
// populated when the handshake verified the presented chain against the
// listener's ClientCAs, so an unverified or absent chain can never reach the
// identity checks above.
func verifiedPeerChain(ctx context.Context) ([]*x509.Certificate, string) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return nil, "no peer information on the RPC context"
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, "connection is not mTLS"
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, "no verified client certificate chain"
	}
	return tlsInfo.State.VerifiedChains[0], ""
}
