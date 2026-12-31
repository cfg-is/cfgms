// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cert

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
)

// ClusterNodeMarkerOID is the CFGMS-private OID that marks the client certificate a
// controller node makes for its own calls to the internal delivery service of the
// other nodes. It is a sibling of AdminMarkerOID (.1.1), RootScopeMarkerOID (.1.2),
// PayloadSigningMarkerOID (.1.3) and AccountBindingOID (.1.4); see AdminMarkerOID's
// NOTE on the placeholder PEN.
var ClusterNodeMarkerOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 5}

// SetClusterNodeMarker stamps template with the cluster node extension
// (OID 1.3.6.1.4.1.99999.1.5).
//
// Only a node that makes a certificate for itself sets it. It is never set on a
// certificate that is signed for a request (CSR) or for a public key of a caller.
// TestSetClusterNodeMarker_Architecture holds the list of its callers:
//   - features/controller/server/server.go
func SetClusterNodeMarker(template *x509.Certificate) {
	// ASN.1 DER encoding of boolean TRUE: 0x01 (BOOLEAN) 0x01 (length) 0xFF (TRUE)
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:       ClusterNodeMarkerOID,
		Critical: false,
		Value:    []byte{0x01, 0x01, 0xff},
	})
}

// HasClusterNodeMarker reports whether cert carries the cluster node extension. The
// caller verifies the chain, and compares the CommonName with the nodes of the
// cluster: the marker does not say which node it is.
func HasClusterNodeMarker(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(ClusterNodeMarkerOID) {
			return true
		}
	}
	return false
}
