// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// This file is how the opening of a risky table gets from a query set to a steward. The
// controller decides which openings count. It does not verify their signature for a query:
// the steward does, and it trusts only the signature and the signed roster.

// maxPeerOpeningBytes bounds one opening in the request of another node. The longest part
// of it is the client data of the browser, which is below 1 KiB.
const maxPeerOpeningBytes = 16 << 10

// ErrTableNotOpened means the query reads a risky table and no opening for it was given.
// Nothing was sent.
var ErrTableNotOpened = errors.New("osquery: risky table without an opening")

// GrantedOpening is the opening of one risky table and the query set that it is for.
type GrantedOpening struct {
	QuerySetID string
	// TenantID is the tenant that owns the set.
	TenantID string
	business.QuerySetOpening
}

// openingsOf returns the openings of a set with the set.
func openingsOf(set *business.QuerySet) []GrantedOpening {
	var granted []GrantedOpening
	for _, opening := range set.Openings {
		granted = append(granted, GrantedOpening{set.ID, set.TenantID, opening})
	}
	return granted
}

// oneForEachTable returns the openings sorted, with one for each table: that of the set
// with the lowest ID.
func oneForEachTable(openings []GrantedOpening) []GrantedOpening {
	slices.SortFunc(openings, func(a, b GrantedOpening) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), cmp.Compare(a.QuerySetID, b.QuerySetID))
	})
	return slices.CompactFunc(openings, func(a, b GrantedOpening) bool { return a.Table == b.Table })
}

// Openings is what shows a steward that a person opened the risky tables of a query. A
// nil Openings shows none.
type Openings struct {
	Tables []*transportpb.OsqueryTableOpening
	// Signers has the person and the passkey of each opening in Tables, in the same order.
	// The controller builds the roster from them. They are sent to nobody, and the openings
	// in the request of another node have none.
	Signers []OpeningSigner
	// SignerManifest is the signed roster with the credentials of these openings.
	SignerManifest string
}

// OpeningSigner is who signed an opening, and with which passkey.
type OpeningSigner struct {
	AccountID    string
	CredentialID []byte
}

// newOpenings returns the wire form of the openings of exactly the given tables, without
// a roster. A table without an opening gets none. It returns nil when there is no opening.
func newOpenings(granted []GrantedOpening, tables []string) *Openings {
	openings := &Openings{}
	for _, o := range granted {
		if !slices.Contains(tables, o.Table) {
			continue
		}
		openings.Tables = append(openings.Tables, &transportpb.OsqueryTableOpening{
			Table: o.Table, QuerySetId: o.QuerySetID, TenantId: o.TenantID, Nonce: o.Nonce,
			ExpiresAt: o.ExpiresAt.UTC().Format(time.RFC3339), CredentialId: o.CredentialID,
			AuthenticatorData: o.AuthenticatorData, ClientDataJson: o.ClientDataJSON, Signature: o.Signature,
		})
		openings.Signers = append(openings.Signers, OpeningSigner{AccountID: o.OpenedBy, CredentialID: o.CredentialID})
	}
	if len(openings.Tables) == 0 {
		return nil
	}
	return openings
}

// WithManifest returns the openings with the signed roster.
func (o *Openings) WithManifest(manifest string) *Openings {
	return &Openings{Tables: o.Tables, Signers: o.Signers, SignerManifest: manifest}
}

// tables returns the names of the opened tables.
func (o *Openings) tables() []string {
	if o == nil {
		return nil
	}
	return openedNames(o.Tables)
}

func openedNames(openings []*transportpb.OsqueryTableOpening) []string {
	var names []string
	for _, opening := range openings {
		names = append(names, opening.GetTable())
	}
	return names
}

// checkOpened returns ErrTableNotOpened when openings lacks a risky table of q.
func checkOpened(q *osquerymodule.CheckedQuery, openings *Openings) error {
	opened := openings.tables()
	for _, table := range q.RiskyTables() {
		if !slices.Contains(opened, table) {
			return fmt.Errorf("%w: %s", ErrTableNotOpened, table)
		}
	}
	return nil
}

// addTo puts the openings and their roster into req.
func (o *Openings) addTo(req *transportpb.OsqueryQueryRequest) {
	if o != nil {
		req.Openings, req.SignerManifest = o.Tables, o.SignerManifest
	}
}

// peerOpenings returns the openings in the request of another node, or a refusal when they
// are more or longer than a query needs.
func peerOpenings(req *deliverypb.RunLiveQueryRequest) (*Openings, error) {
	openings := req.GetOpenings()
	if len(openings) == 0 {
		return nil, nil
	}
	if len(openings) > osquerymodule.MaxTableOpenings {
		return nil, fmt.Errorf("%w: a query can have at most %d table openings", osquerymodule.ErrQueryRefused, osquerymodule.MaxTableOpenings)
	}
	for _, opening := range openings {
		if proto.Size(opening) > maxPeerOpeningBytes {
			return nil, fmt.Errorf("%w: a table opening is longer than %d bytes", osquerymodule.ErrQueryRefused, maxPeerOpeningBytes)
		}
	}
	if len(req.GetSignerManifest()) > operatorpayload.MaxTableOpeningRosterBytes {
		return nil, fmt.Errorf("%w: the signed roster is longer than %d bytes", osquerymodule.ErrQueryRefused, operatorpayload.MaxTableOpeningRosterBytes)
	}
	return &Openings{Tables: openings, SignerManifest: req.GetSignerManifest()}, nil
}
