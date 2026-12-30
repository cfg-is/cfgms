// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// DefaultQuerySetID is the shipped query set of a role that names none. Stores
// keep it in the role, so a stored or returned role never has an empty set.
const DefaultQuerySetID = "minimal-technician"

// IDs of the other shipped query sets, which are defined in
// features/controller/osquery.
const (
	AgentDefaultQuerySetID = "agent-default"
	AllQuerySetID          = "all"
)

// QuerySetNameRule says in words what ValidQuerySetName checks.
const QuerySetNameRule = "a query set name holds only ASCII letters, digits, space, '-', '_' and '.', and starts with a letter or a digit"

var querySetNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)

// ValidQuerySetName reports whether name keeps QuerySetNameRule. Letters of
// other scripts can look like ASCII ones, so they are refused.
func ValidQuerySetName(name string) bool { return querySetNamePattern.MatchString(name) }

// ShippedQuerySetLike returns the ID of the shipped set that word names or
// imitates: letter case is ignored, and any run of spaces, '_', '.' and '-' is
// the same as one '-'. A custom set has neither such an ID nor such a name.
func ShippedQuerySetLike(word string) (string, bool) {
	parts := strings.FieldsFunc(strings.ToLower(word), func(r rune) bool { return strings.ContainsRune(" ._-", r) })
	plain := strings.Join(parts, "-")
	for _, id := range []string{DefaultQuerySetID, AgentDefaultQuerySetID, AllQuerySetID} {
		if plain == id {
			return id, true
		}
	}
	return "", false
}

var (
	// ErrQuerySetNotFound says that no query set has the ID.
	ErrQuerySetNotFound = errors.New("query set not found")
	// ErrQuerySetVersionConflict says that the stored set does not have the
	// version before the one to be written.
	ErrQuerySetVersionConflict = errors.New("query set was changed by someone else")
	// ErrQuerySetNameTaken says that another set of the tenant has the name,
	// ignoring letter case.
	ErrQuerySetNameTaken = errors.New("query set name is taken in the tenant")
	// ErrRoleQuerySetChanged says that the role does not hold the query set the
	// change was made from; nothing was written.
	ErrRoleQuerySetChanged = errors.New("query set of the role was changed by someone else")
)

// QuerySet names the fact kinds and osquery tables a caller may ask for, and
// whether it allows raw queries (AllowRaw), for a person and an agent account
// alike. Only custom sets are stored; the shipped sets are defined in code.
type QuerySet struct {
	ID          string
	TenantID    string
	Name        string
	Description string
	FactKinds   []string
	Tables      []string
	AllowRaw    bool
	// Openings lets the set read risky tables. A table of the review's risky group is
	// usable only when it is in Tables and has an opening here.
	Openings []QuerySetOpening
	// Version is 1 for a new set and rises by one with each change.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// QuerySetOpening is the signed decision of a person to let a set read one risky osquery
// table. The person signs operatorpayload.TableOpeningEnvelope with a passkey; the other
// fields are the parts of that signature. The steward verifies it before a query reads
// the table.
type QuerySetOpening struct {
	Table string `json:"table"`
	// OpenedBy is the account ID of the person.
	OpenedBy string    `json:"opened_by"`
	OpenedAt time.Time `json:"opened_at"`
	Nonce    string    `json:"nonce"`
	// ExpiresAt is the end of the signing ceremony, not of the opening.
	ExpiresAt         time.Time `json:"expires_at"`
	CredentialID      []byte    `json:"credential_id"`
	AuthenticatorData []byte    `json:"authenticator_data"`
	ClientDataJSON    []byte    `json:"client_data_json"`
	Signature         []byte    `json:"signature"`
}

// Opening returns the opening of the table, or nil.
func (s *QuerySet) Opening(table string) *QuerySetOpening {
	for i := range s.Openings {
		if s.Openings[i].Table == table {
			return &s.Openings[i]
		}
	}
	return nil
}
