// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// MaxQuerySetsPerTenant bounds the custom query sets of one tenant.
const MaxQuerySetsPerTenant = 200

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
	// ErrQuerySetLimit says that the tenant holds MaxQuerySetsPerTenant sets, so
	// none can be created.
	ErrQuerySetLimit = errors.New("tenant holds the most query sets it may")
	// ErrRoleQuerySetChanged says that the role does not hold the query set the
	// change was made from; nothing was written.
	ErrRoleQuerySetChanged = errors.New("query set of the role was changed by someone else")
	// ErrSubjectQuerySetChanged is ErrRoleQuerySetChanged for the own query set
	// of a subject.
	ErrSubjectQuerySetChanged = errors.New("query set of the subject was changed by someone else")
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

// QuerySetWriteRefusal is why a store wrote nothing for set: for a create
// (Version 1) with an unused ID it is ErrQuerySetLimit, and otherwise
// ErrQuerySetVersionConflict.
func QuerySetWriteRefusal(ctx context.Context, store RBACStore, set *QuerySet) error {
	if set.Version > 1 {
		return ErrQuerySetVersionConflict
	}
	switch _, err := store.GetQuerySet(ctx, set.ID); {
	case err == nil:
		return ErrQuerySetVersionConflict
	case errors.Is(err, ErrQuerySetNotFound):
		return ErrQuerySetLimit
	default:
		return err
	}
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

// storedOpenings is the form of the openings column of a stored query set.
type storedOpenings struct {
	// SetVersion is the version of the set that the openings were written with.
	SetVersion int64             `json:"set_version"`
	Openings   []QuerySetOpening `json:"openings"`
}

// noStoredOpenings is the default of the openings column.
const noStoredOpenings = "[]"

// EncodeQuerySetOpenings returns the value of the openings column for set. It holds the
// version of the set: a controller of an earlier version does not know the column, so its
// update raises the version of the row and leaves the column as it was.
func EncodeQuerySetOpenings(set *QuerySet) ([]byte, error) {
	if len(set.Openings) == 0 {
		return []byte(noStoredOpenings), nil
	}
	data, err := json.Marshal(storedOpenings{SetVersion: set.Version, Openings: set.Openings})
	if err != nil {
		return nil, fmt.Errorf("failed to serialize openings: %w", err)
	}
	return data, nil
}

// DecodeQuerySetOpenings reads the openings column of a set with the version. Openings that
// were written with another version of the set do not count: the set was changed by a
// controller that did not decide about them. Any other value that EncodeQuerySetOpenings
// does not write is an error.
func DecodeQuerySetOpenings(data []byte, version int64) ([]QuerySetOpening, error) {
	if string(data) == noStoredOpenings {
		return nil, nil
	}
	var stored storedOpenings
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to deserialize openings: %w", err)
	}
	if stored.SetVersion < 1 || len(stored.Openings) == 0 {
		return nil, errors.New("failed to deserialize openings: no version of the set or no opening")
	}
	if stored.SetVersion != version {
		return nil, nil
	}
	return stored.Openings, nil
}
