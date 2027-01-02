// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package operatorpayload

import (
	"fmt"
	"strings"
	"time"
)

// TableOpeningShell is the Envelope.Shell value for a person's decision to let one
// query set read one osquery table that the table review found risky. The shell is part
// of the signed bytes, so this signature can never authorize a script, a steward action,
// a terminal, a run or a publication, nor the reverse. It must never join the script
// shell allow-list.
const TableOpeningShell = "osquery-table-opening"

// TableOpeningCeremonyTTL bounds the signing ceremony only: the time from the challenge
// to the accepted assertion. As for a published workflow version, it does not bound the
// stored signature: whoever verifies a stored opening must not compare ExpiresAt with
// the current time.
const TableOpeningCeremonyTTL = ActionEnvelopeMaxTTL

// MaxTableOpeningRosterBytes bounds the signed roster that goes with the openings of a live
// query. A steward refuses a longer one, so a controller sends none.
const MaxTableOpeningRosterBytes = 1 << 20

// tableOpeningContentVersion is the versioned prefix field ("v") of the content.
const tableOpeningContentVersion = 1

// TableOpening names what a person opens: one table, for one query set of one tenant.
type TableOpening struct {
	TenantID   string
	QuerySetID string
	Table      string
}

// tableOpeningContent fixes the key order of the canonical JSON.
type tableOpeningContent struct {
	V          int    `json:"v"`
	TenantID   string `json:"tenant_id"`
	QuerySetID string `json:"query_set_id"`
	Table      string `json:"table"`
}

// TableOpeningEnvelope returns the Envelope a person signs for o. Its only target is the
// tenant that owns the query set. It rejects an empty field and a field with a control
// character, and a table name that is not in lower case, so one table has one spelling.
func TableOpeningEnvelope(o TableOpening, nonce string, expiresAt time.Time) (Envelope, error) {
	for _, f := range []struct{ name, value string }{
		{"tenant ID", o.TenantID},
		{"query set ID", o.QuerySetID},
		{"table", o.Table},
	} {
		if f.value == "" {
			return Envelope{}, fmt.Errorf("%w: table opening %s is empty", ErrInvalidEnvelope, f.name)
		}
		if err := rejectControlChars("table opening "+f.name, f.value); err != nil {
			return Envelope{}, err
		}
	}
	if o.Table != strings.ToLower(o.Table) {
		return Envelope{}, fmt.Errorf("%w: table opening table is not in lower case", ErrInvalidEnvelope)
	}
	content, err := encodeCanonicalJSON("table opening", tableOpeningContent{
		V: tableOpeningContentVersion, TenantID: o.TenantID, QuerySetID: o.QuerySetID, Table: o.Table,
	})
	if err != nil {
		return Envelope{}, err
	}
	e := Envelope{
		Content:   content,
		Shell:     TableOpeningShell,
		Targets:   []string{o.TenantID},
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}
	if _, err := CanonicalBytes(e); err != nil {
		return Envelope{}, err
	}
	return e, nil
}
