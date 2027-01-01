// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// stewardsUndecidedHeader names, on the response of a fleet selection, the stewards
	// that were left out because the selector could not decide them.
	stewardsUndecidedHeader = "X-Stewards-Undecided"
	// maxUndecidedStewardIDs is the most steward IDs the header lists.
	maxUndecidedStewardIDs = 50
	undecidedDNAUnreadable = "dna_unreadable"
)

// undecidedStewardsReport is the JSON value of stewardsUndecidedHeader.
type undecidedStewardsReport struct {
	Count      int      `json:"count"`
	Reason     string   `json:"reason"`
	StewardIDs []string `json:"steward_ids"`
}

// searchFleet is the fleet search of a read: it returns the stewards the filter matches
// and reports on w the ones that could not be decided (reportUndecided). Call it before
// anything of the response is written. A request reports once: a caller that selects in
// more than one search passes their union to reportUndecided.
func (s *Server) searchFleet(w http.ResponseWriter, r *http.Request, filter fleet.Filter, route string) ([]fleet.StewardResult, error) {
	selection, err := s.fleetQuery.Resolve(r.Context(), filter)
	if err != nil {
		return nil, err
	}
	s.reportUndecided(w, r, selection.Undecided, route)
	return selection.Stewards, nil
}

// searchFleetForAction is searchFleet for a route that acts on the stewards. An action
// never targets a steward that is not fleet.Reachable, so the report does not name one.
// The returned stewards are not narrowed: the caller applies fleet.OnlyReachable.
func (s *Server) searchFleetForAction(w http.ResponseWriter, r *http.Request, filter fleet.Filter, route string) ([]fleet.StewardResult, error) {
	selection, err := s.fleetQuery.Resolve(r.Context(), filter)
	if err != nil {
		return nil, err
	}
	s.reportUndecided(w, r, fleet.OnlyReachable(selection.Undecided), route)
	return selection.Stewards, nil
}

// reportUndecided sets stewardsUndecidedHeader for the undecided stewards the caller may
// read, and logs one warning. It does nothing when there are none.
func (s *Server) reportUndecided(w http.ResponseWriter, r *http.Request, undecided []fleet.StewardResult, route string) {
	if len(undecided) == 0 {
		return
	}
	readable, _ := splitReadableResults(s.tenantReadScope(r, route), undecided)
	if len(readable) == 0 {
		return
	}
	ids := make([]string, len(readable))
	for i, st := range readable {
		ids[i] = st.ID
	}
	value, err := encodeUndecidedStewards(ids)
	if err != nil {
		s.logger.Error("Could not encode the stewards left out of a fleet selection",
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	w.Header().Set(stewardsUndecidedHeader, value)
	s.logger.Warn("Stewards left out of a fleet selection: their stored DNA cannot be read",
		"route", logging.SanitizeLogValue(route),
		"count", len(ids))
}

// encodeUndecidedStewards returns the header value for ids: JSON in printable ASCII, with
// the count of all of them and at most maxUndecidedStewardIDs IDs in sorted order. Every
// other character is written as a JSON escape, so no ID can split the header.
func encodeUndecidedStewards(ids []string) (string, error) {
	sorted := slices.Sorted(slices.Values(ids))
	raw, err := json.Marshal(undecidedStewardsReport{
		Count:      len(sorted),
		Reason:     undecidedDNAUnreadable,
		StewardIDs: sorted[:min(len(sorted), maxUndecidedStewardIDs)],
	})
	if err != nil {
		return "", err
	}
	// json.Marshal has escaped the control characters below 0x20. DEL and everything
	// above ASCII can only be inside a string, where a \u escape means the same.
	var b strings.Builder
	for _, c := range string(raw) {
		switch {
		case c < 0x7f:
			b.WriteRune(c)
		case c > 0xffff:
			high, low := utf16.EncodeRune(c)
			fmt.Fprintf(&b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&b, `\u%04x`, c)
		}
	}
	return b.String(), nil
}
