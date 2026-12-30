// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

// The host:software fragment carries the programs installed for the whole
// machine. Store apps and programs installed for one user are not included.
// The steward builds it with SoftwareInventory.State and the controller reads it
// with DecodeSoftwareInventory; the shape is defined here and nowhere else.
//
// The list is a real list, not a string, so FlattenFragments leaves it out of the
// flat attributes and out of selectors. The observation time is in the fragment
// envelope, so the hash changes only when the software changes.
const (
	SoftwareFragmentKind = "host:software"

	// MaxSoftwareEntries, MaxSoftwareCanonicalBytes and MaxSoftwareValueBytes
	// bound the number of programs, the fragment's canonical bytes and one value.
	MaxSoftwareEntries        = 5000
	MaxSoftwareCanonicalBytes = 512 * 1024
	MaxSoftwareValueBytes     = 512
)

const (
	softwareKeyPrograms  = "programs"
	softwareKeyTotal     = "total"
	softwareKeyComplete  = "complete"
	softwareKeyName      = "name"
	softwareKeyVersion   = "version"
	softwareKeyPublisher = "publisher"
)

// SoftwareProgram is one installed program. Version and Publisher may be empty.
type SoftwareProgram struct {
	Name      string
	Version   string
	Publisher string
}

// SoftwareInventory is the content of a host:software fragment.
type SoftwareInventory struct {
	Programs []SoftwareProgram
	// Total is the number of programs found. It is larger than len(Programs)
	// when a bound cut the list.
	Total int
	// Complete is false when the list was cut.
	Complete bool
}

// State returns the fragment state to canonicalize.
func (inv SoftwareInventory) State() MapState {
	programs := make([]map[string]interface{}, len(inv.Programs))
	for i, p := range inv.Programs {
		programs[i] = map[string]interface{}{
			softwareKeyName:      p.Name,
			softwareKeyVersion:   p.Version,
			softwareKeyPublisher: p.Publisher,
		}
	}
	return MapState{
		softwareKeyPrograms: programs,
		softwareKeyTotal:    inv.Total,
		softwareKeyComplete: inv.Complete,
	}
}

// DecodeSoftwareInventory reads the canonical bytes of a host:software fragment.
// The bytes come from a steward, which may be compromised: wrong types, unknown
// keys and content over the bounds are errors, and no error quotes the bytes.
func DecodeSoftwareInventory(canonical []byte) (SoftwareInventory, error) {
	var inv SoftwareInventory
	if len(canonical) > MaxSoftwareCanonicalBytes {
		return inv, fmt.Errorf("software inventory: %d bytes exceeds maximum %d",
			len(canonical), MaxSoftwareCanonicalBytes)
	}
	fields, err := DecodeCanonicalFragment(canonical)
	if err != nil {
		// The cause quotes keys of the bytes at full length, so it is not wrapped.
		return inv, fmt.Errorf("software inventory: malformed canonical bytes")
	}
	programs, err := decodeSoftwarePrograms(fields[softwareKeyPrograms])
	if err != nil {
		return inv, fmt.Errorf("software inventory: %w", err)
	}
	total, totalOK := fields[softwareKeyTotal].(int64)
	complete, completeOK := fields[softwareKeyComplete].(bool)
	if !totalOK || !completeOK {
		return inv, fmt.Errorf("software inventory: total or complete is missing or has the wrong type")
	}
	// programs, total and complete are present, so any further key is unknown.
	if len(fields) != 3 {
		return inv, fmt.Errorf("software inventory: unknown top-level key")
	}
	if total < int64(len(programs)) || (complete && total != int64(len(programs))) {
		return inv, fmt.Errorf("software inventory: total %d does not match %d programs", total, len(programs))
	}
	return SoftwareInventory{Programs: programs, Total: int(total), Complete: complete}, nil
}

func decodeSoftwarePrograms(v interface{}) ([]SoftwareProgram, error) {
	list, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("programs is missing or is not a list")
	}
	if len(list) > MaxSoftwareEntries {
		return nil, fmt.Errorf("%d programs exceeds maximum %d", len(list), MaxSoftwareEntries)
	}
	programs := make([]SoftwareProgram, 0, len(list))
	for i, item := range list {
		p, err := decodeSoftwareProgram(item)
		if err != nil {
			return nil, fmt.Errorf("program %d: %w", i, err)
		}
		programs = append(programs, p)
	}
	return programs, nil
}

func decodeSoftwareProgram(v interface{}) (SoftwareProgram, error) {
	var p SoftwareProgram
	entry, ok := v.(map[string]interface{})
	if !ok {
		return p, fmt.Errorf("entry is not a map")
	}
	for key, dst := range map[string]*string{
		softwareKeyName:      &p.Name,
		softwareKeyVersion:   &p.Version,
		softwareKeyPublisher: &p.Publisher,
	} {
		s, ok := entry[key].(string)
		if !ok || !validSoftwareValue(s) {
			return SoftwareProgram{}, fmt.Errorf("%s is missing or invalid", key)
		}
		*dst = s
	}
	// The three known keys are present, so any further key is unknown.
	if len(entry) != 3 {
		return SoftwareProgram{}, fmt.Errorf("unknown key")
	}
	if p.Name == "" {
		return SoftwareProgram{}, fmt.Errorf("name is empty")
	}
	return p, nil
}

// validSoftwareValue reports whether s is within the value bound, valid UTF-8
// and free of control characters.
func validSoftwareValue(s string) bool {
	if len(s) > MaxSoftwareValueBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
