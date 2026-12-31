// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"encoding/binary"
	"strings"
	"testing"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeSoftware(t *testing.T, state MapState) []byte {
	t.Helper()
	b, err := CanonicalizeFragment(SoftwareFragmentKind, "gatherer", state)
	require.NoError(t, err)
	return b
}

func TestSoftwareInventory_RoundTrip(t *testing.T) {
	for name, inv := range map[string]SoftwareInventory{
		"two programs": {Programs: []SoftwareProgram{
			{Name: "Agent", Version: "1.2", Publisher: "acme-corp"},
			{Name: "Éditeur"},
		}, Total: 2, Complete: true},
		"no programs": {Programs: []SoftwareProgram{}, Total: 0, Complete: true},
		"cut list":    {Programs: []SoftwareProgram{{Name: "A"}}, Total: 9, Complete: false},
	} {
		t.Run(name, func(t *testing.T) {
			b := encodeSoftware(t, inv.State())
			got, err := DecodeSoftwareInventory(b)
			require.NoError(t, err)
			assert.Equal(t, inv, got)
			assert.Empty(t, FlattenFragments([]*commonpb.Fragment{
				{FragmentId: SoftwareFragmentKind, CanonicalBytes: b},
			}), "the list stays out of the flat attributes")
		})
	}
}

func TestDecodeSoftwareInventory_RefusesHostileFragment(t *testing.T) {
	entry := func(name interface{}) map[string]interface{} {
		return map[string]interface{}{"name": name, "version": "", "publisher": ""}
	}
	state := func(programs, total, complete interface{}) MapState {
		return MapState{"programs": programs, "total": total, "complete": complete}
	}
	one := func(e interface{}) MapState { return state([]interface{}{e}, 1, true) }
	tooMany := make([]interface{}, MaxSoftwareEntries+1)
	for i := range tooMany {
		tooMany[i] = entry("a")
	}

	for name, s := range map[string]MapState{
		"programs is text":       state("a; b", 1, true),
		"programs missing":       {"total": 0, "complete": true},
		"entry is text":          one("a"),
		"name is a number":       one(entry(7)),
		"name is empty":          one(entry("")),
		"version missing":        one(map[string]interface{}{"name": "a", "publisher": ""}),
		"value too long":         one(entry(strings.Repeat("a", MaxSoftwareValueBytes+1))),
		"control character":      one(entry("a\nb")),
		"invalid UTF-8":          one(entry("a\xff")),
		"too many programs":      state(tooMany, len(tooMany), true),
		"total is text":          state([]interface{}{}, "0", true),
		"total below the list":   state([]interface{}{entry("a")}, 0, false),
		"complete but total off": state([]interface{}{}, 3, true),
		"complete is text":       state([]interface{}{}, 0, "true"),
		"too many bytes": one(map[string]interface{}{
			"name": "a", "version": "", "publisher": "",
			"extra": strings.Repeat("a", MaxSoftwareCanonicalBytes),
		}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeSoftwareInventory(encodeSoftware(t, s))
			assert.Error(t, err)
		})
	}

	long := strings.Repeat("k", 4096)
	// A canonical map whose only entry has a long key and an unknown value tag.
	malformed := binary.BigEndian.AppendUint32(nil, 1)
	malformed = binary.BigEndian.AppendUint32(malformed, uint32(len(long)))
	malformed = append(append(malformed, long...), '?')
	topLevel := state([]interface{}{}, 0, true)
	topLevel[long] = long
	unknownInEntry := entry("a")
	unknownInEntry[long] = long

	for name, b := range map[string][]byte{
		"unknown top-level key":      encodeSoftware(t, topLevel),
		"unknown key of an entry":    encodeSoftware(t, one(unknownInEntry)),
		"malformed under a long key": malformed,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeSoftwareInventory(b)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), long[:65])
			assert.Less(t, len(err.Error()), 200)
		})
	}

	for name, b := range map[string][]byte{"empty": nil, "garbage": []byte("garbage")} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeSoftwareInventory(b)
			assert.Error(t, err)
		})
	}
}
