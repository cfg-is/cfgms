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

func encodeFirewall(t *testing.T, state MapState) []byte {
	t.Helper()
	b, err := CanonicalizeFragment(FirewallFragmentKind, "gatherer", state)
	require.NoError(t, err)
	return b
}

func TestFirewallProfiles_RoundTrip(t *testing.T) {
	for name, profiles := range map[string]FirewallProfiles{
		"mixed":   NewFirewallProfiles(FirewallOn, FirewallOff, FirewallUnknown),
		"unknown": NewFirewallProfiles(FirewallUnknown, FirewallUnknown, FirewallUnknown),
	} {
		t.Run(name, func(t *testing.T) {
			b := encodeFirewall(t, profiles.State())
			got, err := DecodeFirewallProfiles(b)
			require.NoError(t, err)
			assert.Equal(t, profiles, got)
			assert.Empty(t, FlattenFragments([]*commonpb.Fragment{
				{FragmentId: FirewallFragmentKind, CanonicalBytes: b},
			}), "the list stays out of the flat attributes")
		})
	}
}

func TestNewFirewallProfiles_OrderAndNames(t *testing.T) {
	assert.Equal(t, FirewallProfiles{
		{Name: "domain", State: "on"},
		{Name: "private", State: "off"},
		{Name: "public", State: "unknown"},
	}, NewFirewallProfiles(FirewallOn, FirewallOff, FirewallUnknown))
}

func TestDecodeFirewallProfiles_RefusesHostileFragment(t *testing.T) {
	entry := func(name, state interface{}) map[string]interface{} {
		return map[string]interface{}{"name": name, "state": state}
	}
	domain, private, public := entry("domain", "on"), entry("private", "on"), entry("public", "on")
	list := func(entries ...interface{}) MapState { return MapState{"profiles": entries} }

	for name, s := range map[string]MapState{
		"profiles missing":   {},
		"profiles is text":   {"profiles": "domain=on"},
		"no profiles":        list(),
		"a missing profile":  list(domain, private),
		"an extra profile":   list(domain, private, public, public),
		"a repeated profile": list(domain, domain, public),
		"wrong order":        list(private, domain, public),
		"unknown name":       list(domain, private, entry("guest", "on")),
		"name in upper case": list(entry("Domain", "on"), private, public),
		"unknown state":      list(domain, private, entry("public", "disabled")),
		"state is a number":  list(domain, private, entry("public", 0)),
		"name is a number":   list(domain, private, entry(3, "on")),
		"entry is text":      list(domain, private, "public"),
		"state missing":      list(domain, private, map[string]interface{}{"name": "public"}),
		"too many bytes":     list(domain, private, entry("public", strings.Repeat("a", MaxFirewallCanonicalBytes))),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeFirewallProfiles(encodeFirewall(t, s))
			assert.Error(t, err)
		})
	}

	long := strings.Repeat("k", 300)
	// A canonical map whose only entry has a long key and an unknown value tag.
	malformed := binary.BigEndian.AppendUint32(nil, 1)
	malformed = binary.BigEndian.AppendUint32(malformed, uint32(len(long)))
	malformed = append(append(malformed, long...), '?')
	topLevel := list(domain, private, public)
	topLevel[long] = long
	unknownInEntry := entry("public", "on")
	unknownInEntry[long] = long

	for name, b := range map[string][]byte{
		"unknown top-level key":        encodeFirewall(t, topLevel),
		"unknown key of an entry":      encodeFirewall(t, list(domain, private, unknownInEntry)),
		"unknown name quoted nowhere":  encodeFirewall(t, list(domain, private, entry(long, "on"))),
		"unknown state quoted nowhere": encodeFirewall(t, list(domain, private, entry("public", long))),
		"malformed under a long key":   malformed,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeFirewallProfiles(b)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), long[:65])
			assert.Less(t, len(err.Error()), 200)
		})
	}

	for name, b := range map[string][]byte{"empty": nil, "garbage": []byte("garbage")} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeFirewallProfiles(b)
			assert.Error(t, err)
		})
	}
}
