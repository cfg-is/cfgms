// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import "fmt"

// The host:firewall fragment carries the state in force of the three Windows
// firewall profiles. The steward builds it with FirewallProfiles.State and the
// controller reads it with DecodeFirewallProfiles; the shape is defined here and
// nowhere else.
//
// The profiles are a list, so FlattenFragments leaves them out of the flat
// attributes and out of selectors. The observation time is in the fragment
// envelope, so the hash changes only when a state changes.
const (
	FirewallFragmentKind = "host:firewall"

	// MaxFirewallCanonicalBytes bounds the fragment's canonical bytes.
	MaxFirewallCanonicalBytes = 1024

	// FirewallOn, FirewallOff and FirewallUnknown are the profile states.
	// FirewallUnknown is the state of a profile that could not be read.
	FirewallOn      = "on"
	FirewallOff     = "off"
	FirewallUnknown = "unknown"

	// FirewallDomain, FirewallPrivate and FirewallPublic are the profile names.
	FirewallDomain  = "domain"
	FirewallPrivate = "private"
	FirewallPublic  = "public"
)

const (
	firewallKeyProfiles = "profiles"
	firewallKeyName     = "name"
	firewallKeyState    = "state"
)

// FirewallProfile is one firewall profile and its state.
type FirewallProfile struct {
	Name  string
	State string
}

// FirewallProfiles is the content of a host:firewall fragment: the domain,
// private and public profiles, in that order.
type FirewallProfiles [3]FirewallProfile

// NewFirewallProfiles returns the three profiles with the given states.
func NewFirewallProfiles(domain, private, public string) FirewallProfiles {
	return FirewallProfiles{
		{Name: FirewallDomain, State: domain},
		{Name: FirewallPrivate, State: private},
		{Name: FirewallPublic, State: public},
	}
}

// State returns the fragment state to canonicalize.
func (p FirewallProfiles) State() MapState {
	profiles := make([]map[string]interface{}, len(p))
	for i, profile := range p {
		profiles[i] = map[string]interface{}{
			firewallKeyName:  profile.Name,
			firewallKeyState: profile.State,
		}
	}
	return MapState{firewallKeyProfiles: profiles}
}

// DecodeFirewallProfiles reads the canonical bytes of a host:firewall fragment.
// The bytes come from a steward, which may be compromised: wrong types, unknown
// keys, names or states, a missing or repeated profile and content over the
// bound are errors, and no error quotes the bytes.
func DecodeFirewallProfiles(canonical []byte) (FirewallProfiles, error) {
	var none FirewallProfiles
	if len(canonical) > MaxFirewallCanonicalBytes {
		return none, fmt.Errorf("firewall profiles: %d bytes exceeds maximum %d",
			len(canonical), MaxFirewallCanonicalBytes)
	}
	fields, err := DecodeCanonicalFragment(canonical)
	if err != nil {
		// The cause quotes keys of the bytes at full length, so it is not wrapped.
		return none, fmt.Errorf("firewall profiles: malformed canonical bytes")
	}
	list, ok := fields[firewallKeyProfiles].([]interface{})
	if !ok || len(fields) != 1 {
		return none, fmt.Errorf("firewall profiles: the only key must be a list of profiles")
	}
	profiles := NewFirewallProfiles("", "", "")
	if len(list) != len(profiles) {
		return none, fmt.Errorf("firewall profiles: %d profiles, want %d", len(list), len(profiles))
	}
	for i, item := range list {
		state, ok := decodeFirewallState(item, profiles[i].Name)
		if !ok {
			return none, fmt.Errorf("firewall profiles: entry %d is not %s with a known state", i, profiles[i].Name)
		}
		profiles[i].State = state
	}
	return profiles, nil
}

// decodeFirewallState returns the state of the entry of the profile name, and
// false when item is not exactly that name with a known state.
func decodeFirewallState(item interface{}, name string) (string, bool) {
	entry, ok := item.(map[string]interface{})
	if !ok || len(entry) != 2 || entry[firewallKeyName] != name {
		return "", false
	}
	switch state := entry[firewallKeyState]; state {
	case FirewallOn, FirewallOff, FirewallUnknown:
		return state.(string), true
	}
	return "", false
}
