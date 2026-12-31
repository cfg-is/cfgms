// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// firewallProfilesSource is implemented by a NetworkCollector that can read the
// state in force of the three firewall profiles. An error means they could not
// be read; no state returned with it is used.
type firewallProfilesSource interface {
	FirewallProfiles(ctx context.Context) (pkgdna.FirewallProfiles, error)
}

// firewallObservation is one reading of the firewall profiles and its time.
type firewallObservation struct {
	profiles pkgdna.FirewallProfiles
	readAt   time.Time
}

// firewallRow holds the property values of one MSFT_NetFirewallProfile
// instance, as COM returns them.
type firewallRow struct {
	Name       any
	InstanceID any
	Enabled    any
}

func unknownFirewallProfiles() pkgdna.FirewallProfiles {
	return pkgdna.NewFirewallProfiles(pkgdna.FirewallUnknown, pkgdna.FirewallUnknown, pkgdna.FirewallUnknown)
}

// firewallState maps the value of the Enabled property (a uint16, which arrives
// in the integer type of its VARIANT) to a state: 1 is on, 0 is off, and every
// other value is unknown.
func firewallState(enabled any) string {
	switch enabled.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
	default:
		return pkgdna.FirewallUnknown
	}
	switch fmt.Sprint(enabled) {
	case "1":
		return pkgdna.FirewallOn
	case "0":
		return pkgdna.FirewallOff
	default:
		return pkgdna.FirewallUnknown
	}
}

// firewallProfilesFromRows returns the three profiles of rows. A profile with no
// row, or with rows that disagree, is unknown. Names are compared without case.
func firewallProfilesFromRows(rows []firewallRow) pkgdna.FirewallProfiles {
	profiles := unknownFirewallProfiles()
	for i := range profiles {
		found := false
		for _, row := range rows {
			if !firewallRowIs(row, profiles[i].Name) {
				continue
			}
			state := firewallState(row.Enabled)
			if found && state != profiles[i].State {
				profiles[i].State = pkgdna.FirewallUnknown
				break
			}
			found, profiles[i].State = true, state
		}
	}
	return profiles
}

func firewallRowIs(row firewallRow, profile string) bool {
	for _, value := range []any{row.Name, row.InstanceID} {
		if s, ok := value.(string); ok && strings.EqualFold(s, profile) {
			return true
		}
	}
	return false
}

// setFirewallAttributes sets windows_firewall_<profile>_profile to "enabled" or
// "disabled". An unknown profile has no attribute.
func setFirewallAttributes(profiles pkgdna.FirewallProfiles, attributes map[string]string) {
	for _, p := range profiles {
		key := "windows_firewall_" + p.Name + "_profile"
		switch p.State {
		case pkgdna.FirewallOn:
			attributes[key] = "enabled"
		case pkgdna.FirewallOff:
			attributes[key] = "disabled"
		}
	}
}

var errFirewallReadTimeout = errors.New("firewall profiles: the read did not end in time")

// firewallReader runs a read that cannot be cancelled, such as a WMI call, on
// its own goroutine. At most one read runs at a time: a caller that arrives
// while one runs waits for that one, and no caller waits past timeout from its
// start. Results are not kept after the read ends.
type firewallReader struct {
	read    func() ([]firewallRow, error)
	timeout time.Duration

	mu      sync.Mutex
	current *firewallFlight
}

// firewallFlight is one run of the read. rows and err are set before done closes.
type firewallFlight struct {
	done     chan struct{}
	deadline time.Time
	rows     []firewallRow
	err      error
}

// Read returns the profiles of a read that ends in time, and otherwise three
// unknown profiles and the reason.
func (r *firewallReader) Read(ctx context.Context) (pkgdna.FirewallProfiles, error) {
	flight := r.flight()
	wait := time.NewTimer(time.Until(flight.deadline))
	defer wait.Stop()
	select {
	case <-flight.done:
	case <-wait.C:
		return unknownFirewallProfiles(), errFirewallReadTimeout
	case <-ctx.Done():
		return unknownFirewallProfiles(), fmt.Errorf("firewall profiles: %w", ctx.Err())
	}
	if flight.err != nil {
		return unknownFirewallProfiles(), fmt.Errorf("firewall profiles: %w", flight.err)
	}
	return firewallProfilesFromRows(flight.rows), nil
}

// flight returns the running read, and starts one when none runs.
func (r *firewallReader) flight() *firewallFlight {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		return r.current
	}
	flight := &firewallFlight{done: make(chan struct{}), deadline: time.Now().Add(r.timeout)}
	r.current = flight
	go r.run(flight)
	return flight
}

func (r *firewallReader) run(flight *firewallFlight) {
	defer func() {
		// A fault in a COM call must not end the steward.
		if p := recover(); p != nil {
			flight.rows, flight.err = nil, fmt.Errorf("read failed: %v", p)
		}
		r.mu.Lock()
		r.current = nil
		r.mu.Unlock()
		close(flight.done)
	}()
	flight.rows, flight.err = r.read()
}

// firewallFragment builds the host:firewall fragment and its envelope.
func firewallFragment(obs firewallObservation) (*commonpb.Fragment, *commonpb.FragmentEnvelope, error) {
	frag, err := pkgdna.NewFragment(pkgdna.FirewallFragmentKind, "gatherer", obs.profiles.State())
	if err != nil {
		return nil, nil, err
	}
	return frag, &commonpb.FragmentEnvelope{
		Source:     "gatherer:network",
		ObservedAt: timestamppb.New(obs.readAt),
		Confidence: "high",
	}, nil
}
