// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	on      = pkgdna.FirewallOn
	off     = pkgdna.FirewallOff
	unknown = pkgdna.FirewallUnknown
)

func TestFirewallState(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want string
	}{
		"int32 one": {int32(1), on}, "int32 zero": {int32(0), off},
		"uint16 one": {uint16(1), on}, "uint16 zero": {uint16(0), off},
		"uint8 one": {uint8(1), on}, "int64 zero": {int64(0), off},
		"two": {int32(2), unknown}, "negative": {int32(-1), unknown},
		"null": {nil, unknown}, "text": {"1", unknown},
		"boolean": {true, unknown}, "float": {float64(1), unknown},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, firewallState(tc.in))
		})
	}
}

func row(name, enabled any) firewallRow { return firewallRow{Name: name, Enabled: enabled} }

func TestFirewallProfilesFromRows(t *testing.T) {
	for name, tc := range map[string]struct {
		rows                    []firewallRow
		domain, private, public string
	}{
		"any order and case": {
			rows:   []firewallRow{row("PUBLIC", int32(0)), row("Domain", int32(1)), row("private", uint16(1))},
			domain: on, private: on, public: off,
		},
		"name from InstanceID": {
			rows: []firewallRow{
				{InstanceID: "Domain", Enabled: int32(0)},
				{Name: nil, InstanceID: "Public", Enabled: int32(1)},
			},
			domain: off, private: unknown, public: on,
		},
		"no rows": {domain: unknown, private: unknown, public: unknown},
		"other rows and values": {
			rows:   []firewallRow{row("Domaine", int32(1)), row(int32(1), int32(1)), row("Private", nil)},
			domain: unknown, private: unknown, public: unknown,
		},
		"rows that disagree": {
			rows:   []firewallRow{row("Domain", int32(1)), row("Domain", int32(0)), row("Domain", int32(0))},
			domain: unknown, private: unknown, public: unknown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, pkgdna.NewFirewallProfiles(tc.domain, tc.private, tc.public),
				firewallProfilesFromRows(tc.rows))
		})
	}
}

func TestSetFirewallAttributes(t *testing.T) {
	attrs := map[string]string{}
	setFirewallAttributes(pkgdna.NewFirewallProfiles(on, off, unknown), attrs)
	assert.Equal(t, map[string]string{
		"windows_firewall_domain_profile":  "enabled",
		"windows_firewall_private_profile": "disabled",
	}, attrs)
}

func TestFirewallReader_ReadsEveryTime(t *testing.T) {
	var reads atomic.Int32
	r := &firewallReader{timeout: 30 * time.Second, read: func() ([]firewallRow, error) {
		switch reads.Add(1) {
		case 1:
			return []firewallRow{row("Domain", int32(1))}, nil
		case 2:
			return []firewallRow{row("Domain", int32(1))}, errors.New("denied")
		default:
			panic("fault")
		}
	}}
	got, err := r.Read(t.Context())
	require.NoError(t, err)
	assert.Equal(t, pkgdna.NewFirewallProfiles(on, unknown, unknown), got)
	for range 2 {
		got, err = r.Read(t.Context())
		require.Error(t, err)
		assert.Equal(t, unknownFirewallProfiles(), got, "a failed read keeps no earlier state")
	}
	assert.Equal(t, int32(3), reads.Load())
}

func TestFirewallReader_HangingRead(t *testing.T) {
	var reads atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	r := &firewallReader{timeout: 20 * time.Millisecond, read: func() ([]firewallRow, error) {
		reads.Add(1)
		started <- struct{}{}
		<-release
		return []firewallRow{row("Domain", int32(1))}, nil
	}}
	for range 3 {
		got, err := r.Read(t.Context())
		require.ErrorIs(t, err, errFirewallReadTimeout)
		assert.Equal(t, unknownFirewallProfiles(), got)
	}
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("the read did not start")
	}
	assert.Equal(t, int32(1), reads.Load(), "one read runs while it hangs")

	flight := r.flight()
	close(release)
	select {
	case <-flight.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the read did not end")
	}
	// The next call starts a new read, which release no longer holds.
	r.timeout = 30 * time.Second
	got, err := r.Read(t.Context())
	require.NoError(t, err)
	assert.Equal(t, on, got[0].State)
	assert.Equal(t, int32(2), reads.Load())
}

func TestFirewallReader_CancelledContext(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	r := &firewallReader{timeout: 30 * time.Second, read: func() ([]firewallRow, error) {
		<-release
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := r.Read(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, unknownFirewallProfiles(), got)
}

// readFirewall is a NetworkCollector that reads firewall profiles; each read
// takes the next answer.
type readFirewall struct {
	GenericNetworkCollector
	reads   atomic.Int32
	answers []pkgdna.FirewallProfiles
}

func (f *readFirewall) FirewallProfiles(context.Context) (pkgdna.FirewallProfiles, error) {
	n := int(f.reads.Add(1))
	if n > len(f.answers) {
		return f.answers[0], errors.New("denied")
	}
	return f.answers[n-1], nil
}

func firewallFragmentOf(t *testing.T, dna *commonpb.DNA) pkgdna.FirewallProfiles {
	t.Helper()
	for _, f := range dna.GetFragments() {
		if f.GetFragmentId() != pkgdna.FirewallFragmentKind {
			continue
		}
		var listed bool
		for _, e := range dna.GetManifest() {
			listed = listed || e.GetFragmentId() == pkgdna.FirewallFragmentKind
		}
		assert.True(t, listed, "the fragment is in the manifest")
		assert.Equal(t, "gatherer", f.GetAuthority())
		assert.NotNil(t, dna.GetEnvelopes()[pkgdna.FirewallFragmentKind].GetObservedAt())
		profiles, err := pkgdna.DecodeFirewallProfiles(f.GetCanonicalBytes())
		require.NoError(t, err)
		return profiles
	}
	t.Fatal("no host:firewall fragment")
	return pkgdna.FirewallProfiles{}
}

func TestCollect_FirewallFragment(t *testing.T) {
	source := &readFirewall{answers: []pkgdna.FirewallProfiles{
		pkgdna.NewFirewallProfiles(on, on, on),
		pkgdna.NewFirewallProfiles(on, off, unknown),
	}}
	c := NewCollector(logging.NewNoopLogger(), WithNetworkCollector(source))
	t.Cleanup(c.Stop)

	for i, want := range []pkgdna.FirewallProfiles{
		source.answers[0], source.answers[1], unknownFirewallProfiles(),
	} {
		start := time.Now()
		dna, err := c.Collect(t.Context())
		require.NoError(t, err)
		assert.Equal(t, want, firewallFragmentOf(t, dna), "collection %d", i)
		assert.Equal(t, int32(i+1), source.reads.Load(), "one read per collection")
		observed := dna.GetEnvelopes()[pkgdna.FirewallFragmentKind].GetObservedAt().AsTime()
		assert.False(t, observed.Before(start), "observed_at is the time of this read")
	}
}

func TestCollect_FirewallFragmentWithOsquery(t *testing.T) {
	source := &readFirewall{answers: []pkgdna.FirewallProfiles{pkgdna.NewFirewallProfiles(off, off, off)}}
	c := NewCollector(logging.NewNoopLogger(),
		WithNetworkCollector(source), WithOsquerySource(defaultOsquerySource()))
	t.Cleanup(c.Stop)
	dna, err := c.Collect(t.Context())
	require.NoError(t, err)
	assert.Equal(t, source.answers[0], firewallFragmentOf(t, dna))
}

func TestRawAttributes_FirewallProfiles(t *testing.T) {
	source := &readFirewall{answers: []pkgdna.FirewallProfiles{pkgdna.NewFirewallProfiles(on, off, unknown)}}
	c := NewCollector(logging.NewNoopLogger(), WithNetworkCollector(source))
	t.Cleanup(c.Stop)
	attrs := c.RawAttributes(t.Context())
	assert.Equal(t, "enabled", attrs["windows_firewall_domain_profile"])
	assert.Equal(t, "disabled", attrs["windows_firewall_private_profile"])
	assert.NotContains(t, attrs, "windows_firewall_public_profile")
}

// A collector with no firewall profiles, as on Linux and macOS, sends none.
func TestCollect_NoFirewallProfilesNoFragment(t *testing.T) {
	c := NewCollector(logging.NewNoopLogger(), WithNetworkCollector(&GenericNetworkCollector{}))
	t.Cleanup(c.Stop)
	dna, err := c.Collect(t.Context())
	require.NoError(t, err)
	assert.NotContains(t, dna.GetEnvelopes(), pkgdna.FirewallFragmentKind)
}
