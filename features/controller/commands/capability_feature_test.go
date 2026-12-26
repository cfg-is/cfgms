// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	grpcprovider "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

type featureSender struct{}

func (featureSender) SendMsg(interface{}) error { return nil }

func TestCapabilityResolver_SupportsFeature(t *testing.T) {
	const feature = controlplaneTypes.FeatureLockedLibraryRun
	const resolveWait, settleWait = 50 * time.Millisecond, 5 * time.Second
	reg := registry.NewRegistry()
	connectAt := func(id string, startedAt time.Time) *registry.StewardConnection {
		conn := &registry.StewardConnection{StewardID: id, Sender: featureSender{}, ConnectionID: "conn-" + id, ConnectedAt: startedAt}
		require.NoError(t, reg.Register(conn))
		return conn
	}
	connect := func(id string) *registry.StewardConnection { return connectAt(id, time.Now()) }
	// pastResolveWait is the start of a connection whose resolve wait is over and
	// whose settle wait is not.
	pastResolveWait := time.Now().Add(-time.Second)
	floor := controlplaneTypes.FloorProfile()

	connect("has").SettleDeclaredCapabilities(nil, nil, []string{feature})
	connect("lacks").SettleDeclaredCapabilities(nil, nil, nil)
	connect("floor").SettleCapabilities(controlplaneTypes.CapabilityFloor, floor.CommandTypes, floor.SigningPayloadVersions)
	late := connectAt("late", pastResolveWait)
	floors := connectAt("floors", pastResolveWait)
	r := NewCapabilityResolver(reg, nil, logging.NewNoopLogger(),
		WithCapabilityResolveWait(resolveWait), WithCapabilitySettleWait(settleWait))

	// Settled after the resolve wait, before the grace period ends: decided from
	// what the connection settled to.
	time.AfterFunc(20*time.Millisecond, func() { late.SettleDeclaredCapabilities(nil, nil, []string{feature}) })
	time.AfterFunc(20*time.Millisecond, func() {
		floors.SettleCapabilities(controlplaneTypes.CapabilityFloor, floor.CommandTypes, floor.SigningPayloadVersions)
	})
	for id, want := range map[string]bool{"late": true, "floors": false, "has": true, "lacks": false, "floor": false} {
		got, err := r.SupportsFeature(context.Background(), id, feature)
		require.NoError(t, err, id)
		assert.Equal(t, want, got, id)
	}

	// A connection that never settles within the settle wait is not decided.
	connectAt("silent", time.Now().Add(-2*settleWait))
	_, err := r.SupportsFeature(context.Background(), "silent", feature)
	assert.ErrorIs(t, err, ErrCapabilitiesPending)

	_, err = r.SupportsFeature(context.Background(), "absent", feature)
	assert.ErrorIs(t, err, ErrNoStewardConnection)

	var unwired *CapabilityResolver
	_, err = unwired.SupportsFeature(context.Background(), "has", feature)
	assert.ErrorIs(t, err, ErrNoStewardConnection)

	// An ended context decides nothing about a connection still pending.
	connect("pending")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.SupportsFeature(ctx, "pending", feature)
	assert.ErrorIs(t, err, context.Canceled)
}

// The settle wait is bounded: a connection that stays pending is answered with
// ErrCapabilitiesPending once its start plus the settle wait has passed.
func TestCapabilityResolver_SupportsFeature_SettleWaitIsBounded(t *testing.T) {
	reg := registry.NewRegistry()
	require.NoError(t, reg.Register(&registry.StewardConnection{
		StewardID: "slow", Sender: featureSender{}, ConnectionID: "conn-slow", ConnectedAt: time.Now(),
	}))
	r := NewCapabilityResolver(reg, nil, logging.NewNoopLogger(),
		WithCapabilityResolveWait(10*time.Millisecond), WithCapabilitySettleWait(50*time.Millisecond))

	_, err := r.SupportsFeature(context.Background(), "slow", controlplaneTypes.FeatureLockedLibraryRun)
	assert.ErrorIs(t, err, ErrCapabilitiesPending)
}

func TestCapabilityResolver_DefaultSettleWaitIsPastTheGracePeriod(t *testing.T) {
	assert.Greater(t, DefaultCapabilitySettleWait, DefaultCapabilityResolveWait)
	assert.Greater(t, DefaultCapabilitySettleWait, grpcprovider.DefaultCapabilityGrace)
}
