// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
)

func newTestHAManager(t *testing.T, nodeID, externalAddr string) *ha.Manager {
	t.Helper()
	// A single-server manager is not started here and reads its members from
	// memory, so it can sit on the shared controller's stores.
	srv, _ := sharedServer(t, plainShape)

	cfg := ha.DefaultConfig()
	cfg.Mode = ha.SingleServerMode
	cfg.Node.ID = nodeID
	cfg.Node.ExternalAddress = externalAddr

	manager, err := ha.NewManager(cfg, logging.NewNoopLogger(), srv.storageManager)
	require.NoError(t, err)
	return manager
}

func TestHAClusterNodeResolver_ResolvesKnownNodeUsingLocalPort(t *testing.T) {
	t.Parallel()
	manager := newTestHAManager(t, "node-a-0001", "10.0.0.5:7000")

	resolver, err := newHAClusterNodeResolver(newClusterMembership(manager, logging.NewNoopLogger()), "0.0.0.0:9443")
	require.NoError(t, err)

	addr, ok := resolver.ResolveDeliveryAddr(t.Context(), "node-a-0001")
	require.True(t, ok)
	// Host comes from the node's advertised HA address; port comes from this
	// node's own configured internal delivery listen address.
	assert.Equal(t, "10.0.0.5:9443", addr)
}

func TestHAClusterNodeResolver_UnknownNodeNotFound(t *testing.T) {
	t.Parallel()
	manager := newTestHAManager(t, "node-a-0001", "10.0.0.5:7000")

	resolver, err := newHAClusterNodeResolver(newClusterMembership(manager, logging.NewNoopLogger()), "0.0.0.0:9443")
	require.NoError(t, err)

	_, ok := resolver.ResolveDeliveryAddr(t.Context(), "node-nonexistent-0002")
	assert.False(t, ok)
}

func TestNewHAClusterNodeResolver_RejectsListenAddrWithoutPort(t *testing.T) {
	t.Parallel()
	manager := newTestHAManager(t, "node-a-0001", "10.0.0.5:7000")

	_, err := newHAClusterNodeResolver(newClusterMembership(manager, logging.NewNoopLogger()), "not-a-host-port")
	require.Error(t, err)
}

func TestRoutingTableConnectHook_NilStoreIsNoop(t *testing.T) {
	hook := &routingTableConnectHook{routingStore: nil, logger: logging.NewNoopLogger(), localNodeID: "node-a-0001"}
	require.NoError(t, hook.OnConnect(context.Background(), "steward-1"))
}

func TestRoutingTableConnectHook_RecordsConnectionOnConnect(t *testing.T) {
	routingStore := newFlatFileRoutingStore(t)

	hook := &routingTableConnectHook{routingStore: routingStore, logger: logging.NewNoopLogger(), localNodeID: "node-a-0001"}
	require.NoError(t, hook.OnConnect(context.Background(), "steward-1"))

	nodeID, ok, err := routingStore.LookupNode(context.Background(), "steward-1")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "node-a-0001", nodeID)
}

// TestClusterPeerNodeIDs_IncludesLocalNode verifies the authorized-caller set
// handed to the delivery listener's PeerAuthorizer: this node's own ID is
// present, because a routing-table entry that still points at ourselves
// produces a legitimate loopback forward.
func TestClusterPeerNodeIDs_IncludesLocalNode(t *testing.T) {
	t.Parallel()
	manager := newTestHAManager(t, "node-a-0001", "10.0.0.5:7000")

	ids, err := clusterPeerNodeIDs(newClusterMembership(manager, logging.NewNoopLogger()))(t.Context())
	require.NoError(t, err)

	assert.Contains(t, ids, "node-a-0001", "the local node must be an authorized delivery caller")
}

// TestHAClusterNodeResolver_ListsLocalNodeAsPeer proves the production resolver
// is the PeerLister the event relay needs and lists the local node.
func TestHAClusterNodeResolver_ListsLocalNodeAsPeer(t *testing.T) {
	t.Parallel()
	manager := newTestHAManager(t, "node-a-0001", "10.0.0.5:7000")
	resolver, err := newHAClusterNodeResolver(newClusterMembership(manager, logging.NewNoopLogger()), "0.0.0.0:9443")
	require.NoError(t, err)

	var lister internaldelivery.PeerLister = resolver
	assert.Equal(t, map[string]string{"node-a-0001": "10.0.0.5:9443"}, lister.PeerDeliveryAddrs(t.Context()))
}

// TestClusterPeerNodeIDs_NilManagerDeniesEveryone is the fail-closed half: with
// no HA manager there is no cluster membership to authorize against, so the
// authorizer must receive an empty set rather than a permissive default.
func TestClusterPeerNodeIDs_NilManagerDeniesEveryone(t *testing.T) {
	ids, err := clusterPeerNodeIDs(newClusterMembership(nil, logging.NewNoopLogger()))(t.Context())
	require.NoError(t, err)
	assert.Empty(t, ids,
		"without cluster membership no caller may be authorized")
}

// countedMembership is a membership whose reads go through read.
func countedMembership(read func(context.Context) ([]*ha.NodeInfo, error)) *clusterMembership {
	m := newClusterMembership(nil, logging.NewNoopLogger())
	m.local = func() *ha.NodeInfo { return &ha.NodeInfo{ID: "node-a"} }
	m.read = read
	return m
}

// The authorizer and the resolver of a node make one read together.
func TestClusterMembership_AuthorizerAndResolverShareOneRead(t *testing.T) {
	var reads int
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) {
		reads++
		return []*ha.NodeInfo{{ID: "node-a", Address: "10.0.0.5:7000"}, {ID: "node-b", Address: "10.0.0.6:7000"}}, nil
	})
	resolver, err := newHAClusterNodeResolver(members, "0.0.0.0:9443")
	require.NoError(t, err)
	ids := clusterPeerNodeIDs(members)

	for range 3 {
		known, err := ids(t.Context())
		require.NoError(t, err)
		assert.Contains(t, known, "node-b")
		addr, ok := resolver.ResolveDeliveryAddr(t.Context(), "node-b")
		require.True(t, ok)
		assert.Equal(t, "10.0.0.6:9443", addr)
	}

	assert.Equal(t, 1, reads)
	assert.Equal(t, 2*time.Second, membershipLife)
}

func TestClusterMembership_AFailedReadIsNotKept(t *testing.T) {
	var reads int
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) {
		reads++
		if reads == 1 {
			return nil, errors.New("store down")
		}
		return []*ha.NodeInfo{{ID: "node-b"}}, nil
	})
	ids := clusterPeerNodeIDs(members)

	known, err := ids(t.Context())
	require.EqualError(t, err, "store down")
	assert.Equal(t, []string{"node-a"}, known, "this node is known without the store")
	known, err = ids(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"node-a", "node-b"}, known)
	assert.Equal(t, 2, reads)
}

func TestClusterMembership_CallersDuringAReadShareIt(t *testing.T) {
	entered, release := make(chan struct{}, 8), make(chan struct{})
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) {
		entered <- struct{}{}
		<-release
		return []*ha.NodeInfo{{ID: "node-b"}}, nil
	})
	var callers sync.WaitGroup
	ask := func() {
		defer callers.Done()
		nodes, err := members.nodes(t.Context())
		assert.NoError(t, err)
		assert.Len(t, nodes, 1)
	}
	callers.Add(1)
	go ask()
	<-entered

	callers.Add(4)
	for range 4 {
		go ask()
	}
	close(release)
	callers.Wait()

	assert.Empty(t, entered, "no second read")
}

// A store that never returns, whether it takes notice of its context or not, ends no
// question late, and is asked once at a time.
func TestClusterMembership_AReadThatNeverReturns(t *testing.T) {
	for name, obeys := range map[string]bool{"ends with its context": true, "does not see its context": false} {
		t.Run(name, func(t *testing.T) {
			var reads, running, most atomic.Int32
			release := make(chan struct{})
			members := countedMembership(func(ctx context.Context) ([]*ha.NodeInfo, error) {
				most.Store(max(most.Load(), running.Add(1)))
				defer running.Add(-1)
				if reads.Add(1) > 1 {
					return []*ha.NodeInfo{{ID: "node-b"}}, nil
				}
				if obeys {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				<-release
				return []*ha.NodeInfo{{ID: "node-old"}}, nil
			})
			members.readLimit = 50 * time.Millisecond

			known, err := clusterPeerNodeIDs(members)(t.Context())
			require.ErrorIs(t, err, errMembershipReadLimit)
			assert.Equal(t, []string{"node-a"}, known, "the authorizer knows this node only")

			if !obeys {
				for range 3 {
					_, err := members.nodes(t.Context())
					require.ErrorIs(t, err, errMembershipReadLimit)
				}
				assert.EqualValues(t, 1, reads.Load(), "no second read during the first")
			}
			close(release)

			require.Eventually(t, func() bool {
				known, err = clusterPeerNodeIDs(members)(t.Context())
				return err == nil
			}, membershipWait, time.Millisecond)
			assert.Equal(t, []string{"node-a", "node-b"}, known, "and not the late result")
			assert.EqualValues(t, 1, most.Load())
		})
	}
	assert.Equal(t, 2*time.Second, newClusterMembership(nil, logging.NewNoopLogger()).readLimit)
}

const membershipWait = 30 * time.Second

func TestClusterMembership_ACallerLeavesWithItsContext(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) {
		entered <- struct{}{}
		<-release
		return []*ha.NodeInfo{{ID: "node-b"}}, nil
	})
	members.readLimit = time.Hour
	gone := errors.New("the caller went away")
	ctx, leave := context.WithCancelCause(t.Context())
	first := make(chan error, 1)
	go func() {
		_, err := members.nodes(ctx)
		first <- err
	}()
	<-entered

	leave(gone)
	select {
	case err := <-first:
		require.ErrorIs(t, err, gone)
	case <-time.After(membershipWait):
		t.Fatal("the caller waits for the read")
	}
	_, err := members.nodes(ctx)
	require.ErrorIs(t, err, gone, "one that comes during the read leaves too")

	close(release)
	nodes, err := members.nodes(t.Context())
	require.NoError(t, err, "the read goes on for others")
	assert.Len(t, nodes, 1)
}

func TestClusterMembership_APanicOfTheReadIsAnError(t *testing.T) {
	var reads int
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) {
		if reads++; reads == 1 {
			panic("store broken")
		}
		return []*ha.NodeInfo{{ID: "node-b"}}, nil
	})

	_, err := members.nodes(t.Context())
	require.ErrorContains(t, err, "store broken")

	nodes, err := members.nodes(t.Context())
	require.NoError(t, err)
	assert.Len(t, nodes, 1)
}

func TestClusterMembership_LogsFailedReadsOnceAMinute(t *testing.T) {
	logger := logging.NewCapturingLogger()
	members := countedMembership(func(context.Context) ([]*ha.NodeInfo, error) { return nil, errors.New("store\ndown") })
	members.logger = logger
	clock := &membershipClock{now: time.Now()}
	members.failed = internaldelivery.NewLogPause(clock)
	fail := func() {
		t.Helper()
		_, err := members.nodes(t.Context())
		require.Error(t, err)
	}

	fail()
	fail()
	require.Len(t, logger.WarnEntries, 1)
	assert.NotContains(t, logger.WarnEntries[0]["error"], "\n")
	clock.now = clock.now.Add(time.Minute + time.Second)
	fail()
	assert.Len(t, logger.WarnEntries, 2)
}

// membershipClock is a clock that a test sets.
type membershipClock struct{ now time.Time }

func (c *membershipClock) Now() time.Time { return c.now }
