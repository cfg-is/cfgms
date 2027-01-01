// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/rollback"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	movedSteward = "dev-moved"
	formerTenant = "tenant-former"
	newTenant    = "tenant-new"
)

// recordReadGate is the real steward store with control over GetSteward: a test can hold
// a read after it has its result, and make later reads fail.
type recordReadGate struct {
	business.StewardStore

	mu      sync.Mutex
	reached chan struct{} // closed when the held read has its result
	release chan struct{} // the held read returns when this is closed
	failed  bool
}

// holdNextRead makes the next GetSteward wait, with its result, until release is called.
// The end of the test releases it too, so a failed test leaves no goroutine behind.
func (g *recordReadGate) holdNextRead(t *testing.T) (reached <-chan struct{}, release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	held := make(chan struct{})
	g.reached, g.release = make(chan struct{}), held
	release = sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	return g.reached, release
}

// requireHeld waits until the held read has its result. ended is where the goroutine that
// makes the read reports its end.
func requireHeld[T any](t *testing.T, reached <-chan struct{}, ended <-chan T) {
	t.Helper()
	select {
	case <-reached:
	case got := <-ended:
		require.FailNow(t, "the read ended without reading the steward record", "%v", got)
	case <-time.After(time.Minute):
		require.FailNow(t, "the steward record was not read")
	}
}

// failReads makes every later GetSteward fail.
func (g *recordReadGate) failReads() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failed = true
}

func (g *recordReadGate) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	g.mu.Lock()
	reached, release, failed := g.reached, g.release, g.failed
	g.reached, g.release = nil, nil
	g.mu.Unlock()
	if failed {
		return nil, errors.New("forced steward read failure")
	}
	rec, err := g.StewardStore.GetSteward(ctx, id)
	if reached != nil {
		close(reached)
		<-release
	}
	return rec, err
}

// movePair is two controller nodes on one steward store and one DNA storage. Both hold an
// entry for movedSteward under formerTenant. The move goes through node; peer is the node
// that did not handle it, and is neither rebuilt nor reloaded.
type movePair struct {
	node, peer *ControllerService
	records    *recordReadGate
	dna        *fleetStorage.Manager
	dnaDir     string
	storage    *interfaces.StorageManager
}

// newMovePair builds the pair with a steward record and a mapping under formerTenant,
// each only when asked for.
func newMovePair(t *testing.T, record, mapping bool) *movePair {
	t.Helper()
	p := &movePair{dnaDir: t.TempDir(), storage: pkgtesting.SetupTestStorage(t)}
	p.dna = openFleetStorageAt(t, p.dnaDir)
	t.Cleanup(func() { _ = p.dna.Close() })
	p.records = &recordReadGate{StewardStore: p.storage.GetStewardStore()}

	ctx := context.Background()
	if record {
		require.NoError(t, p.records.RegisterSteward(ctx, &business.StewardRecord{
			ID: movedSteward, TenantID: formerTenant, Status: business.StewardStatusActive,
		}))
	}
	if mapping {
		require.NoError(t, p.dna.SetDeviceTenant(ctx, movedSteward, formerTenant))
	}
	newNode := func() *ControllerService {
		svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), p.dna)
		svc.SetStewardStore(p.records)
		dna := makeTestDNA(movedSteward, map[string]string{"os": "linux", "hostname": "moved-host"})
		svc.stewards[movedSteward] = newDurableEntry(movedSteward, formerTenant, "active", dna, false, time.Now())
		return svc
	}
	p.node, p.peer = newNode(), newNode()
	return p
}

// moveRecord moves the steward record, the first write of a move.
func (p *movePair) moveRecord(t *testing.T) {
	t.Helper()
	require.NoError(t, p.records.UpdateStewardTenant(context.Background(), movedSteward, formerTenant, newTenant))
}

// move moves the steward through node with the writes of the move route, in its order.
func (p *movePair) move(t *testing.T) {
	t.Helper()
	p.moveRecord(t)
	require.NoError(t, p.node.UpdateStewardTenant(movedSteward, newTenant))
}

// assertTenant asserts the tenant that every single-steward read of svc returns.
func assertTenant(t *testing.T, svc *ControllerService, want string) {
	t.Helper()
	assertEntryTenant(t, svc, want)
	for _, target := range []rollback.TargetType{rollback.TargetTypeDevice, rollback.TargetTypeSteward} {
		tenant, known, err := svc.TenantForTarget(context.Background(), target, movedSteward)
		assert.NoError(t, err)
		assert.True(t, known)
		assert.Equal(t, want, tenant, "TenantForTarget %s", target)
	}
}

// assertEntryTenant asserts the tenant of the reads that use the entry of svc when the
// recorded tenant cannot be read.
func assertEntryTenant(t *testing.T, svc *ControllerService, want string) {
	t.Helper()
	info, ok := svc.GetStewardInfo(movedSteward)
	require.True(t, ok)
	assert.Equal(t, want, info.TenantID, "GetStewardInfo")
	tenant, known := svc.TenantForDevice(movedSteward)
	assert.True(t, known)
	assert.Equal(t, want, tenant, "TenantForDevice")
}

// TestSingleStewardReads_TenantIsTheRecordedOne: after a move through one node, the
// single-steward reads of another node that holds an entry return the recorded tenant.
func TestSingleStewardReads_TenantIsTheRecordedOne(t *testing.T) {
	for _, tt := range []struct {
		name            string
		record, mapping bool
		move            func(*testing.T, *movePair)
		want            string
	}{
		{"record and mapping moved", true, true, func(t *testing.T, p *movePair) { p.move(t) }, newTenant},
		{"only the record moved", true, true, func(t *testing.T, p *movePair) { p.moveRecord(t) }, newTenant},
		{"no record, mapping moved", false, true, func(t *testing.T, p *movePair) {
			require.NoError(t, p.node.UpdateStewardTenant(movedSteward, newTenant))
		}, newTenant},
		{"nothing recorded", false, false, func(*testing.T, *movePair) {}, formerTenant},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newMovePair(t, tt.record, tt.mapping)
			assertTenant(t, p.peer, formerTenant)
			tt.move(t, p)
			assertTenant(t, p.peer, tt.want)
			assertTenant(t, p.node, tt.want)

			_, ok := p.peer.GetStewardInfo("dev-unknown")
			assert.False(t, ok, "a steward with no entry stays unknown")
			_, known := p.peer.TenantForDevice("dev-unknown")
			assert.False(t, known, "a steward with no entry stays unknown")
		})
	}

	t.Run("recorded steward with no entry on the node", func(t *testing.T) {
		p := newMovePair(t, true, true)
		delete(p.peer.stewards, movedSteward)
		_, ok := p.peer.GetStewardInfo(movedSteward)
		assert.False(t, ok)
		_, known := p.peer.TenantForDevice(movedSteward)
		assert.False(t, known)
	})
}

// A nil service knows no device, through each of the lookups of a tenant.
func TestTenantLookups_NilServiceKnowsNoDevice(t *testing.T) {
	var svc *ControllerService
	_, known := svc.TenantForDevice(movedSteward)
	assert.False(t, known, "TenantForDevice")
	_, known, err := svc.TenantForDeviceChecked(context.Background(), movedSteward)
	require.NoError(t, err)
	assert.False(t, known, "TenantForDeviceChecked")
	_, known, err = svc.TenantForTarget(context.Background(), rollback.TargetTypeSteward, movedSteward)
	require.NoError(t, err)
	assert.False(t, known, "TenantForTarget")
}

// TestSingleStewardReads_TenantAfterContactWithPeer: contact of the moved steward with the
// node that did not handle the move does not bring its former tenant back.
func TestSingleStewardReads_TenantAfterContactWithPeer(t *testing.T) {
	p := newMovePair(t, true, true)
	p.move(t)

	require.True(t, p.peer.RecordHeartbeat(movedSteward, "v1.2.3", time.Now()))
	assertTenant(t, p.peer, newTenant)

	p.peer.EnsureSteward(movedSteward, "", "active")
	assertTenant(t, p.peer, newTenant)

	dna := makeTestDNA(movedSteward, map[string]string{"os": "linux", "hostname": "moved-host", "synced": "after-move"})
	status, err := p.peer.SyncDNA(context.Background(), dna)
	require.NoError(t, err)
	require.Equal(t, "DNA synchronized", status.Message)
	assertTenant(t, p.peer, newTenant)

	stored, err := p.dna.GetLatestByDeviceID(context.Background(), movedSteward)
	require.NoError(t, err)
	assert.Equal(t, "after-move", FlattenDNAFragments(stored.DNA.GetFragments())["synced"], "the synced record")
	assert.Equal(t, newTenant, stored.TenantID, "the DNA record names the recorded tenant")
}

// tenantConfigNames are the resources seedTenantConfigs stores for tenantID.
func tenantConfigNames(tenantID string) []string {
	return []string{tenantID + "-device", tenantID + "-role"}
}

// seedTenantConfigs gives both tenants a tenant record, a device configuration for
// movedSteward and a role that selects it, all with different resources, and returns the
// configuration service of each node.
func (p *movePair) seedTenantConfigs(t *testing.T) (node, peer *ConfigurationServiceV2) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	resource := func(name string) stewardtypes.ResourceConfig {
		return stewardtypes.ResourceConfig{Name: name, Module: "file", Config: map[string]interface{}{"path": "/tmp/" + name}}
	}
	node = NewConfigurationServiceV2(logging.NewNoopLogger(), p.storage, p.node)
	peer = NewConfigurationServiceV2(logging.NewNoopLogger(), p.storage, p.peer)
	for _, tenantID := range []string{formerTenant, newTenant} {
		names := tenantConfigNames(tenantID)
		require.NoError(t, p.storage.GetTenantStore().CreateTenant(ctx,
			&business.TenantData{ID: tenantID, Name: tenantID, Status: business.TenantStatusActive}))
		require.NoError(t, node.SetConfiguration(ctx, tenantID, movedSteward, &stewardtypes.StewardConfig{
			Steward:   stewardtypes.StewardSettings{ID: movedSteward},
			Modules:   map[string]string{"file": "file"},
			Resources: []stewardtypes.ResourceConfig{resource(names[0])},
		}))
		storeRoleConfig(t, p.storage.GetConfigStore(), tenantID, "role-"+tenantID, "os:linux",
			stewardtypes.StewardConfig{Resources: []stewardtypes.ResourceConfig{resource(names[1])}})
	}
	return node, peer
}

func resourceNames(resources []stewardtypes.ResourceConfig) []string {
	names := make([]string, 0, len(resources))
	for _, r := range resources {
		names = append(names, r.Name)
	}
	return names
}

// TestConfigurationResolution_UsesTheRecordedTenant: the node that did not handle the move
// resolves the configuration and the roles of the new tenant, and nothing of the former.
func TestConfigurationResolution_UsesTheRecordedTenant(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	p := newMovePair(t, true, true)
	_, peerConfig := p.seedTenantConfigs(t)

	assertResolves := func(tenantID, other string) {
		t.Helper()
		resp, err := peerConfig.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: movedSteward})
		require.NoError(t, err)
		require.Equal(t, "OK", resp.Status.Code.String(), resp.Status.Message)
		served, err := stewardtypes.FromProto(resp.Config.Config)
		require.NoError(t, err)
		assert.ElementsMatch(t, tenantConfigNames(tenantID), resourceNames(served.Resources), "GetConfiguration")

		// The tenant argument is the caller's and is not used for a known steward.
		eff, err := peerConfig.GetEffectiveConfiguration(ctx, other, movedSteward)
		require.NoError(t, err)
		assert.Equal(t, tenantID, eff.TenantID)
		assert.ElementsMatch(t, tenantConfigNames(tenantID), resourceNames(eff.Config.Resources), "GetEffectiveConfiguration")

		roles := &roleConfigAdapter{controllerSvc: p.peer, configStore: p.storage.GetConfigStore(), logger: logging.NewNoopLogger()}
		fragments, err := roles.MatchingRoleFragments(ctx, movedSteward)
		require.NoError(t, err)
		require.Len(t, fragments, 1)
		assert.Equal(t, "role-"+tenantID, fragments[0].Name, "MatchingRoleFragments")

		// A selector with a tenant path matches stewards of that tenant only.
		matches, err := p.peer.StewardMatchesSelector(ctx, tenantID, movedSteward, tenantID+"/os:linux")
		require.NoError(t, err)
		assert.True(t, matches, "StewardMatchesSelector, tenant %s", tenantID)
		matches, err = p.peer.StewardMatchesSelector(ctx, tenantID, movedSteward, other+"/os:linux")
		require.NoError(t, err)
		assert.False(t, matches, "StewardMatchesSelector, tenant %s", other)
		// A role of a tenant the steward is not in does not apply to it.
		matches, err = p.peer.StewardMatchesSelector(ctx, other, movedSteward, "os:linux")
		require.NoError(t, err)
		assert.False(t, matches, "StewardMatchesSelector, role of %s", other)
	}

	assertResolves(formerTenant, newTenant)
	p.move(t)
	assertResolves(newTenant, formerTenant)

	// The tenant guard follows the recorded tenant too.
	formerCaller := context.WithValue(context.Background(), ctxkeys.TenantID, formerTenant)
	resp, err := peerConfig.GetConfiguration(formerCaller, &controllerpb.ConfigRequest{StewardId: movedSteward})
	require.NoError(t, err)
	assert.Equal(t, "UNAUTHORIZED", resp.Status.Code.String())
	assert.Nil(t, resp.Config)
	_, err = peerConfig.GetEffectiveConfiguration(formerCaller, formerTenant, movedSteward)
	require.Error(t, err)
}

// TestSingleStewardReads_MoveDuringARead: a read that got the former tenant from the
// record, and ends after a move through the same node, does not undo the move there.
func TestSingleStewardReads_MoveDuringARead(t *testing.T) {
	for _, tt := range []struct {
		name string
		// read makes the held read and returns the tenant it ended with.
		read func(*movePair) string
	}{
		{"GetStewardInfo", func(p *movePair) string {
			info, ok := p.node.GetStewardInfo(movedSteward)
			if !ok {
				return ""
			}
			return info.TenantID
		}},
		{"TenantForDevice", func(p *movePair) string {
			tenant, _ := p.node.TenantForDevice(movedSteward)
			return tenant
		}},
		{"SyncDNA", func(p *movePair) string {
			dna := makeTestDNA(movedSteward, map[string]string{"os": "linux", "hostname": "moved-host"})
			if _, err := p.node.SyncDNA(context.Background(), dna); err != nil {
				return err.Error()
			}
			stored, err := p.dna.GetLatestByDeviceID(context.Background(), movedSteward)
			if err != nil {
				return err.Error()
			}
			return stored.TenantID
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newMovePair(t, true, true)
			reached, release := p.records.holdNextRead(t)
			ended := make(chan string, 1)
			go func() { ended <- tt.read(p) }()
			requireHeld(t, reached, ended)
			p.move(t)
			release()
			assert.Equal(t, newTenant, <-ended, "the read that ends after the move")

			assertTenant(t, p.node, newTenant)
			p.records.failReads()
			assertEntryTenant(t, p.node, newTenant)
		})
	}
}

// TestSingleStewardReads_MoveBackDuringARead: the entry of peer names the former tenant
// already, so a move back to it through peer changes no tenant in the entry. A read that
// began before that move still does not win over it.
func TestSingleStewardReads_MoveBackDuringARead(t *testing.T) {
	p := newMovePair(t, true, true)
	p.move(t)
	reached, release := p.records.holdNextRead(t)
	ended := make(chan string, 1)
	go func() {
		tenant, _ := p.peer.TenantForDevice(movedSteward)
		ended <- tenant
	}()
	requireHeld(t, reached, ended)
	require.NoError(t, p.records.UpdateStewardTenant(context.Background(), movedSteward, newTenant, formerTenant))
	require.NoError(t, p.peer.UpdateStewardTenant(movedSteward, formerTenant))
	release()
	assert.Equal(t, formerTenant, <-ended)
	assertTenant(t, p.peer, formerTenant)
}

// TestConfigurationResolution_MoveDuringResolution: a move recorded after the
// configuration's tenant was read and before the role layer reads it again fails the
// resolution. A mix of the two tenants is never served.
func TestConfigurationResolution_MoveDuringResolution(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	for name, resolve := range map[string]func(*ConfigurationServiceV2) (any, error){
		"GetConfiguration": func(c *ConfigurationServiceV2) (any, error) {
			resp, err := c.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: movedSteward})
			return resp, err
		},
		"GetEffectiveConfiguration": func(c *ConfigurationServiceV2) (any, error) {
			eff, err := c.GetEffectiveConfiguration(ctx, formerTenant, movedSteward)
			return eff, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newMovePair(t, true, true)
			_, peerConfig := p.seedTenantConfigs(t)
			reached, release := p.records.holdNextRead(t)
			ended := make(chan error, 1)
			go func() {
				_, err := resolve(peerConfig)
				ended <- err
			}()
			requireHeld(t, reached, ended)
			p.move(t)
			release()
			require.ErrorIs(t, <-ended, errStewardTenantChanged)

			_, err := resolve(peerConfig)
			require.NoError(t, err, "the next resolution succeeds")
		})
	}
}

// TestConfigurationResolution_MoveAfterTheRoleLayerRead: a move recorded after the role
// layer read the tenant is not detected. That resolution gives the former tenant's
// configuration and roles, with nothing of the new tenant, and the next gives the new one's.
func TestConfigurationResolution_MoveAfterTheRoleLayerRead(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	type result struct {
		names []string
		err   error
	}
	p := newMovePair(t, true, true)
	_, peerConfig := p.seedTenantConfigs(t)
	resolve := func() result {
		eff, err := peerConfig.GetEffectiveConfiguration(ctx, formerTenant, movedSteward)
		if err != nil {
			return result{err: err}
		}
		return result{names: resourceNames(eff.Config.Resources)}
	}

	reached, releaseFirst := p.records.holdNextRead(t)
	ended := make(chan result, 1)
	go func() { ended <- resolve() }()
	requireHeld(t, reached, ended)
	reached, releaseCluster := p.records.holdNextRead(t) // the cluster layer's read
	releaseFirst()
	requireHeld(t, reached, ended)
	reached, releaseRole := p.records.holdNextRead(t) // the role layer's read
	releaseCluster()
	requireHeld(t, reached, ended)
	p.move(t)
	releaseRole()

	during := <-ended
	require.NoError(t, during.err)
	assert.ElementsMatch(t, tenantConfigNames(formerTenant), during.names)
	next := resolve()
	require.NoError(t, next.err)
	assert.ElementsMatch(t, tenantConfigNames(newTenant), next.names)
}

// TestStewardEffectiveDeclaredDomains_TenantTheStewardLeft: the domains a steward declares
// are not taken from the configuration of a tenant that is not its recorded one.
func TestStewardEffectiveDeclaredDomains_TenantTheStewardLeft(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	p := newMovePair(t, true, true)
	_, peerConfig := p.seedTenantConfigs(t)
	_, err := peerConfig.StewardEffectiveDeclaredDomains(ctx, formerTenant, movedSteward)
	require.NoError(t, err)

	p.move(t)
	_, err = peerConfig.StewardEffectiveDeclaredDomains(ctx, formerTenant, movedSteward)
	require.ErrorIs(t, err, errStewardTenantChanged)
	_, err = peerConfig.StewardEffectiveDeclaredDomains(ctx, newTenant, movedSteward)
	require.NoError(t, err)

	p.records.failReads()
	_, err = peerConfig.StewardEffectiveDeclaredDomains(ctx, newTenant, movedSteward)
	require.ErrorIs(t, err, errFleetSourcesUnreadable)
}

// TestConfigurationResolution_UnreadableTenantFailsClosed: when the recorded tenant cannot
// be read, configuration resolution returns an error and no configuration, while the
// single-steward reads still return the entry.
func TestConfigurationResolution_UnreadableTenantFailsClosed(t *testing.T) {
	for _, tt := range []struct {
		name   string
		record bool
		fail   func(*testing.T, *movePair)
	}{
		{"record", true, func(_ *testing.T, p *movePair) { p.records.failReads() }},
		{"mapping of a steward with no record", false, func(t *testing.T, p *movePair) { dropDeviceTenantTable(t, p.dnaDir) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := ctxkeys.WithSystem(context.Background())
			p := newMovePair(t, tt.record, true)
			_, peerConfig := p.seedTenantConfigs(t)
			tt.fail(t, p)

			resp, err := peerConfig.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: movedSteward})
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "GetConfiguration")
			assert.Nil(t, resp)

			eff, err := peerConfig.GetEffectiveConfiguration(ctx, formerTenant, movedSteward)
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "GetEffectiveConfiguration")
			assert.Nil(t, eff)

			roles := &roleConfigAdapter{controllerSvc: p.peer, configStore: p.storage.GetConfigStore(), logger: logging.NewNoopLogger()}
			fragments, err := roles.MatchingRoleFragments(ctx, movedSteward)
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "MatchingRoleFragments")
			assert.Empty(t, fragments)

			matches, err := p.peer.StewardMatchesSelector(ctx, newTenant, movedSteward, "os:linux")
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "StewardMatchesSelector")
			assert.False(t, matches)

			assertEntryTenant(t, p.peer, formerTenant)
			_, known, err := p.peer.TenantForDeviceChecked(ctx, movedSteward)
			assert.True(t, known)
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "TenantForDeviceChecked")
			tenant, known, err := p.peer.TenantForTarget(ctx, rollback.TargetTypeSteward, movedSteward)
			require.ErrorIs(t, err, errFleetSourcesUnreadable, "TenantForTarget")
			assert.False(t, known)
			assert.Empty(t, tenant)
		})
	}
}

func TestCheckStewardTenant(t *testing.T) {
	ctx := context.Background()
	p := newMovePair(t, true, true)

	assert.NoError(t, p.peer.CheckStewardTenant(ctx, movedSteward, formerTenant))
	assert.ErrorContains(t, p.peer.CheckStewardTenant(ctx, movedSteward, newTenant), "another tenant")
	assert.NoError(t, p.peer.CheckStewardTenant(ctx, "dev-unknown", formerTenant))

	p.records.failReads()
	assert.ErrorIs(t, p.peer.CheckStewardTenant(ctx, movedSteward, formerTenant), errFleetSourcesUnreadable)
}
