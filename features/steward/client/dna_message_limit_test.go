// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests of DNA against the message limits of a real controller: its gRPC server
// has the options of the production server.
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/tenantqueue"
)

const limitStewardID = "steward-message-limit"

// connectLimitedSteward returns a steward connected to a controller with the
// message limits of production.
func connectLimitedSteward(t *testing.T) (*reportOnlyController, *TransportClient) {
	t.Helper()
	ctl := newReportOnlyControllerWithLockdown(t, nil, dpgrpc.ServerOptions()...)
	c := (&liveController{reportOnlyController: ctl}).connect(t, limitStewardID, nil)
	require.Eventually(t, func() bool { _, ok := ctl.reg.Get(limitStewardID); return ok },
		liveWait, 10*time.Millisecond, "the control stream is open")
	return ctl, c
}

// nextEventOfType returns the next event of eventType that reaches the controller.
func nextEventOfType(t *testing.T, ctl *reportOnlyController, eventType cpTypes.EventType) *cpTypes.Event {
	t.Helper()
	timeout := time.After(liveWait)
	for {
		select {
		case e := <-ctl.events:
			if e.Type == eventType {
				return e
			}
		case <-timeout:
			require.FailNow(t, "no event reached the controller", "type %s", eventType)
			return nil
		}
	}
}

func limitEvent(id string, detailBytes int) *cpTypes.Event {
	return &cpTypes.Event{ID: id, Type: cpTypes.EventError, StewardID: limitStewardID, Timestamp: time.Now(),
		Details: map[string]interface{}{"blob": strings.Repeat("x", detailBytes)}}
}

// reloadQueue reads the file of q into a new queue, as a restart does. It takes the
// key from q: a secret store needs a machine identity, which not every runner has.
func reloadQueue(t *testing.T, q *OfflineQueue) *OfflineQueue {
	t.Helper()
	next := &OfflineQueue{seenIDs: map[string]struct{}{}, config: q.config, encryptionKey: q.encryptionKey}
	require.NoError(t, next.load())
	return next
}

func TestDNAEvent_SetAtTheLimitReachesTheController(t *testing.T) {
	ctl, c := connectLimitedSteward(t)
	stored := storeSetAtTheLimit(t, c)

	sent, err := c.publishDNAUpdate(t.Context(), nil, "config-hash", "")

	require.NoError(t, err)
	require.True(t, sent)
	event := nextEventOfType(t, ctl, cpTypes.EventDNAChanged)
	// The control plane gives the controller the JSON payload decoded.
	payload, err := json.Marshal(event.Details["dna"])
	require.NoError(t, err)
	event.Details["dna"] = string(payload)
	assert.Equal(t, fragmentIDs(stored), fragmentIDs(eventDNAFragments(t, event)))
}

func TestPublishEventWithQueue_OversizedEventIsNotQueued(t *testing.T) {
	_, c := connectLimitedSteward(t)
	q, err := NewOfflineQueue(OfflineQueueConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	c.mu.Lock()
	c.offlineQueue = q
	c.mu.Unlock()

	err = c.publishEventWithQueue(t.Context(), limitEvent("oversized", controlplaneInterfaces.MaxMessageBytes))

	require.ErrorIs(t, err, controlplaneInterfaces.ErrMessageTooLarge)
	assert.Zero(t, q.Len())
}

func TestDrainOfflineQueue_DropsAnOversizedEventAndGoesOn(t *testing.T) {
	ctl, c := connectLimitedSteward(t)
	connection, ok := ctl.reg.Get(limitStewardID)
	require.True(t, ok)

	before, err := NewOfflineQueue(OfflineQueueConfig{Dir: t.TempDir(), Logger: newTestLogger(t)})
	require.NoError(t, err)
	require.True(t, before.Enqueue(limitEvent("oversized", controlplaneInterfaces.MaxMessageBytes)))
	require.True(t, before.Enqueue(limitEvent("normal", 10)))
	q := reloadQueue(t, before)
	require.Equal(t, 2, q.Len(), "the queue on disk holds both events")
	c.mu.Lock()
	c.offlineQueue = q
	c.mu.Unlock()

	c.drainOfflineQueue(t.Context())

	assert.Zero(t, q.Len())
	assert.Equal(t, "normal", nextEventOfType(t, ctl, cpTypes.EventError).ID)
	require.NoError(t, c.publishEventWithQueue(t.Context(), limitEvent("after", 10)))
	assert.Equal(t, "after", nextEventOfType(t, ctl, cpTypes.EventError).ID)
	still, ok := ctl.reg.Get(limitStewardID)
	require.True(t, ok)
	assert.Same(t, connection, still, "the control stream is the one from before")
	assert.Zero(t, reloadQueue(t, q).Len(), "the queue on disk is empty")
}

// storeSetAtTheLimit gives c more fragments than fit and returns those it stored.
func storeSetAtTheLimit(t *testing.T, c *TransportClient) []*commonpb.Fragment {
	t.Helper()
	all := append(blobFragments(t, "sweepkind", 80, 90_000),
		mustTestFragment(t, hostOSFragmentID, map[string]interface{}{"os": "linux"}))
	c.setCurrentDNAFragments(all)
	stored := requireBoundedStoredSet(t, c, len(all))
	require.Greater(t, encodedSetBytes(stored), maxStoredFragmentsEncodedBytes-200_000)
	return stored
}

// serveDNASync has the real DNA handler of the controller answer on ctl.
func serveDNASync(t *testing.T, ctl *reportOnlyController) *service.ControllerService {
	t.Helper()
	fleetCfg := fleetStorage.DefaultConfig()
	fleetCfg.DataDir = t.TempDir()
	fleetCfg.EnableDeduplication = false
	fleet, err := fleetStorage.NewManager(fleetCfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fleet.Close() })
	svc := service.NewControllerServiceWithStorage(logging.NewNoopLogger(), fleet)
	require.NoError(t, svc.RegisterSteward(limitStewardID, "tenant-limit", "localhost:4433", "connected"))
	ctl.dnaHandler.Store(controllerTransport.NewDNAHandler(logging.NewNoopLogger(), tenantqueue.NewTenantQueue(), svc))
	return svc
}

// A full sync also carries the drift records. Those that do not fit, or that the
// controller never takes, must not cost the facts.
func TestSyncDNAFull_SetAtTheLimitIsAccepted(t *testing.T) {
	ctl, c := connectLimitedSteward(t)
	svc := serveDNASync(t, ctl)
	for _, size := range append(slices.Repeat([]int{60_000}, 20), 500_000) {
		c.driftDiffs.Append(&commonpb.DriftDiffRecord{FragmentID: "file:/etc/managed",
			Fields: []*commonpb.DriftDiffField{{Attribute: "content", Actual: strings.Repeat("x", size)}}})
	}

	stored := storeSetAtTheLimit(t, c)

	ctx, cancel := context.WithTimeout(t.Context(), liveWait)
	defer cancel()
	require.NoError(t, c.handleSyncDNACommand(ctx,
		&cpTypes.Command{ID: "sync-limit", Type: cpTypes.CommandSyncDNA, StewardID: limitStewardID}))

	record, err := svc.GetStewardDNA(ctx, &controllerpb.StewardRequest{StewardId: limitStewardID})
	require.NoError(t, err)
	assert.ElementsMatch(t, fragmentIDs(stored), fragmentIDs(record.GetFragments()))
	assert.Equal(t, storedRoot(c), rootOf(t, record.GetFragments()), "the heartbeat has the root of the stored record")
	var size int
	for _, f := range record.GetFragments() {
		size += proto.Size(&commonpb.Fragment{CanonicalBytes: f.GetCanonicalBytes()})
	}
	assert.Greater(t, size, 5*1024*1024, "the controller stored the state, not only the ids")
}

func TestTriggerObserveSweep_RequestWithLargeStateArrives(t *testing.T) {
	ctl, c := connectLimitedSteward(t)
	attributes := map[string]string{"os": "linux"}
	for i := range 24 {
		attributes[fmt.Sprintf("/srv/large-%02d.content", i)] = strings.Repeat("x", 400*1024)
	}
	c.setCurrentDNAFromAttrs(attributes)

	c.triggerObserveSweep(t.Context())

	event := nextEventOfType(t, ctl, cpTypes.EventObserveSweepRequest)
	baseline, ok := event.Details["baseline_dna"].(map[string]interface{})
	require.True(t, ok, "the control plane gives the controller the JSON decoded")
	assert.Equal(t, "linux", baseline["os"])
	assert.Less(t, len(baseline), len(attributes))
}

func TestReportLeftOut_ReachesTheController(t *testing.T) {
	ctl, c := connectLimitedSteward(t)
	require.Eventually(t, func() bool { return c.EnqueueLog(&transportpb.LogEntry{Message: "probe"}) },
		liveWait, 10*time.Millisecond, "the log stream is set up")

	storeSetAtTheLimit(t, c)

	timeout := time.After(liveWait)
	for {
		select {
		case entry := <-ctl.logs:
			if entry.GetMessage() == fragmentsLeftOutMessage {
				assert.Equal(t, limitStewardID, entry.GetStewardId())
				assert.Equal(t, "81", entry.GetFields()["fragment_count"])
				assert.NotContains(t, fmt.Sprint(entry.GetFields()), "sweepkind")
				return
			}
		case <-timeout:
			require.FailNow(t, "the controller got no report")
		}
	}
}

func TestBoundDriftRecords_NewestStay(t *testing.T) {
	record := func(c string, size int) []byte { return []byte(strings.Repeat(c, size)) }
	old, large, newer, newest := record("a", 300), record("b", maxDriftRecordBytes+1), record("c", 300), record("d", 300)
	all := [][]byte{old, large, newer, newest}

	const two = 2 * (400 + len(`"",`)) // 300 bytes are 400 in base64
	assert.Equal(t, [][]byte{newer, newest}, boundDriftRecords(all, two))
	assert.Equal(t, [][]byte{newest}, boundDriftRecords(all, two-1))
	assert.Equal(t, [][]byte{old, newer, newest}, boundDriftRecords(all, 1<<20), "only the one above the controller's limit goes")
	assert.Empty(t, boundDriftRecords(all, -1))

	big := record("e", 900)
	assert.Equal(t, [][]byte{newest}, boundDriftRecords([][]byte{old, big, newest}, 900),
		"no record stays that is older than one without room")
}

func TestBoundAttributes_CountsTheEncodedSize(t *testing.T) {
	// "<<<<" is the largest in JSON, though not the longest.
	attributes := map[string]string{"a": "x", "b": "", `"`: "yy", "c": "<<<<", "d": strings.Repeat("z", 20)}
	encodedLen := func(m map[string]string) int {
		b, err := json.Marshal(m)
		require.NoError(t, err)
		return len(b)
	}
	want := maps.Clone(attributes)
	for _, next := range []string{"c", "d", `"`, "a", "b"} {
		limit := encodedLen(want)
		kept, err := boundAttributes(attributes, limit)
		require.NoError(t, err)
		assert.Equal(t, want, kept, "what has exactly the limit fits")

		delete(want, next)
		kept, err = boundAttributes(attributes, limit-1)
		require.NoError(t, err)
		assert.Equal(t, want, kept, "one byte less leaves out the largest")
	}
}

func TestMarshalBaseline_FillsTheRequestUpToTheLimit(t *testing.T) {
	const valueBytes = 200 * 1024
	for name, test := range map[string]struct {
		char    string
		encoded int
	}{
		"plain text":       {"x", 1},
		"quotes":           {`"`, 2},
		"escaped for HTML": {"<", 6},
		"control":          {"\x00", 6},
		"not UTF-8":        {"\xff", 6},
	} {
		t.Run(name, func(t *testing.T) {
			attributes := map[string]string{"os": "linux"}
			for i := range 50 {
				attributes[fmt.Sprintf("/srv/large-%02d.content", i)] = strings.Repeat(test.char, valueBytes)
			}

			baseline, err := marshalBaseline(attributes)

			require.NoError(t, err)
			assert.LessOrEqual(t, len(baseline), maxStoredFragmentsEncodedBytes)
			assert.Greater(t, len(baseline), maxStoredFragmentsEncodedBytes-test.encoded*valueBytes-100,
				"no further value fits")
			var got map[string]string
			require.NoError(t, json.Unmarshal(baseline, &got))
			assert.Equal(t, "linux", got["os"])
		})
	}
}
