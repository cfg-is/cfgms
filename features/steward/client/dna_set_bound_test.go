// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests of the size limit of the stored host fragment set: one control message and
// one full sync must each be able to carry it.
package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/execution"
	dpTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// sizedFragment returns a fragment with size canonical bytes.
func sizedFragment(id string, size int) *commonpb.Fragment {
	canonical := bytes.Repeat([]byte{'x'}, size)
	return &commonpb.Fragment{FragmentId: id, Authority: "test",
		CanonicalBytes: canonical, FragmentHash: pkgdna.FragmentHash(canonical)}
}

// blobFragments returns count canonical fragments, each with a value of size bytes,
// with the ids prefix-01, prefix-02 and so on.
func blobFragments(t *testing.T, prefix string, count, size int) []*commonpb.Fragment {
	t.Helper()
	fragments := make([]*commonpb.Fragment, count)
	for i := range fragments {
		fragments[i] = mustTestFragment(t, fmt.Sprintf("%s-%02d", prefix, i+1),
			map[string]interface{}{"blob": strings.Repeat("x", size)})
	}
	return fragments
}

func fragmentIDs(fragments []*commonpb.Fragment) []string {
	ids := make([]string, len(fragments))
	for i, f := range fragments {
		ids[i] = f.GetFragmentId()
	}
	return ids
}

func encodedSetBytes(fragments []*commonpb.Fragment) int {
	total := 0
	for _, f := range fragments {
		total += encodedFragmentBytes(f)
	}
	return total
}

// requireBoundedStoredSet checks that the stored set of c is a part of all of them
// that fits, that it holds host:os and that the aggregate root is over exactly it.
// It returns the stored set.
func requireBoundedStoredSet(t *testing.T, c *TransportClient, all int) []*commonpb.Fragment {
	t.Helper()
	stored := c.storedHostFragments()
	require.NotEmpty(t, stored)
	assert.Less(t, len(stored), all, "a part of the set is left out")
	assert.LessOrEqual(t, encodedSetBytes(stored), maxStoredFragmentsEncodedBytes)
	assert.Contains(t, fragmentIDs(stored), hostOSFragmentID)
	assert.Equal(t, rootOf(t, stored), storedRoot(c))
	return stored
}

func TestBoundFragmentSet_SetThatFitsIsUnchanged(t *testing.T) {
	fragments := []*commonpb.Fragment{sizedFragment("b", 300), sizedFragment("host:os", 100), sizedFragment("a", 200)}

	kept, leftOut := boundFragmentSet(fragments, encodedSetBytes(fragments))

	assert.Equal(t, fragments, kept)
	assert.Empty(t, leftOut)
}

func TestBoundFragmentSet_LeavesOutTheLeastNeededAndOfTheseTheLargest(t *testing.T) {
	// The more a fragment is needed, the larger it is here: its rank must win
	// over its size.
	fragments := []*commonpb.Fragment{
		sizedFragment("plain-mid", 500),
		sizedFragment("cluster:small", 2000),
		sizedFragment("host:os", 5000),
		sizedFragment("plain-big", 1000),
		sizedFragment("host:cpu", 4000),
		sizedFragment("plain-small", 100),
		sizedFragment("cluster:big", 3000),
	}
	size := make(map[string]int)
	for _, f := range fragments {
		size[f.GetFragmentId()] = encodedFragmentBytes(f)
	}
	// Each step makes the limit the size of the set that is to stay.
	order := []string{"plain-big", "plain-mid", "plain-small", "cluster:big", "cluster:small", "host:cpu"}
	limit := encodedSetBytes(fragments)
	for step := range order {
		gone := order[:step+1]
		limit -= size[order[step]]

		kept, leftOut := boundFragmentSet(fragments, limit)

		assert.ElementsMatch(t, gone, leftOut, "limit of step %d", step)
		assert.Equal(t, slices.DeleteFunc(fragmentIDs(fragments), func(id string) bool { return slices.Contains(gone, id) }),
			fragmentIDs(kept), "the kept fragments keep their order")
	}
}

func TestBoundFragmentSet_OneLargeFragmentGoesSoThatMoreStay(t *testing.T) {
	// The large one sorts first by id.
	fragments := []*commonpb.Fragment{sizedFragment("a-large", 3000),
		sizedFragment("b", 900), sizedFragment("c", 900), sizedFragment("d", 900)}
	limit := encodedSetBytes(fragments[1:])
	require.LessOrEqual(t, encodedFragmentBytes(fragments[0]), limit, "the large one would fit alone")

	_, leftOut := boundFragmentSet(fragments, limit)

	assert.Equal(t, []string{"a-large"}, leftOut)
}

func TestBoundFragmentSet_SameFragmentsInAnyOrderGiveTheSameSet(t *testing.T) {
	var fragments []*commonpb.Fragment
	for i := range 8 {
		fragments = append(fragments, sizedFragment(fmt.Sprintf("equal-%d", i), 1000))
	}
	fragments = append(fragments, sizedFragment("host:os", 1000), sizedFragment("small", 10))
	limit := 5 * encodedFragmentBytes(fragments[0])

	var wantIDs []string
	var wantRoot string
	random := rand.New(rand.NewSource(1)) // #nosec G404 -- a fixed order of test data
	for round := range 30 {
		shuffled := slices.Clone(fragments)
		random.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		kept, _ := boundFragmentSet(shuffled, limit)
		ids := slices.Sorted(slices.Values(fragmentIDs(kept)))
		if round == 0 {
			wantIDs, wantRoot = ids, rootOf(t, kept)
			require.Less(t, len(wantIDs), len(fragments))
		}
		require.Equal(t, wantIDs, ids)
		require.Equal(t, wantRoot, rootOf(t, kept))
	}
}

func TestEncodedFragmentBytes_IsAnUpperBoundOfBothWireForms(t *testing.T) {
	ids := []string{
		"plain",
		strings.Repeat(`\`, 200),
		strings.Repeat(`"`, 200),
		strings.Repeat("\x00\x01\x1f\n\t", 40),
		strings.Repeat("é漢\U0001F600\u2028", 40),
		strings.Repeat("<>&", 60),
	}
	base := sizedFragment("base", 1)
	eventLen := func(fragments ...*commonpb.Fragment) int {
		payload, err := marshalFragmentsToJSONString(fragments)
		require.NoError(t, err)
		return len(payload)
	}
	syncLen := func(fragments ...*commonpb.Fragment) int {
		var encoded [][]byte
		for _, f := range fragments {
			b, err := proto.Marshal(f)
			require.NoError(t, err)
			encoded = append(encoded, b)
		}
		payload, err := json.Marshal(&dpTypes.DNATransfer{FragmentBytes: encoded})
		require.NoError(t, err)
		return len(payload)
	}
	for _, size := range []int{0, 1, 2, 3, 1000, 300000} {
		for i, id := range ids {
			for _, authority := range []string{"", id} {
				f := sizedFragment(id, size)
				f.Authority = authority
				bound := encodedFragmentBytes(f)
				assert.GreaterOrEqual(t, bound, eventLen(base, f)-eventLen(base), "event, id %d, size %d", i, size)
				assert.GreaterOrEqual(t, bound, syncLen(base, f)-syncLen(base), "full sync, id %d, size %d", i, size)
			}
		}
	}

	large := sizedFragment("large", 300000)
	actual := eventLen(large) - len("[]")
	assert.LessOrEqual(t, encodedFragmentBytes(large), actual+actual/100, "the bound must not cost facts")
}

func TestStoredFragments_HostReadIsBounded(t *testing.T) {
	c := &TransportClient{logger: logging.NewNoopLogger()}
	all := append(blobFragments(t, "module", 20, 500_000),
		mustTestFragment(t, hostOSFragmentID, map[string]interface{}{"os": "linux"}))

	c.setCurrentHostDNAFragments(all)

	stored := requireBoundedStoredSet(t, c, len(all))
	assert.Len(t, c.moduleFragmentIDs, len(stored)-1, "only stored fragments count as read from the executor")
}

func TestStoredFragments_ObserveSweepIsBounded(t *testing.T) {
	c := &TransportClient{logger: logging.NewNoopLogger()}
	all := append(blobFragments(t, "sweepkind", 80, 90_000),
		mustTestFragment(t, hostOSFragmentID, map[string]interface{}{"os": "linux"}),
		mustTestFragment(t, "host:cpu", map[string]interface{}{"cpu": "a"}))

	c.setCurrentDNAFragments(all)

	stored := requireBoundedStoredSet(t, c, len(all))
	assert.Contains(t, fragmentIDs(stored), "host:cpu")
	assert.Greater(t, encodedSetBytes(stored), maxStoredFragmentsEncodedBytes-200_000, "the set is filled up to the limit")
}

// The path of a monitor event: the module state of a real executor that manages
// more file content than one message holds.
func TestStoredFragments_ModuleChangeIsBounded(t *testing.T) {
	const files, fileBytes = 24, 400 * 1024
	dir := t.TempDir()
	cfg := stewardconfig.StewardConfig{}
	for i := range files {
		path := filepath.ToSlash(filepath.Join(dir, fmt.Sprintf("large-%02d.txt", i)))
		content := strings.Repeat(string(rune('a'+i)), fileBytes)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		cfg.Resources = append(cfg.Resources, stewardconfig.ResourceConfig{
			Name: fmt.Sprintf("large-%02d", i), Module: "file",
			Config: map[string]interface{}{"path": path, "content": content, "allowed_base_path": filepath.ToSlash(dir)},
		})
	}
	executor, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	t.Cleanup(func() { executor.Close(t.Context()) })
	require.Equal(t, files, executor.ExecuteConfiguration(t.Context(), cfg).SuccessfulCount)
	require.Greater(t, encodedSetBytes(executor.CollectModuleFragments(t.Context())), maxStoredFragmentsEncodedBytes)

	c, _ := newClientWithOfflineQueue(t)
	capture := newEventCapture()
	c.controlPlane = capture
	c.configExecutor = executor
	c.setCurrentHostDNAFragments([]*commonpb.Fragment{
		mustTestFragment(t, hostOSFragmentID, map[string]interface{}{"os": "linux"})})

	sent, err := c.publishModuleChange(t.Context())
	require.NoError(t, err)
	require.True(t, sent)

	stored := requireBoundedStoredSet(t, c, files+1)
	require.Greater(t, len(stored), 1, "the files that fit are stored")
	events := drainEvents(capture.events)
	require.Len(t, events, 1)
	assert.Equal(t, fragmentIDs(stored), fragmentIDs(eventDNAFragments(t, events[0])))
}

func TestBoundStoredFragments_WarnsWhenOtherFragmentsAreLeftOut(t *testing.T) {
	log := logging.NewCapturingLogger()
	c := &TransportClient{logger: log}
	large := blobFragments(t, "secret-name", 20, 500_000)
	other := blobFragments(t, "other-name", 20, 500_000)
	bound := func(fragments []*commonpb.Fragment) {
		_, report := c.boundStoredFragments(fragments)
		report()
	}
	warnings := func() int { return len(log.WarnMessages) }

	bound(large[:2])
	require.Zero(t, warnings(), "a set that fits is not reported")
	bound(large)
	require.Equal(t, 1, warnings())
	bound(large)
	reversed := slices.Clone(large)
	slices.Reverse(reversed)
	bound(reversed)
	require.Equal(t, 1, warnings(), "the same fragments are left out")
	bound(other)
	require.Equal(t, 2, warnings(), "other fragments are left out")
	bound(large[:2])
	bound(other)
	require.Equal(t, 3, warnings(), "left out again after a set that fitted")

	// The same two are left out also when the larger of them is now the other one.
	const mib = 1024 * 1024
	bound([]*commonpb.Fragment{sizedFragment("a", 6*mib), sizedFragment("b", 7*mib)})
	require.Equal(t, 4, warnings())
	bound([]*commonpb.Fragment{sizedFragment("a", 7*mib), sizedFragment("b", 6*mib)})
	require.Equal(t, 4, warnings(), "only the sizes changed")

	_, leftOut := boundFragmentSet(large, maxStoredFragmentsEncodedBytes)
	assert.Equal(t, logging.LogEntry{
		"fragment_count":    len(large),
		"left_out":          len(leftOut),
		"max_encoded_bytes": maxStoredFragmentsEncodedBytes,
	}, log.WarnEntries[0])
	assert.NotContains(t, fmt.Sprint(log.WarnMessages, log.WarnEntries), "-name", "no fragment id is logged")
}
