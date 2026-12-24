// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package timeseries

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LogStoreContract verifies a LogStore. open returns a store with the given limits
// and closes it when the test ends. Steward ids are unique per call, so the store need
// not be empty and may be the same one each time. Every provider runs it.
func LogStoreContract(t *testing.T, open func(t *testing.T, limits LogLimits) LogStore) {
	t.Helper()
	c := &logContract{open: open, suffix: fmt.Sprintf("%d", time.Now().UnixNano()), now: time.Now().UTC().Truncate(time.Microsecond)}
	for _, test := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"round trip", c.roundTrip},
		{"text a database cannot hold", c.hostileText},
		{"hostile times and sequences", c.hostileTimes},
		{"duplicates", c.duplicates},
		{"duplicates of two tenants", c.duplicatesAcrossTenants},
		{"order and limit", c.orderAndLimit},
		{"filters", c.filters},
		{"through", c.through},
		{"unknown steward", c.unknownSteward},
		{"entry limit", c.entryLimit},
		{"entry limit of one", c.entryLimitOfOne},
		{"byte limit", c.byteLimit},
		{"entries over the byte limit", c.oversized},
		{"age limit", c.ageLimit},
		{"age limit of held records", c.expiresWhileHeld},
		{"limits remove the oldest of every tenant", c.limitAcrossTenants},
		{"limit within one time", c.limitWithinOneTime},
		{"batch over the limit", c.oversizedBatch},
		{"lowered limits reach every source", c.loweredLimits},
		{"invalid batches", c.invalidBatches},
		{"invalid queries", c.invalidQueries},
		{"concurrent appends", c.concurrentAppends},
		{"two stores on the same data", c.twoStores},
		{"cancelled context", c.cancelledContext},
	} {
		t.Run(test.name, test.run)
	}
}

// LogStoreDurabilityContract verifies that logs survive a close. For the same t, open
// must return a store on the same data each time.
func LogStoreDurabilityContract(t *testing.T, open func(t *testing.T, limits LogLimits) LogStore) {
	t.Helper()
	c := &logContract{suffix: fmt.Sprintf("%d", time.Now().UnixNano()), now: time.Now().UTC().Truncate(time.Microsecond)}
	id := c.steward("durable")
	want := c.entries(3, func(i int, e *LogEntry) { e.Fields = map[string]string{"n": fmt.Sprint(i)} })

	first := open(t, DefaultLogLimits())
	require.NoError(t, first.Append(context.Background(), LogBatch{
		StewardID: id, Entries: want, Through: map[LogSource]time.Time{LogSourceSteward: c.now}}))
	before := c.status(t, first, id)
	require.NoError(t, first.Close())

	second := open(t, DefaultLogLimits())
	assert.Equal(t, newest(want), c.query(t, second, LogQuery{StewardID: id}))
	assert.Equal(t, before, c.status(t, second, id))
	c.append(t, second, id, want...)
	assert.Equal(t, before, c.status(t, second, id), "a record sent again after a restart is a duplicate")
}

type logContract struct {
	open   func(t *testing.T, limits LogLimits) LogStore
	suffix string
	now    time.Time
}

func (c *logContract) steward(name string) string { return "log-" + name + "-" + c.suffix }

// entry is a record with an identity, written seq seconds after a fixed start.
func (c *logContract) entry(seq uint64) LogEntry {
	return LogEntry{
		TenantID: "tenant-a", Source: LogSourceSteward, Kind: LogKindEntry, Epoch: "epoch", Seq: seq,
		Time: c.now.Add(-time.Hour + time.Duration(seq)*time.Second), Received: c.now, // #nosec G115 -- small test numbers
		Level: "info", Component: "component", Message: fmt.Sprintf("message %06d", seq),
	}
}

func (c *logContract) entries(n int, change func(i int, e *LogEntry)) []LogEntry {
	entries := make([]LogEntry, n)
	for i := range entries {
		entries[i] = c.entry(uint64(i)) // #nosec G115 -- small test numbers
		if change != nil {
			change(i, &entries[i])
		}
	}
	return entries
}

func (c *logContract) append(t *testing.T, store LogStore, stewardID string, entries ...LogEntry) {
	t.Helper()
	require.NoError(t, store.Append(context.Background(), LogBatch{StewardID: stewardID, Entries: entries}))
}

// query runs q, with the largest limit when it has none.
func (c *logContract) query(t *testing.T, store LogStore, q LogQuery) []LogEntry {
	t.Helper()
	if q.Limit == 0 {
		q.Limit = MaxLogQueryLimit
	}
	entries, err := store.Query(context.Background(), q)
	require.NoError(t, err)
	return entries
}

func (c *logContract) status(t *testing.T, store LogStore, stewardID string) map[LogSource]LogSourceStatus {
	t.Helper()
	status, err := store.Status(context.Background(), stewardID)
	require.NoError(t, err)
	return status
}

// requireWithin checks one source against the limits, and its counters against the
// records that are held. The source must hold no more than one query returns.
func (c *logContract) requireWithin(t *testing.T, store LogStore, stewardID string, source LogSource, limits LogLimits) (LogSourceStatus, []LogEntry) {
	t.Helper()
	held := c.query(t, store, LogQuery{StewardID: stewardID, Sources: []LogSource{source}})
	status := c.status(t, store, stewardID)[source]
	require.LessOrEqual(t, status.Entries, limits.MaxEntries)
	require.LessOrEqual(t, status.Bytes, limits.MaxBytes)
	require.Equal(t, int64(len(held)), status.Entries, "the entry counter must equal the records")
	require.Equal(t, totalSize(held), status.Bytes, "the byte counter must equal the records")
	return status, held
}

func totalSize(entries []LogEntry) int64 {
	var size int64
	for _, e := range entries {
		size += LogEntrySize(e)
	}
	return size
}

func messages(entries []LogEntry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Message)
	}
	return out
}

// newest returns entries that are in the order of their time, newest first.
func newest(entries []LogEntry) []LogEntry {
	entries = slices.Clone(entries)
	slices.Reverse(entries)
	return entries
}

func (c *logContract) roundTrip(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("round-trip")
	zone := time.FixedZone("test", 5*3600+1800)
	full := LogEntry{
		TenantID: "root/msp-a/client-1", Source: LogSourceEvent, Kind: LogKindGap, Epoch: "e-1", Seq: 7,
		Time:     time.Date(2026, 1, 2, 3, 4, 5, 123456789, zone),
		Received: time.Date(c.now.Year(), c.now.Month(), c.now.Day(), 0, 0, 0, 987654321, zone),
		Level:    "warn", Component: "módulo/файл", CorrelationID: "corr-1",
		Message: "line one\nline two\r\n\ttab \"quoted\" 'single' \\ {a,b} NULL 日本語 \U0001F600 <&>",
		Fields:  map[string]string{"": "empty name", "empty": "", "ключ": "значение\n\"x\"", "json": `{"a":[1]}`},
	}
	bare := LogEntry{TenantID: "t", Source: LogSourceSteward, Kind: LogKindEntry, Time: c.now, Received: c.now, Fields: map[string]string{}}
	c.append(t, store, id, full, bare)

	got := c.query(t, store, LogQuery{StewardID: id, Sources: []LogSource{LogSourceEvent}})
	require.Len(t, got, 1)
	want := full
	want.Time, want.Received = full.Time.UTC().Truncate(time.Microsecond), full.Received.UTC().Truncate(time.Microsecond)
	assert.Equal(t, want, got[0])
	assert.Equal(t, time.UTC, got[0].Time.Location())

	got = c.query(t, store, LogQuery{StewardID: id, Sources: []LogSource{LogSourceSteward}})
	require.Len(t, got, 1)
	assert.Empty(t, got[0].Fields)
	got[0].Fields = bare.Fields
	assert.Equal(t, bare, got[0])

	status := c.status(t, store, id)
	assert.Equal(t, LogSourceStatus{Entries: 1, Bytes: LogEntrySize(full)}, status[LogSourceEvent])
	assert.Equal(t, LogSourceStatus{Entries: 1, Bytes: LogEntrySize(bare)}, status[LogSourceSteward])
	assert.Len(t, status, 2)
}

func (c *logContract) hostileText(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("text")
	hostile := "a\x00b\xff\xfec"
	e := c.entry(1)
	e.Level, e.Component, e.Message, e.CorrelationID = hostile, hostile, hostile, hostile
	e.Fields = map[string]string{hostile: hostile}
	c.append(t, store, id, e)

	want := StorableLogText(hostile)
	require.Equal(t, "a\uFFFDb\uFFFDc", want)
	got := c.query(t, store, LogQuery{StewardID: id, Levels: []string{hostile}, Components: []string{hostile}})
	require.Len(t, got, 1)
	assert.Equal(t, []string{want, want, want, want}, []string{got[0].Level, got[0].Component, got[0].Message, got[0].CorrelationID})
	assert.Equal(t, map[string]string{want: want}, got[0].Fields)
	c.requireWithin(t, store, id, LogSourceSteward, DefaultLogLimits())
}

func (c *logContract) hostileTimes(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("times")
	times := []time.Time{
		time.Date(1, 1, 1, 0, 0, 0, 1000, time.UTC),
		time.Date(1969, 12, 31, 23, 59, 59, 999999000, time.UTC),
		c.now, c.now,
		time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC),
	}
	seqs := []uint64{0, 1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64}
	var want []LogEntry
	for i := range times {
		e := c.entry(0)
		e.Time, e.Seq, e.Message = times[i], seqs[i], fmt.Sprint(i)
		want = append(want, e)
	}
	c.append(t, store, id, want...)
	assert.Equal(t, newest(want), c.query(t, store, LogQuery{StewardID: id}))

	everything := LogQuery{StewardID: id, Since: time.Unix(math.MinInt64/4, 0), Until: time.Unix(math.MaxInt64/4, 0)}
	assert.Len(t, c.query(t, store, everything), len(want), "a bound out of range is before or after every record")
	assert.Equal(t, []string{"1", "0"}, messages(c.query(t, store, LogQuery{StewardID: id, Until: time.Unix(0, 0)})))
}

func (c *logContract) duplicates(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("duplicates")
	first, again := c.entry(1), c.entry(1)
	again.Message, again.Time, again.TenantID = "sent again", again.Time.Add(time.Minute), "tenant-b"
	c.append(t, store, id, first, again)
	c.append(t, store, id, again, c.entry(2))
	assert.Equal(t, []LogEntry{c.entry(2), first}, c.query(t, store, LogQuery{StewardID: id}))

	// Each part of the identity makes another record.
	kind, source, epoch := c.entry(1), c.entry(1), c.entry(1)
	kind.Kind, source.Source, epoch.Epoch = LogKindGap, LogSourceLauncher, "epoch-2"
	c.append(t, store, id, kind, source, epoch)
	assert.Len(t, c.query(t, store, LogQuery{StewardID: id}), 5)
	c.append(t, store, c.steward("duplicates-other"), first)
	assert.Len(t, c.query(t, store, LogQuery{StewardID: c.steward("duplicates-other")}), 1)

	anonymous := c.entry(1)
	anonymous.Epoch = ""
	c.append(t, store, id, anonymous, anonymous)
	c.append(t, store, id, anonymous)
	assert.Len(t, c.query(t, store, LogQuery{StewardID: id}), 8, "a record without an epoch is always stored")
	c.requireWithin(t, store, id, LogSourceSteward, DefaultLogLimits())
}

func (c *logContract) duplicatesAcrossTenants(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("duplicates-tenants")
	other, first, again := c.entry(0), c.entry(1), c.entry(1)
	first.TenantID, again.Message = "tenant-b", "sent again"
	c.append(t, store, id, other, first, again)
	assert.Equal(t, []LogEntry{first, other}, c.query(t, store, LogQuery{StewardID: id}))
}

func (c *logContract) orderAndLimit(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("order")
	entries := c.entries(9, func(i int, e *LogEntry) {
		// Three times, three records each, spread over the sources.
		e.Time = c.now.Add(time.Duration(i/3) * time.Millisecond)
		e.Source = []LogSource{LogSourceSteward, LogSourceLauncher, LogSourceEvent}[i%3]
	})
	shuffled := []LogEntry{}
	for _, i := range []int{4, 0, 8, 2, 6, 1, 7, 3, 5} {
		shuffled = append(shuffled, entries[i])
	}
	c.append(t, store, id, shuffled[:5]...)
	c.append(t, store, id, shuffled[5:]...)

	want := messages(newest(entries))
	assert.Equal(t, want, messages(c.query(t, store, LogQuery{StewardID: id})))
	for _, limit := range []int{1, 4, 9} {
		assert.Equal(t, want[:limit], messages(c.query(t, store, LogQuery{StewardID: id, Limit: limit})))
	}
}

func (c *logContract) filters(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("filters")
	entries := c.filterEntries()
	c.append(t, store, id, entries...)
	c.append(t, store, c.steward("filters-other"), entries...)

	for name, q := range filterQueries(entries) {
		t.Run(name, func(t *testing.T) {
			q.StewardID = id
			want := []LogEntry{}
			for _, e := range newest(entries) {
				if matches(q, e) {
					want = append(want, e)
				}
			}
			assert.Equal(t, messages(want), messages(c.query(t, store, q)))
			q.Limit = 2
			assert.Equal(t, messages(want[:min(2, len(want))]), messages(c.query(t, store, q)))
		})
	}
}

// filterEntries are records that mix the values of every field that a query filters.
func (c *logContract) filterEntries() []LogEntry {
	return c.entries(48, func(i int, e *LogEntry) {
		e.TenantID = []string{"tenant-a", "tenant-b", "tenant-c"}[i%3]
		e.Source = []LogSource{LogSourceSteward, LogSourceLauncher, LogSourceEvent}[i/3%3]
		e.Kind = []LogKind{LogKindEntry, LogKindGap}[i%2]
		e.Level = []string{"info", "error"}[i/2%2]
		e.Component = []string{"dna", "transport", ""}[i/5%3]
	})
}

// filterQueries has a query for every filter.
func filterQueries(entries []LogEntry) map[string]LogQuery {
	return map[string]LogQuery{
		"none":           {},
		"tenant":         {TenantIDs: []string{"tenant-b"}},
		"tenants":        {TenantIDs: []string{"tenant-b", "tenant-c", "tenant-x"}},
		"unknown tenant": {TenantIDs: []string{"tenant-x"}},
		"source":         {Sources: []LogSource{LogSourceLauncher}},
		"source twice":   {Sources: []LogSource{LogSourceEvent, LogSourceSteward, LogSourceEvent}},
		"unknown source": {Sources: []LogSource{"other"}},
		"kind":           {Kinds: []LogKind{LogKindGap}},
		"level":          {Levels: []string{"error"}},
		"components":     {Components: []string{"dna", ""}},
		"since":          {Since: entries[20].Time},
		"until":          {Until: entries[20].Time},
		"one time":       {Since: entries[20].Time, Until: entries[20].Time},
		"no time":        {Since: entries[21].Time, Until: entries[20].Time},
		"all": {TenantIDs: []string{"tenant-a", "tenant-b"}, Sources: []LogSource{LogSourceSteward, LogSourceEvent},
			Kinds: []LogKind{LogKindEntry}, Levels: []string{"info"}, Components: []string{"dna", "transport"},
			Since: entries[3].Time, Until: entries[40].Time},
	}
}

// matches is the meaning of a query, written without a database.
func matches(q LogQuery, e LogEntry) bool {
	return selects(q.TenantIDs, e.TenantID) && selects(q.Sources, e.Source) && selects(q.Kinds, e.Kind) &&
		selects(q.Levels, e.Level) && selects(q.Components, e.Component) &&
		(q.Since.IsZero() || !e.Time.Before(q.Since)) && (q.Until.IsZero() || !e.Time.After(q.Until))
}

func selects[T comparable](filter []T, value T) bool {
	return len(filter) == 0 || slices.Contains(filter, value)
}

func (c *logContract) through(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("through")
	set := func(through map[LogSource]time.Time) {
		t.Helper()
		require.NoError(t, store.Append(context.Background(), LogBatch{StewardID: id, Through: through}))
	}
	set(map[LogSource]time.Time{LogSourceSteward: c.now, LogSourceEvent: {}})
	assert.Equal(t, map[LogSource]LogSourceStatus{LogSourceSteward: {Through: c.now}}, c.status(t, store, id),
		"a batch without entries advances the time; a zero time says nothing")

	later := c.now.Add(time.Microsecond)
	set(map[LogSource]time.Time{LogSourceSteward: c.now.Add(-time.Hour), LogSourceLauncher: later})
	set(map[LogSource]time.Time{LogSourceLauncher: c.now})
	c.append(t, store, id, c.entry(1))
	status := c.status(t, store, id)
	assert.Equal(t, c.now, status[LogSourceSteward].Through)
	assert.Equal(t, int64(1), status[LogSourceSteward].Entries)
	assert.Equal(t, LogSourceStatus{Through: later}, status[LogSourceLauncher])

	set(map[LogSource]time.Time{LogSourceSteward: later})
	assert.Equal(t, later, c.status(t, store, id)[LogSourceSteward].Through)
}

func (c *logContract) unknownSteward(t *testing.T) {
	store := c.open(t, DefaultLogLimits())
	assert.Empty(t, c.query(t, store, LogQuery{StewardID: c.steward("unknown")}))
	assert.Empty(t, c.status(t, store, c.steward("unknown")))
}

// bystanders stores records of another steward and of another source, and returns a
// check that no limit touched them.
func (c *logContract) bystanders(t *testing.T, store LogStore, stewardID string, n int) func() {
	t.Helper()
	other := stewardID + "-other"
	c.append(t, store, other, c.entries(n, nil)...)
	c.append(t, store, stewardID, c.entries(n, func(_ int, e *LogEntry) { e.Source = LogSourceLauncher })...)
	return func() {
		t.Helper()
		for id, source := range map[string]LogSource{other: LogSourceSteward, stewardID: LogSourceLauncher} {
			status := c.status(t, store, id)[source]
			assert.Equal(t, int64(n), status.Entries)
			assert.Zero(t, status.RemovedThrough)
			assert.Len(t, c.query(t, store, LogQuery{StewardID: id, Sources: []LogSource{source}}), n)
		}
	}
}

// requireNewest checks that the newest of the appended entries are held, and that
// RemovedThrough is the time of the newest one that is not.
func requireNewest(t *testing.T, appended, held []LogEntry, status LogSourceStatus) {
	t.Helper()
	ordered := slices.Clone(appended)
	slices.SortStableFunc(ordered, func(a, b LogEntry) int { return b.Time.Compare(a.Time) })
	require.Equal(t, messages(ordered[:len(held)]), messages(held), "the oldest by time must go first")
	if len(held) == len(ordered) {
		require.Zero(t, status.RemovedThrough)
		return
	}
	require.Equal(t, ordered[len(held)].Time, status.RemovedThrough)
}

func (c *logContract) entryLimit(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxEntries = 20
	store, id := c.open(t, limits), c.steward("entry-limit")
	untouched := c.bystanders(t, store, id, 20)

	// The times go up and down, so a record that arrives late can be the oldest.
	all := c.entries(70, func(i int, e *LogEntry) { e.Time = c.now.Add(time.Duration(i*37%70) * time.Second) })
	var before []LogEntry
	for i := range all {
		c.append(t, store, id, all[i])
		status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
		require.GreaterOrEqual(t, len(held), min(i+1, 18), "no more than about a tenth is removed at once")
		require.Equal(t, i < 20, status.RemovedThrough.IsZero(), "nothing is removed before the limit is exceeded")
		oldest := held[len(held)-1].Time
		for _, e := range append(before, all[i]) {
			if !slices.Contains(messages(held), e.Message) {
				require.True(t, e.Time.Before(oldest), "the oldest by time must go first")
				require.False(t, e.Time.After(status.RemovedThrough))
			}
		}
		before = held
	}
	untouched()
}

func (c *logContract) entryLimitOfOne(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxEntries = 1
	store, id := c.open(t, limits), c.steward("entry-limit-one")
	for seq := range uint64(5) {
		c.append(t, store, id, c.entry(seq))
		_, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
		require.Len(t, held, 1)
	}
}

func (c *logContract) byteLimit(t *testing.T) {
	large := func(i int, e *LogEntry) { e.Message += strings.Repeat("x", 100+i%7*50) }
	all := c.entries(60, large)
	limits := DefaultLogLimits()
	limits.MaxBytes = totalSize(all) / 3
	store, id := c.open(t, limits), c.steward("byte-limit")
	untouched := c.bystanders(t, store, id, 5)
	for i := range all {
		c.append(t, store, id, all[i])
		status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
		requireNewest(t, all[:i+1], held, status)
		if !status.RemovedThrough.IsZero() {
			require.Greater(t, status.Bytes, limits.MaxBytes*7/10, "no more than about a tenth is removed at once")
		}
	}
	untouched()
}

func (c *logContract) oversized(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxBytes = 1000
	store, id := c.open(t, limits), c.steward("oversized")
	small, nearly, huge := c.entry(1), c.entry(2), c.entry(3)
	nearly.Message = strings.Repeat("x", int(limits.MaxBytes-LogEntrySize(nearly))+len(nearly.Message)-10)
	require.Greater(t, LogEntrySize(nearly), limits.MaxBytes*9/10)
	huge.Message = strings.Repeat("x", 1000)

	c.append(t, store, id, small)
	c.append(t, store, id, nearly)
	status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
	assert.Equal(t, []LogEntry{nearly}, held, "a record that is within the limit alone is kept")
	assert.Equal(t, small.Time, status.RemovedThrough)

	c.append(t, store, id, huge)
	status, held = c.requireWithin(t, store, id, LogSourceSteward, limits)
	assert.Empty(t, held)
	assert.Equal(t, huge.Time, status.RemovedThrough)
}

func (c *logContract) ageLimit(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxAge = time.Hour
	store, id := c.open(t, limits), c.steward("age-limit")
	untouched := c.bystanders(t, store, id, 5)

	// The age counts from Received: an old record that came just now stays, and one
	// from the future that came long ago goes.
	old, expired, fresh := c.entry(1), c.entry(2), c.entry(3)
	old.Time = c.now.AddDate(-20, 0, 0)
	expired.Time, expired.Received = c.now.AddDate(20, 0, 0), c.now.Add(-61*time.Minute)
	expired.TenantID = "tenant-b"
	c.append(t, store, id, old, expired, fresh)
	status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
	assert.Equal(t, []LogEntry{fresh, old}, held)
	assert.Equal(t, expired.Time, status.RemovedThrough)
	untouched()
}

// expiresWhileHeld checks that a record that expires while it is held is not
// returned, also before the next write removes it.
func (c *logContract) expiresWhileHeld(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxAge = 2 * time.Second
	store, id := c.open(t, limits), c.steward("age-limit-held")
	short := c.entry(1)
	short.Received = time.Now().Add(-limits.MaxAge + 500*time.Millisecond)
	c.append(t, store, id, short)
	require.Eventually(t, func() bool {
		return time.Now().After(short.Received.Add(limits.MaxAge))
	}, 10*time.Second, 50*time.Millisecond)
	assert.Empty(t, c.query(t, store, LogQuery{StewardID: id}))
	gone := map[LogSource]LogSourceStatus{LogSourceSteward: {RemovedThrough: short.Time}}
	assert.Equal(t, gone, c.status(t, store, id), "the status says what a query returns")
	require.NoError(t, store.Append(context.Background(), LogBatch{StewardID: id}))
	assert.Equal(t, gone, c.status(t, store, id))
}

func (c *logContract) limitAcrossTenants(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxEntries = 30
	store, id := c.open(t, limits), c.steward("limit-tenants")
	all := c.entries(100, func(i int, e *LogEntry) { e.TenantID = fmt.Sprintf("tenant-%d", i%4) })
	for batch := range slices.Chunk(all, 13) {
		c.append(t, store, id, batch...)
		c.requireWithin(t, store, id, LogSourceSteward, limits)
	}
	status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
	requireNewest(t, all, held, status)
}

// limitWithinOneTime makes a limit cut through records that have one time, and in pairs
// one sequence, and that belong to several tenants. Which record of a pair goes first is
// not defined, but the sequences that are held are the highest ones.
func (c *logContract) limitWithinOneTime(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxEntries = 30
	store, id := c.open(t, limits), c.steward("limit-one-time")
	all := c.entries(100, func(i int, e *LogEntry) {
		e.Time, e.Seq = c.now, uint64(i/2) // #nosec G115 -- small test numbers
		e.Kind = []LogKind{LogKindEntry, LogKindGap}[i%2]
		e.TenantID = fmt.Sprintf("tenant-%d", i%3)
	})
	stored := 0
	for batch := range slices.Chunk(all, 13) {
		c.append(t, store, id, batch...)
		stored += len(batch)
		status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
		require.GreaterOrEqual(t, len(held), min(stored, 27))
		distinct := map[string]bool{}
		for i, e := range held {
			require.Equal(t, uint64((stored-1-i)/2), e.Seq, "the lowest sequences must go first") // #nosec G115 -- small test numbers
			distinct[e.Message] = true
		}
		require.Len(t, distinct, len(held))
		require.Equal(t, stored > 30, status.RemovedThrough.Equal(c.now))
	}
}

func (c *logContract) oversizedBatch(t *testing.T) {
	limits := DefaultLogLimits()
	limits.MaxEntries = 1000
	store, id := c.open(t, limits), c.steward("oversized-batch")
	all := c.entries(20_000, nil)
	start := time.Now()
	c.append(t, store, id, all...)
	t.Logf("a batch of %d entries with a limit of %d took %s", len(all), limits.MaxEntries, time.Since(start))
	status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
	assert.GreaterOrEqual(t, len(held), 900)
	requireNewest(t, all, held, status)
}

func (c *logContract) loweredLimits(t *testing.T) {
	id := c.steward("lowered")
	limits := DefaultLogLimits()
	store := c.open(t, limits)
	c.append(t, store, id, c.entries(50, func(i int, e *LogEntry) {
		e.Source = []LogSource{LogSourceSteward, LogSourceLauncher}[i%2]
	})...)
	limits.MaxEntries = 10
	lowered := c.open(t, limits)
	if len(c.status(t, lowered, id)) == 0 {
		t.Log("each open gives another store: nothing to lower the limits of")
		return
	}
	event := c.entry(1)
	event.Source = LogSourceEvent
	c.append(t, lowered, id, event)
	for _, source := range []LogSource{LogSourceSteward, LogSourceLauncher, LogSourceEvent} {
		c.requireWithin(t, lowered, id, source, limits)
	}
}

// logContractContent stands for the text of a steward, which no error may repeat.
const logContractContent = "text-of-the-steward"

// invalidLogBatches turn a valid batch into one that must be refused.
var invalidLogBatches = map[string]func(b *LogBatch){
	"no steward":        func(b *LogBatch) { b.StewardID = "" },
	"long steward":      func(b *LogBatch) { b.StewardID = strings.Repeat("x", MaxLogIDLength+1) },
	"no tenant":         func(b *LogBatch) { b.Entries[1].TenantID = "" },
	"NUL in tenant":     func(b *LogBatch) { b.Entries[1].TenantID = logContractContent + "\x00" },
	"no source":         func(b *LogBatch) { b.Entries[1].Source = "" },
	"unknown source":    func(b *LogBatch) { b.Entries[1].Source = logContractContent },
	"unknown kind":      func(b *LogBatch) { b.Entries[1].Kind = logContractContent },
	"long epoch":        func(b *LogBatch) { b.Entries[1].Epoch = strings.Repeat(logContractContent, MaxLogIDLength) },
	"NUL in epoch":      func(b *LogBatch) { b.Entries[1].Epoch = logContractContent + "\x00" },
	"no time":           func(b *LogBatch) { b.Entries[1].Time = time.Time{} },
	"time before range": func(b *LogBatch) { b.Entries[1].Time = time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC) },
	"time after range":  func(b *LogBatch) { b.Entries[1].Time = time.Date(10_000, 1, 1, 0, 0, 0, 0, time.UTC) },
	"no received":       func(b *LogBatch) { b.Entries[1].Received = time.Time{} },
	"unknown through":   func(b *LogBatch) { b.Through = map[LogSource]time.Time{logContractContent: time.Now()} },
	"through too late":  func(b *LogBatch) { b.Through[LogSourceSteward] = time.Date(10_000, 1, 1, 0, 0, 0, 0, time.UTC) },
}

func (c *logContract) invalidBatches(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("invalid")
	for name, change := range invalidLogBatches {
		t.Run(name, func(t *testing.T) {
			entries := c.entries(2, func(_ int, e *LogEntry) { e.Message = logContractContent })
			batch := LogBatch{StewardID: id, Entries: entries, Through: map[LogSource]time.Time{LogSourceSteward: c.now}}
			change(&batch)
			err := store.Append(context.Background(), batch)
			require.ErrorIs(t, err, ErrInvalidLogEntry)
			assert.NotContains(t, err.Error(), logContractContent)
			assert.Empty(t, c.query(t, store, LogQuery{StewardID: id}), "nothing of the batch is stored")
			assert.Empty(t, c.status(t, store, id))
		})
	}
}

func (c *logContract) invalidQueries(t *testing.T) {
	store := c.open(t, DefaultLogLimits())
	for name, q := range map[string]LogQuery{
		"no steward":     {Limit: 1},
		"no limit":       {StewardID: "s"},
		"negative limit": {StewardID: "s", Limit: -1},
		"large limit":    {StewardID: "s", Limit: MaxLogQueryLimit + 1},
		"empty tenant":   {StewardID: "s", Limit: 1, TenantIDs: []string{"t", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			entries, err := store.Query(context.Background(), q)
			require.ErrorIs(t, err, ErrInvalidLogQuery)
			assert.Nil(t, entries)
		})
	}
	for _, id := range []string{"", "s\x00", strings.Repeat("s", MaxLogIDLength+1)} {
		_, err := store.Status(context.Background(), id)
		require.ErrorIs(t, err, ErrInvalidLogQuery)
	}
}

// requireConcurrently runs write for each writer at the same time.
func requireConcurrently(t *testing.T, writers int, write func(writer int) error) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for w := range writers {
		wg.Go(func() { errs[w] = write(w) })
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
}

// requireDistinct checks that a record that two writers sent is stored once.
func requireDistinct(t *testing.T, held []LogEntry) {
	t.Helper()
	seen := map[uint64]bool{}
	for _, e := range held {
		require.False(t, seen[e.Seq], "a record that two writers sent is stored once")
		seen[e.Seq] = true
	}
}

func (c *logContract) concurrentAppends(t *testing.T) {
	const writers, batches, size = 8, 12, 10
	limits := DefaultLogLimits()
	limits.MaxEntries = 100 // of the 240 different records of each source
	store, id := c.open(t, limits), c.steward("concurrent")
	requireConcurrently(t, writers, func(w int) error {
		for b := range batches {
			// Two writers send the same records, as a steward does that sends again.
			entries := c.entries(size, func(i int, e *LogEntry) {
				n := w/2*1000 + b*size + i
				e.Seq = uint64(n) // #nosec G115 -- small test numbers
				e.Time = c.now.Add(time.Duration(n) * time.Millisecond)
				e.Source = []LogSource{LogSourceSteward, LogSourceEvent}[i%2]
			})
			if err := store.Append(context.Background(), LogBatch{StewardID: id, Entries: entries,
				Through: map[LogSource]time.Time{LogSourceLauncher: entries[0].Time}}); err != nil {
				return err
			}
		}
		return nil
	})
	for _, source := range []LogSource{LogSourceSteward, LogSourceEvent} {
		status, held := c.requireWithin(t, store, id, source, limits)
		assert.False(t, status.RemovedThrough.IsZero(), "the limit must have removed records")
		requireDistinct(t, held)
	}
	assert.Equal(t, c.now.Add((writers/2-1)*1000*time.Millisecond+(batches-1)*size*time.Millisecond),
		c.status(t, store, id)[LogSourceLauncher].Through)
}

// twoStores writes one steward's log through two stores at the same time, as two nodes
// do, while a limit removes records and each store purges what expired: the first
// Append of a store runs a purge of all stewards.
// appendBatches writes 25 batches of the records of one writer.
func (c *logContract) appendBatches(store LogStore, stewardID string, writer int) error {
	for b := range 25 {
		entries := c.entries(10, func(i int, e *LogEntry) {
			n := b*10 + i
			e.Epoch, e.Seq = fmt.Sprint(writer), uint64(n) // #nosec G115 -- small test numbers
			e.Time = c.now.Add(time.Duration(n) * time.Millisecond)
			e.TenantID = fmt.Sprintf("tenant-%d", i%2)
		})
		if err := store.Append(context.Background(), LogBatch{StewardID: stewardID, Entries: entries}); err != nil {
			return err
		}
	}
	return nil
}

func (c *logContract) twoStores(t *testing.T) {
	id := c.steward("two-stores")
	c.append(t, c.open(t, DefaultLogLimits()), id, c.entries(500, func(i int, e *LogEntry) {
		e.Epoch, e.Received = "old", c.now.Add(-2*time.Hour+time.Duration(i)*time.Millisecond)
	})...)
	limits := DefaultLogLimits()
	limits.MaxEntries, limits.MaxAge = 100, time.Hour
	stores := []LogStore{c.open(t, limits), c.open(t, limits)}
	if len(c.status(t, stores[0], id)) == 0 {
		t.Log("each open gives another store: there are no two stores on the same data")
		return
	}
	requireConcurrently(t, len(stores), func(n int) error {
		// A steward of its own first, so that the purge finds the other's records.
		own := LogBatch{StewardID: fmt.Sprintf("%s-%d", id, n), Entries: c.entries(1, nil)}
		return errors.Join(stores[n].Append(context.Background(), own), c.appendBatches(stores[n], id, n))
	})
	for _, store := range stores {
		status, held := c.requireWithin(t, store, id, LogSourceSteward, limits)
		assert.GreaterOrEqual(t, len(held), 90)
		assert.False(t, status.RemovedThrough.IsZero())
	}
}

func (c *logContract) cancelledContext(t *testing.T) {
	store, id := c.open(t, DefaultLogLimits()), c.steward("cancelled")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, store.Append(ctx, LogBatch{StewardID: id, Entries: c.entries(1, nil)}), context.Canceled)
	assert.Empty(t, c.query(t, store, LogQuery{StewardID: id}))
}
