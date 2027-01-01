// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"modernc.org/sqlite"

	"github.com/cfgis/cfgms/pkg/diskspace"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// textFragments are the halves of the unit that the texts of the fixture repeat, so that
// a page boundary cannot hide every one of them.
var textFragments = []string{"QzXsEcReTmAr", "kJhGfDsAqWeR"}

func fixtureText(run, size int) string {
	unit := fmt.Sprintf("%s-%08d-%s-----", textFragments[0], run, textFragments[1])
	return strings.Repeat(unit, size/len(unit)+1)[:size]
}

// fragmentsIn counts the fragments in the raw bytes of a file.
func fragmentsIn(t *testing.T, path string) (count int) {
	t.Helper()
	content, err := os.ReadFile(path) // #nosec G304 -- a file of this test
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	require.NoError(t, err)
	for _, fragment := range textFragments {
		count += bytes.Count(content, []byte(fragment))
	}
	return count
}

// compactionFixture is a business database in which every command text was replaced and
// other tables took over pages. The limit for a large file is below its size, and its
// clock stands still.
type compactionFixture struct {
	path    string
	storage *interfaces.StorageManager
	raw     *RunStoreSQL
	now     time.Time
	events  []CompactionEvent
}

func newCompactionFixture(t *testing.T, runs int) *compactionFixture {
	t.Helper()
	ctx := context.Background()
	fx := &compactionFixture{path: filepath.Join(t.TempDir(), "business.db")}
	var err error
	fx.storage, err = interfaces.CreateOSSStorageManager(t.TempDir(), fx.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fx.storage.Close() })
	fx.raw, err = NewRunStoreSQLFromDSN(walDSN(fx.path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fx.raw.Close() })
	require.NoError(t, fx.raw.Init(ctx))
	fx.now = fx.raw.compactor.notBefore.Add(-largeCompactionDelay)
	fx.raw.compactor.largeBytes = 1 << 16
	fx.raw.compactor.now = func() time.Time { return fx.now }
	fx.raw.compactor.observe = func(e CompactionEvent) { fx.events = append(fx.events, e) }

	rng := rand.New(rand.NewPCG(1, 7)) // #nosec G404 -- a reproducible layout
	texts := make([]string, runs)
	fx.inTx(t, func(tx *sql.Tx) {
		for _, i := range rng.Perm(runs) { // keys arrive in random order
			texts[i] = fixtureText(i, []int{1024, 4608, 6656, 9216}[rng.IntN(4)])
			exec(t, tx, `INSERT INTO script_runs (run_id, tenant_id, created_at, status, inline_content)
				VALUES (?, 'tenant-x', '2026-01-01T00:00:00Z', 'completed', ?)`, fixtureRunID(i), texts[i])
			fx.fill(t, tx, rng, i)
		}
	})
	// The pages of pruned runs hold their texts, and the other tables take them over.
	fx.inTx(t, func(tx *sql.Tx) {
		for i := 0; i < runs; i += 5 {
			exec(t, tx, `DELETE FROM script_runs WHERE run_id = ?`, fixtureRunID(i))
		}
	})
	fx.inTx(t, func(tx *sql.Tx) {
		for i := range runs / 4 {
			fx.fill(t, tx, rng, runs+i)
		}
	})
	for i, text := range texts {
		if i%5 == 0 {
			continue
		}
		sealed := make([]byte, len(text))
		for j := range sealed {
			sealed[j] = byte(rng.Uint32())
		}
		require.NoError(t, fx.raw.ReplaceText(ctx, fixtureRunID(i), text,
			business.SealedScriptRunTextPrefix+base64.StdEncoding.EncodeToString(sealed)))
	}
	fx.inTx(t, func(tx *sql.Tx) {
		for i := range runs / 4 {
			fx.fill(t, tx, rng, 2*runs+i)
		}
		exec(t, tx, `DELETE FROM command_transitions WHERE id % 7 = 0`)
	})
	return fx
}

func fixtureRunID(i int) string { return fmt.Sprintf("run-%06d", i) }

func exec(t *testing.T, db interface {
	Exec(string, ...any) (sql.Result, error)
}, query string, args ...any) {
	t.Helper()
	_, err := db.Exec(query, args...)
	require.NoError(t, err, query)
}

func (fx *compactionFixture) inTx(t *testing.T, fn func(tx *sql.Tx)) {
	t.Helper()
	tx, err := fx.raw.db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	fn(tx)
	require.NoError(t, tx.Commit())
}

// fill writes rows of different sizes into other tables of the file.
func (fx *compactionFixture) fill(t *testing.T, tx *sql.Tx, rng *rand.Rand, i int) {
	t.Helper()
	id := fmt.Sprintf("fill-%06d", i)
	exec(t, tx, `INSERT INTO script_run_jobs (job_id, run_id, device_id, status, created_at, output)
		VALUES (?, ?, 'device', 'completed', '2026-01-01T00:00:00Z', ?)`, id, id, strings.Repeat("o", rng.IntN(3000)))
	exec(t, tx, `INSERT INTO commands (id, type, steward_id, tenant_id, payload, status, issued_at)
		VALUES (?, 'sync', 'steward', 'tenant-x', ?, 'completed', '2026-01-01T00:00:00Z')`, id, strings.Repeat("p", rng.IntN(1500)))
	exec(t, tx, `INSERT INTO command_transitions (command_id, status, timestamp) VALUES (?, 'completed', '2026-01-01T00:00:00Z')`, id)
	if i%3 == 0 {
		exec(t, tx, `UPDATE commands SET payload = ? WHERE id = ?`, strings.Repeat("u", rng.IntN(4000)), fmt.Sprintf("fill-%06d", i/2))
	}
}

// contents returns a hash of the rows of every table but the two that say that the file
// has to be compacted.
func (fx *compactionFixture) contents(t *testing.T) map[string]string {
	t.Helper()
	rows, err := fx.raw.db.Query(`SELECT name FROM sqlite_schema WHERE type = 'table'
		AND name NOT IN ('script_run_text_erase', 'script_run_text_replaced', 'sqlite_sequence')`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	contents := map[string]string{}
	for _, table := range tables {
		contents[table] = tableHash(t, fx.raw.db, table)
	}
	return contents
}

func tableHash(t *testing.T, db *sql.DB, table string) string {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM ` + table + ` ORDER BY 1, 2`) // #nosec G202 -- a name of the schema
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	require.NoError(t, err)
	values, targets := make([]any, len(columns)), make([]any, len(columns))
	for i := range values {
		targets[i] = &values[i]
	}
	hash, count := sha256.New(), 0
	for rows.Next() {
		require.NoError(t, rows.Scan(targets...))
		_, _ = fmt.Fprintf(hash, "%q\n", values)
		count++
	}
	require.NoError(t, rows.Err())
	return fmt.Sprintf("%d rows %x", count, hash.Sum(nil))
}

// marked reports whether the file still has to be compacted.
func (fx *compactionFixture) marked(t *testing.T) bool {
	t.Helper()
	var n int
	require.NoError(t, fx.raw.db.QueryRow(`SELECT count(*) FROM script_run_text_erase`).Scan(&n))
	return n > 0
}

func (fx *compactionFixture) states() (states []CompactionState) {
	for _, e := range fx.events {
		states = append(states, e.State)
	}
	return states
}

func (fx *compactionFixture) requireCompacted(t *testing.T) {
	t.Helper()
	assert.Zero(t, fragmentsIn(t, fx.path), "older bytes in the database file")
	assert.Zero(t, fragmentsIn(t, fx.path+"-wal"), "older bytes in the write-ahead log")
	assert.False(t, fx.marked(t))
	var check string
	require.NoError(t, fx.raw.db.QueryRow(`PRAGMA integrity_check`).Scan(&check))
	assert.Equal(t, "ok", check)
}

// A large file keeps nothing of the replaced texts, and every row stays as it was. It is
// not compacted in the first minutes, and the writes that come meanwhile are stored.
func TestRunStoreSQL_LargeDatabaseIsCompacted(t *testing.T) {
	ctx := context.Background()
	fx := newCompactionFixture(t, 400)
	want := fx.contents(t)

	fx.now = fx.now.Add(largeCompactionDelay - time.Second)
	require.NoError(t, fx.raw.eraseReplaced(ctx))
	require.Empty(t, fx.events, "not in the first minutes after the start")
	require.True(t, fx.marked(t))
	require.NotZero(t, fragmentsIn(t, fx.path), "the bytes are still in free space")

	const writers, writes = 4, 10
	var group sync.WaitGroup
	failed := make(chan error, writers*writes)
	for w := range writers {
		other, err := NewRunStoreSQLFromDSN(walDSN(fx.path))
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.Close() })
		group.Go(func() {
			for i := range writes {
				if err := other.CreateRun(commandRun(fmt.Sprintf("meanwhile-%d-%d", w, i), "", RunStatusRunning)); err != nil {
					failed <- err
				}
			}
		})
	}
	fx.now = fx.now.Add(time.Second)
	inUse := fx.raw.eraseReplaced(ctx)
	group.Wait()
	close(failed)
	for err := range failed {
		require.NoError(t, err)
	}
	if inUse != nil { // the writers kept the log busy, which the next look empties
		require.ErrorContains(t, inUse, "the database is in use")
		require.NoError(t, fx.raw.eraseReplaced(ctx))
	}

	fx.requireCompacted(t)
	require.Equal(t, []CompactionState{CompactionStarted, CompactionFinished}, fx.states())
	assert.Greater(t, fx.events[1].BytesBefore, fx.events[1].BytesAfter)
	res, err := fx.raw.db.Exec(`DELETE FROM script_runs WHERE run_id LIKE 'meanwhile-%'`)
	require.NoError(t, err)
	stored, err := res.RowsAffected()
	require.NoError(t, err)
	assert.EqualValues(t, writers*writes, stored)
	assert.Equal(t, want, fx.contents(t))
}

// While the write lock is held, as a compaction holds it, the writes of the other stores
// wait and are stored after it. One whose context ends earlier fails then.
func TestCompaction_WritesOfOtherStoresWaitForTheLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fx := newCompactionFixture(t, 5)
	require.NoError(t, fx.raw.CreateJob(&JobRecord{JobID: "job-a", RunID: "run-a", DeviceID: "device-a",
		Status: JobStatusPending, CreatedAt: time.Now().UTC()}))
	triggers, tokens := fx.storage.GetTriggerStore(), fx.storage.GetRegistrationTokenStore()
	trigger := triggerRecord("a", "value")
	require.NoError(t, triggers.StoreTrigger(ctx, trigger))
	require.NoError(t, tokens.SaveToken(ctx, &business.RegistrationTokenData{Token: "first", TenantID: "tenant-x",
		ControllerURL: "controller:4433", Group: "servers", CreatedAt: time.Now().UTC()}))

	other, err := NewRunStoreSQLFromDSN(walDSN(fx.path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })
	holder, err := other.db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	_, err = holder.ExecContext(ctx, `BEGIN IMMEDIATE`)
	require.NoError(t, err)

	short, cancelShort := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancelShort()
	require.ErrorIs(t, triggers.StoreTrigger(short, triggerRecord("b", "value")), context.DeadlineExceeded)

	updater, ok := triggers.(business.TriggerStateUpdater)
	require.True(t, ok)
	writes := []func() error{
		func() error {
			_, err := fx.raw.UpdateJobResult("job-a", JobStatusCompleted, "execution-a", "output", "", 0)
			return err
		},
		func() error {
			changed, err := updater.UpdateTriggerState(ctx, trigger.ID, business.TriggerVersion{UpdatedAt: trigger.UpdatedAt}, "paused", trigger.ConfigPayload, time.Now().UTC())
			if err == nil && !changed {
				err = errors.New("the trigger was not changed")
			}
			return err
		},
		func() error { _, err := tokens.RotateToken(ctx, "tenant-x", "servers"); return err },
	}
	results := make(chan error, len(writes))
	for _, write := range writes {
		go func() { results <- write() }()
	}
	select {
	case err := <-results:
		t.Fatalf("a write did not wait for the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	_, err = holder.ExecContext(ctx, `ROLLBACK`)
	require.NoError(t, err)
	for range writes {
		require.NoError(t, <-results)
	}

	jobs, err := fx.raw.ListRunJobs("run-a")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "output", jobs[0].Output)
	got, err := triggers.GetTrigger(ctx, trigger.ID)
	require.NoError(t, err)
	assert.EqualValues(t, "paused", got.Status)
	first, err := tokens.GetToken(ctx, "first")
	require.NoError(t, err)
	assert.True(t, first.Revoked)
}

// requireNextTryAfterADay checks that a failed compaction of a large file left the file
// due and unchanged, that it is not tried again for a day, and that the try after that
// compacts it.
func (fx *compactionFixture) requireNextTryAfterADay(t *testing.T, want map[string]string) {
	t.Helper()
	ctx := context.Background()
	require.True(t, fx.marked(t))
	require.Equal(t, want, fx.contents(t))
	require.NotZero(t, fragmentsIn(t, fx.path))
	fx.events = nil
	fx.now = fx.now.Add(largeCompactionInterval - time.Second)
	require.NoError(t, fx.raw.eraseReplaced(ctx))
	require.Empty(t, fx.events)
	require.True(t, fx.marked(t))
	fx.now = fx.now.Add(time.Second)
	require.NoError(t, fx.raw.eraseReplaced(ctx))
	require.Equal(t, []CompactionState{CompactionStarted, CompactionFinished}, fx.states())
	fx.requireCompacted(t)
	require.Equal(t, want, fx.contents(t))
}

func TestRunStoreSQL_CompactionNeedsDiskSpace(t *testing.T) {
	fx := newCompactionFixture(t, 150)
	want := fx.contents(t)
	fx.now = fx.now.Add(largeCompactionDelay)
	fx.raw.compactor.usage = func(string) (diskspace.Usage, error) {
		return diskspace.Usage{Total: 1 << 40, Available: 1 << 19}, nil
	}

	err := fx.raw.eraseReplaced(context.Background())
	require.ErrorIs(t, err, errDiskSpace)
	assert.ErrorContains(t, err, "0.5 MiB free")
	assert.ErrorContains(t, err, "MiB needed")
	assert.ErrorContains(t, err, "the next try is in 24h")
	assert.NotContains(t, err.Error(), filepath.Dir(fx.path))
	require.Equal(t, []CompactionState{CompactionFailed}, fx.states())
	assert.Equal(t, CompactionReasonDiskSpace, fx.events[0].Reason)
	assert.NotZero(t, fx.events[0].BytesBefore)

	fx.raw.compactor.usage = diskspace.Of
	fx.requireNextTryAfterADay(t, want)
}

// interruptVacuum calls fn once in the middle of the next VACUUM of the store: when it
// has copied some tables and prepares the copy of the next one.
func (fx *compactionFixture) interruptVacuum(t *testing.T, fn func()) {
	t.Helper()
	fx.raw.db.SetMaxOpenConns(1)
	conn, err := fx.raw.db.Conn(context.Background())
	require.NoError(t, err)
	var once sync.Once
	require.NoError(t, conn.Raw(func(driverConn any) error {
		registerer, ok := driverConn.(sqlite.AuthorizerRegisterer)
		require.True(t, ok)
		return registerer.RegisterAuthorizer(func(action sqlite.AuthorizerActionCode, table, _, database, _ string) sqlite.AuthorizerReturnCode {
			if action == sqlite.AuthInsert && table == "script_run_jobs" && database != "main" {
				once.Do(fn)
			}
			return sqlite.AuthorizerOK
		})
	}))
	require.NoError(t, conn.Close())
}

func TestRunStoreSQL_CompactionEndsAtItsTimeLimit(t *testing.T) {
	fx := newCompactionFixture(t, 400)
	want := fx.contents(t)
	const limit = 10 * time.Second // VACUUM has to start within it
	fx.interruptVacuum(t, func() { time.Sleep(limit + 100*time.Millisecond) })
	fx.now = fx.now.Add(largeCompactionDelay)
	fx.raw.compactor.timeLimit = limit

	err := fx.raw.eraseReplaced(context.Background())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, []CompactionState{CompactionStarted, CompactionFailed}, fx.states())
	assert.Equal(t, CompactionReasonTimeLimit, fx.events[1].Reason)

	fx.raw.compactor.timeLimit = compactionTimeLimit
	fx.requireNextTryAfterADay(t, want)
}

func TestRunStoreSQL_StoppedCompactionChangesNothing(t *testing.T) {
	fx := newCompactionFixture(t, 400)
	want := fx.contents(t)
	ctx, stop := context.WithCancel(context.Background())
	fx.interruptVacuum(t, func() {
		stop()
		time.Sleep(200 * time.Millisecond) // until the driver has seen it
	})
	fx.now = fx.now.Add(largeCompactionDelay)

	require.ErrorIs(t, fx.raw.eraseReplaced(ctx), context.Canceled)
	require.Equal(t, []CompactionState{CompactionStarted, CompactionFailed}, fx.states())
	assert.Equal(t, CompactionReasonStopped, fx.events[1].Reason)
	fx.requireNextTryAfterADay(t, want)
}

// A value that is replaced during the compaction, or a reader that keeps the write-ahead
// log from being emptied, does not make a large file compact again before a day.
func TestRunStoreSQL_LargeDatabaseIsCompactedOnceADay(t *testing.T) {
	ctx := context.Background()
	t.Run("replaced meanwhile", func(t *testing.T) {
		fx := newCompactionFixture(t, 150)
		fx.now = fx.now.Add(largeCompactionDelay)
		exec(t, fx.raw.db, `CREATE TRIGGER meanwhile AFTER DELETE ON script_run_text_replaced
			BEGIN `+sqlitefile.MarkForCompaction+` END`)
		require.ErrorIs(t, fx.raw.eraseReplaced(ctx), errReplacedMeanwhile)
		exec(t, fx.raw.db, `DROP TRIGGER meanwhile`)
		require.NoError(t, fx.raw.eraseReplaced(ctx))
		assert.Equal(t, []CompactionState{CompactionStarted, CompactionFinished}, fx.states())
		assert.True(t, fx.marked(t))
		fx.now = fx.now.Add(largeCompactionInterval)
		require.NoError(t, fx.raw.eraseReplaced(ctx))
		fx.requireCompacted(t)
	})
	t.Run("log in use", func(t *testing.T) {
		fx := newCompactionFixture(t, 150)
		fx.now = fx.now.Add(largeCompactionDelay)
		reader, err := fx.raw.db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = reader.Close() })
		var n int
		_, err = reader.ExecContext(ctx, `BEGIN`)
		require.NoError(t, err)
		require.NoError(t, reader.QueryRowContext(ctx, `SELECT count(*) FROM script_runs`).Scan(&n))
		paused, pauses := false, 0
		busy := errors.New("a change is in progress")
		var refuse error
		fx.raw.compactor.setHooks(CompactionHooks{Pause: func(context.Context) (func(), error) {
			if refuse != nil {
				return nil, refuse
			}
			paused = true
			pauses++
			return func() { paused = false }, nil
		}})
		require.ErrorContains(t, fx.raw.eraseReplaced(ctx), "the database is in use")
		require.False(t, paused, "the other writes go on")
		require.True(t, fx.marked(t))
		_, err = reader.ExecContext(ctx, `ROLLBACK`)
		require.NoError(t, err)
		refuse = busy
		require.ErrorIs(t, fx.raw.eraseReplaced(ctx), busy, "emptying the log needs the pause too")
		require.True(t, fx.marked(t))
		refuse = nil
		require.NoError(t, fx.raw.eraseReplaced(ctx), "only the log is left, which does not wait for a day")
		assert.Equal(t, 2, pauses)
		assert.False(t, paused)
		assert.Equal(t, []CompactionState{CompactionStarted, CompactionFinished}, fx.states())
		fx.requireCompacted(t)
	})
}

// The driver reports the end of the context also for a VACUUM that was committed.
func TestSchemaState_TellsWhetherAVacuumTookPlace(t *testing.T) {
	ctx := context.Background()
	fx := newCompactionFixture(t, 5)
	conn, err := fx.raw.db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	since := func(statements ...string) bool {
		before, err := readSchemaState(ctx, conn)
		require.NoError(t, err)
		for _, statement := range statements {
			exec(t, fx.raw.db, statement)
		}
		return before.vacuumedSince(ctx, conn)
	}
	assert.False(t, since(`DELETE FROM commands`))
	assert.True(t, since(`VACUUM`))
	assert.True(t, since(`VACUUM`, `DELETE FROM command_transitions`))
	assert.False(t, since(`CREATE TABLE another (id INTEGER)`))
}

// A replacement by the trigger store is taken up between two passes of the conversion.
func TestSealedRunStore_LooksForACompactionBetweenThePasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.db")
	value := randomValue(t)
	raw, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	require.NoError(t, raw.Init(context.Background()))
	logger, logged := captureLogger(t)
	raw.compactor.logger = logger
	passes := 0
	store := &sealedRunStore{runTextStore: raw, sealer: queueSealer{logger: logger}, logger: logger}
	firstPass := make(chan struct{})
	store.conversion = startConversion(conversionPace{rest: time.Hour, retry: time.Hour, look: 10 * time.Millisecond},
		func(context.Context) error { passes++; close(firstPass); return nil }, store.erase, store.reportPass)
	t.Cleanup(func() { closeRunStore(t, store) })
	<-firstPass

	convertAndStop(t, path, value)
	require.Eventually(t, func() bool { return !inFiles(t, path, value) }, 30*time.Second, 20*time.Millisecond)
	store.conversion.stop()
	assert.Equal(t, 1, passes)
	assert.Contains(t, logged(), "compacting the database file")
	assert.Contains(t, logged(), "size_after_bytes")
	assert.NotContains(t, logged(), value)
}

// A failure is logged, and leaves the texts readable.
func TestSealedRunStore_FailedCompactionIsLogged(t *testing.T) {
	fx := newCompactionFixture(t, 150)
	fx.raw.compactor.usage = func(string) (diskspace.Usage, error) { return diskspace.Usage{}, nil }
	fx.raw.compactor.largeBytes = largeDatabaseBytes // tried at once
	logger, logged := captureLogger(t)
	store := newSealedRunStore(fx.raw, NewTestSecretBackend(t).Store(t), logger, conversionPace{rest: time.Hour, retry: time.Hour})
	require.Eventually(t, func() bool { return strings.Contains(logged(), "not enough disk space") }, 30*time.Second, 10*time.Millisecond)
	manager := NewManager(store, nil)
	for range 2 {
		manager.StopConversion()
	}
	assert.Contains(t, logged(), "the database file is not compacted yet")
	assert.NotContains(t, logged(), "not all encrypted yet")
	_, err := manager.GetRun(context.Background(), fixtureRunID(1))
	require.NoError(t, err, "the store stays usable")
}

// Every statement that replaces or deletes a command text in the older form leaves the
// file to be compacted; one on an encrypted text, or on another column, does not.
func TestRunStoreSQL_EveryReplacementOfTheOlderFormIsErased(t *testing.T) {
	ctx := context.Background()
	store, _ := newFileRunStore(t)
	require.NoError(t, store.Init(ctx))
	due := func() bool {
		var rows int
		require.NoError(t, store.db.QueryRow(`SELECT count(*) FROM script_run_text_erase, script_run_text_replaced
			WHERE compacted = 0`).Scan(&rows))
		_, err := store.db.Exec(`DELETE FROM script_run_text_erase; DELETE FROM script_run_text_replaced`)
		require.NoError(t, err)
		return rows == 1
	}
	sealed := business.SealedScriptRunTextPrefix + `{}}`
	for _, tc := range []struct {
		name, statement string
		erases          bool
	}{
		{"replaced", `UPDATE script_runs SET inline_content = 'x' WHERE run_id = 'a'`, true},
		{"row replaced", `INSERT OR REPLACE INTO script_runs (run_id, tenant_id, created_at, status) VALUES ('a', 't', 0, 's')`, true},
		{"deleted", `DELETE FROM script_runs WHERE run_id = 'a'`, true},
		{"another column", `UPDATE script_runs SET status = 'x' WHERE run_id = 'a'`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for text, want := range map[string]bool{"echo hello": tc.erases, sealed: false, "": false} {
				_, err := store.db.Exec(`DELETE FROM script_runs`)
				require.NoError(t, err)
				_, err = store.db.Exec(`INSERT INTO script_runs (run_id, tenant_id, created_at, status, inline_content) VALUES ('a', 't', 0, 's', ?)`, text)
				require.NoError(t, err)
				due()
				_, err = store.db.Exec(tc.statement)
				require.NoError(t, err)
				assert.Equal(t, want, due(), "text %q", text)
			}
		})
	}
}

// The other writes are paused before the compaction takes the write lock and go on when it
// has ended. When they cannot be paused the file stays as it is, and the next try does not
// wait for a day.
func TestRunStoreSQL_CompactionPausesTheOtherWrites(t *testing.T) {
	ctx := context.Background()
	fx := newCompactionFixture(t, 40)
	want := fx.contents(t)
	fx.now = fx.now.Add(largeCompactionDelay)
	busy := errors.New("a change is in progress")
	var steps []string
	observe := fx.raw.compactor.observe
	fx.raw.compactor.setHooks(CompactionHooks{
		Pause: func(context.Context) (func(), error) {
			if busy != nil {
				return nil, busy
			}
			steps = append(steps, "pause")
			return func() {
				// Nothing holds the write lock any more, and the log is empty.
				assert.False(t, fx.marked(t))
				other, err := fx.raw.db.Conn(ctx)
				require.NoError(t, err)
				defer func() { _ = other.Close() }()
				exec(t, connExec{other}, `PRAGMA busy_timeout = 0`)
				exec(t, connExec{other}, `DELETE FROM commands WHERE id = 'none'`)
				exec(t, connExec{other}, fmt.Sprintf(`PRAGMA busy_timeout = %d`, sqlitefile.LockWait.Milliseconds()))
				steps = append(steps, "resume")
			}, nil
		},
		Observe: func(e CompactionEvent) { observe(e); steps = append(steps, string(e.State)) },
	})

	err := fx.raw.eraseReplaced(ctx)
	require.ErrorIs(t, err, busy)
	require.NotContains(t, err.Error(), "the next try is in")
	require.Equal(t, []CompactionState{CompactionFailed}, fx.states())
	assert.Equal(t, CompactionReasonNotPaused, fx.events[0].Reason)
	require.True(t, fx.marked(t))
	require.Equal(t, want, fx.contents(t))

	busy, steps = nil, nil
	require.NoError(t, fx.raw.eraseReplaced(ctx))
	assert.Equal(t, []string{"pause", "started", "finished", "resume"}, steps)
	fx.requireCompacted(t)
	require.Equal(t, want, fx.contents(t))
}

// connExec runs a statement on one connection of the pool.
type connExec struct{ conn *sql.Conn }

func (c connExec) Exec(query string, args ...any) (sql.Result, error) {
	return c.conn.ExecContext(context.Background(), query, args...)
}
