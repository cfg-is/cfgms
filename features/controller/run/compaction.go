// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/pkg/diskspace"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

const (
	// largeDatabaseBytes is the size above which a database file is compacted under the
	// rules of a large one: not before largeCompactionDelay after the store was opened,
	// and once in largeCompactionInterval while the controller runs.
	largeDatabaseBytes = 64 << 20

	// largeCompactionDelay keeps the compaction out of a controller upgrade, in which the
	// old and the new controller share the file and the new one is probed.
	largeCompactionDelay = 10 * time.Minute

	// largeCompactionInterval is the time from one compaction of a large file to the next,
	// whatever became of it: each one holds up the writes of every store in the file. It is
	// not kept over a restart, after which largeCompactionDelay applies.
	largeCompactionInterval = 24 * time.Hour

	// compactionTimeLimit ends a compaction that is still copying. SQLite holds the write
	// lock from the start of the copy and cannot be stopped once it writes the copy back,
	// so the limit leaves the larger part of the lock wait of the other writers
	// (sqlitefile.LockWait) for that.
	compactionTimeLimit = 4 * time.Minute

	// truncateLockWait is how long truncateWAL waits for readers. Writers wait as long.
	truncateLockWait = 2 * time.Second

	// The values of script_run_text_erase.compacted. Every replacement sets eraseDueAll
	// (the SQL triggers of sqlitefile), also that of a trigger configuration or of an
	// execution payload with a run signature, which other stores of the same file make at
	// any time, and so does the first open of an older database (recordSchemaVersion in
	// pkg/storage/providers/sqlite). The previous version of the controller reads the
	// column as a boolean, so it never holds another value. Every replacement also adds
	// the row of script_run_text_replaced, which is removed before the file is compacted
	// and looked for after it.
	eraseDueAll    = 0
	eraseCompacted = 1
)

// errReplacedMeanwhile means that a value was replaced while the file was compacted, so
// it has to be compacted again.
var errReplacedMeanwhile = errors.New("run store: another stored value was replaced while the database was compacted")

// CompactionState says what a CompactionEvent reports.
type CompactionState string

// The states of a compaction. A failure before VACUUM is run comes without a start: for
// want of disk space, for example.
const (
	CompactionStarted  CompactionState = "started"
	CompactionFinished CompactionState = "finished"
	CompactionFailed   CompactionState = "failed"
)

// The reasons of a failed compaction.
const (
	CompactionReasonDiskSpace = "disk_space"
	CompactionReasonNotPaused = "changes_in_progress"
	CompactionReasonTimeLimit = "time_limit"
	CompactionReasonStopped   = "controller_stopped"
	CompactionReasonError     = "error"
)

// CompactionEvent is the start or the end of a compaction of the database file.
type CompactionEvent struct {
	State       CompactionState
	Reason      string        // of a failure, one of the CompactionReason values
	Duration    time.Duration // of a compaction that ended
	BytesBefore int64
	BytesAfter  int64 // of a finished compaction
}

// CompactionHooks connect a compaction to the rest of the controller. Both are called on
// the goroutine that compacts, and each may be nil.
type CompactionHooks struct {
	// Pause is called before the compaction takes the write lock. It stops the writes
	// that must not meet the lock, and returns the function that lets them go on. With
	// an error the file is not compacted now, or its log not emptied; that try does not
	// count as the one that a large file has in 24 hours.
	Pause func(ctx context.Context) (resume func(), err error)
	// Observe gets the start and the end of each compaction.
	Observe func(CompactionEvent)
}

// errNotPaused means that a compaction was not started because CompactionHooks.Pause failed.
var errNotPaused = errors.New("the other writes could not be paused")

// compactor holds when and how a RunStoreSQL compacts its database file. Only
// eraseReplaced uses it, on one goroutine at a time.
type compactor struct {
	largeBytes int64
	interval   time.Duration
	timeLimit  time.Duration
	notBefore  time.Time // the next compaction of a large file
	now        func() time.Time
	usage      func(dir string) (diskspace.Usage, error)
	logger     logging.Logger
	pause      func(ctx context.Context) (resume func(), err error)
	observe    func(CompactionEvent)
}

func (c *compactor) setHooks(hooks CompactionHooks) {
	if hooks.Pause != nil {
		c.pause = hooks.Pause
	}
	if hooks.Observe != nil {
		c.observe = hooks.Observe
	}
}

func newCompactor() compactor {
	return compactor{
		largeBytes: largeDatabaseBytes,
		interval:   largeCompactionInterval,
		timeLimit:  compactionTimeLimit,
		notBefore:  time.Now().Add(largeCompactionDelay),
		now:        time.Now,
		usage:      diskspace.Of,
		logger:     logging.NewNoopLogger(),
		pause:      func(context.Context) (func(), error) { return func() {}, nil },
		observe:    func(CompactionEvent) {},
	}
}

// report logs the event and hands it to the observer. It does not log a failure other than
// a stop, which eraseReplaced returns with its cause.
func (c *compactor) report(e CompactionEvent) {
	switch {
	case e.State == CompactionStarted:
		c.logger.Info("Run store: compacting the database file; other writes wait until it is done",
			"size_bytes", e.BytesBefore)
	case e.State == CompactionFinished:
		c.logger.Info("Run store: the database file is compacted",
			"duration", e.Duration.String(), "size_before_bytes", e.BytesBefore, "size_after_bytes", e.BytesAfter)
	case e.Reason == CompactionReasonStopped:
		c.logger.Info("Run store: the compaction of the database file was stopped with the controller and is still due",
			"duration", e.Duration.String(), "size_bytes", e.BytesBefore)
	}
	c.observe(e)
}

// eraseReplaced rewrites the database file without its free space, where SQLite
// keeps the bytes of overwritten texts, and empties the write-ahead log.
// script_run_text_erase says whether that is still to be done, so a restarted
// controller finishes it. While a large file has to wait for its next compaction,
// eraseReplaced does nothing and returns nil.
func (s *RunStoreSQL) eraseReplaced(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("run store: erase replaced command texts: %w", err)
	}
	defer func() { _ = conn.Close() }()
	due, compacted, err := eraseDue(ctx, conn)
	if err != nil {
		return fmt.Errorf("run store: read whether the database has to be compacted: %w", err)
	}
	if !due {
		return nil
	}
	// The pause lasts until the log is empty: copying a log of the size of the database
	// can hold the write lock for long too.
	var resume func()
	if compacted {
		resume, err = s.compactor.pauseWrites(ctx)
	} else {
		resume, err = s.compactor.compact(ctx, conn)
	}
	if err != nil || resume == nil {
		return err
	}
	defer resume()
	if err := truncateWAL(ctx, conn); err != nil {
		return fmt.Errorf("run store: empty the write-ahead log: %w", err)
	}
	return moveErase(ctx, conn, `DELETE FROM script_run_text_erase WHERE compacted = ?`, eraseCompacted)
}

// eraseDue reports whether eraseReplaced has work left, and whether the file is
// compacted and only the write-ahead log is left.
func eraseDue(ctx context.Context, conn *sql.Conn) (due, compacted bool, err error) {
	var state int
	err = conn.QueryRowContext(ctx, `SELECT compacted FROM script_run_text_erase`).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return err == nil, state == eraseCompacted, err
}

// moveErase runs a statement that changes script_run_text_erase from the state the
// caller left it in. It returns errReplacedMeanwhile when a replacement changed it since.
func moveErase(ctx context.Context, conn *sql.Conn, statement string, args ...any) error {
	res, err := conn.ExecContext(ctx, statement, args...)
	if err != nil {
		return fmt.Errorf("run store: record that the database is compacted: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("run store: record that the database is compacted: %w", err)
	}
	if n == 0 {
		return errReplacedMeanwhile
	}
	return nil
}

// pauseWrites pauses the writes that must not meet the write lock.
func (c *compactor) pauseWrites(ctx context.Context) (resume func(), err error) {
	resume, err = c.pause(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotPaused, err)
	}
	return resume, nil
}

// compact compacts the database file of conn. When it did, the other writes are still
// paused, until resume is called. resume is nil when it did not: with an error, or because
// a large file has to wait.
func (c *compactor) compact(ctx context.Context, conn *sql.Conn) (resume func(), err error) {
	size, err := databaseSize(ctx, conn)
	if err != nil {
		return nil, err
	}
	var next string
	notBefore := c.notBefore
	if size > c.largeBytes {
		if c.now().Before(c.notBefore) {
			return nil, nil
		}
		c.notBefore = c.now().Add(c.interval)
		next = fmt.Sprintf("; the next try is in %s", c.interval)
	}
	start := c.now()
	resume, sizeAfter, err := c.vacuum(ctx, conn, size)
	took := c.now().Sub(start)
	if errors.Is(err, errNotPaused) {
		c.notBefore, next = notBefore, ""
	}
	if err != nil {
		c.report(CompactionEvent{State: CompactionFailed, Reason: failureReason(ctx, err), Duration: took, BytesBefore: size})
		return nil, fmt.Errorf("run store: compact the database: failed after %s: %w%s", took, err, next)
	}
	c.report(CompactionEvent{State: CompactionFinished, Duration: took, BytesBefore: size, BytesAfter: sizeAfter})
	record, cancel := detachIfDone(ctx)
	defer cancel()
	if err := moveErase(record, conn, `UPDATE script_run_text_erase SET compacted = ?
		WHERE NOT EXISTS (SELECT 1 FROM script_run_text_replaced)`, eraseCompacted); err != nil {
		resume()
		return nil, err
	}
	return resume, nil
}

func failureReason(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return CompactionReasonStopped
	case errors.Is(err, errNotPaused):
		return CompactionReasonNotPaused
	case errors.Is(err, context.DeadlineExceeded):
		return CompactionReasonTimeLimit
	case errors.Is(err, errDiskSpace):
		return CompactionReasonDiskSpace
	default:
		return CompactionReasonError
	}
}

// detachIfDone returns ctx, or a short context without its end when it has ended: what
// follows a VACUUM that was committed after that has to run all the same.
func detachIfDone(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func databaseSize(ctx context.Context, conn *sql.Conn) (size int64, err error) {
	if err := conn.QueryRowContext(ctx,
		`SELECT page_count * page_size FROM pragma_page_count, pragma_page_size`).Scan(&size); err != nil {
		return 0, fmt.Errorf("run store: read the size of the database: %w", err)
	}
	return size, nil
}

// errDiskSpace means that a compaction was not started because it could fill the disk.
var errDiskSpace = errors.New("not enough disk space")

// checkSpace returns an error when there is too little disk space to compact a database
// of size bytes. SQLite makes the copy in its directory for temporary files and then
// writes it into the write-ahead log beside the database.
func (c *compactor) checkSpace(ctx context.Context, conn *sql.Conn, size int64) error {
	var file string
	if err := conn.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&file); err != nil {
		return fmt.Errorf("find the database file: %w", err)
	}
	if file == "" {
		return nil // in memory
	}
	dir, temp := filepath.Dir(file), sqlitefile.TempDir()
	if temp == "" {
		return fmt.Errorf("%w: there is no writable directory for temporary files", errDiskSpace)
	}
	same, err := diskspace.SameVolume(dir, temp)
	if err != nil {
		return fmt.Errorf("find the free disk space: %w", err)
	}
	needed := size + size/10 // the frames of the log are larger than the pages
	if same {
		return c.checkFree(dir, "for the database and temporary files", 2*needed)
	}
	if err := c.checkFree(dir, "beside the database", needed); err != nil {
		return err
	}
	return c.checkFree(temp, "for temporary files", needed)
}

func (c *compactor) checkFree(dir, what string, needed int64) error {
	usage, err := c.usage(dir)
	if err != nil {
		return fmt.Errorf("find the free disk space: %w", err)
	}
	if usage.Available < uint64(max(needed, 0)) { // #nosec G115 -- not negative
		return fmt.Errorf("%w %s: %.1f MiB free, %.1f MiB needed",
			errDiskSpace, what, float64(usage.Available)/(1<<20), float64(needed)/(1<<20))
	}
	return nil
}

// vacuum pauses the other writes, rewrites the database file and returns its new size. A
// VACUUM that is interrupted before it writes the copy back changes nothing; one that is
// interrupted later has taken place. Without an error the other writes stay paused until
// resume is called.
func (c *compactor) vacuum(ctx context.Context, conn *sql.Conn, size int64) (resume func(), sizeAfter int64, err error) {
	if err := c.checkSpace(ctx, conn, size); err != nil {
		return nil, 0, err
	}
	resume, err = c.pauseWrites(ctx)
	if err != nil {
		return nil, 0, err
	}
	if sizeAfter, err = c.rewrite(ctx, conn, size); err != nil {
		resume()
		return nil, 0, err
	}
	return resume, sizeAfter, nil
}

// rewrite is the part of vacuum that writes.
func (c *compactor) rewrite(ctx context.Context, conn *sql.Conn, size int64) (sizeAfter int64, err error) {
	limited, cancel := context.WithTimeout(ctx, c.timeLimit)
	defer cancel()
	if _, err := conn.ExecContext(limited, `DELETE FROM script_run_text_replaced`); err != nil {
		return 0, err
	}
	before, err := readSchemaState(limited, conn)
	if err != nil {
		return 0, err
	}
	c.report(CompactionEvent{State: CompactionStarted, BytesBefore: size})
	_, err = conn.ExecContext(limited, `VACUUM`)
	after, cancelAfter := detachIfDone(ctx)
	defer cancelAfter()
	if err != nil && (limited.Err() == nil || !before.vacuumedSince(after, conn)) {
		return 0, err
	}
	return databaseSize(after, conn)
}

// schemaState tells whether a VACUUM took place. The driver returns the error of the
// context for a VACUUM that ended after its deadline, also when it was written back and
// committed by then; without the difference such a file would be compacted every day.
type schemaState struct {
	version    int64 // SQLite adds one on VACUUM and on a change of the schema
	statements string
}

func readSchemaState(ctx context.Context, conn *sql.Conn) (state schemaState, err error) {
	err = conn.QueryRowContext(ctx, `SELECT schema_version, (SELECT coalesce(group_concat(type || name || coalesce(sql, ''), char(10)), '')
		FROM (SELECT type, name, sql FROM sqlite_schema ORDER BY type, name)) FROM pragma_schema_version`).
		Scan(&state.version, &state.statements)
	return state, err
}

func (before schemaState) vacuumedSince(ctx context.Context, conn *sql.Conn) bool {
	now, err := readSchemaState(ctx, conn)
	return err == nil && now.version != before.version && now.statements == before.statements
}

func truncateWAL(ctx context.Context, conn *sql.Conn) error {
	restore, err := setLockWait(ctx, conn, truncateLockWait)
	if err != nil {
		return fmt.Errorf("set the lock wait: %w", err)
	}
	defer restore()
	// The passive checkpoint moves the pages without holding up writers and leaves
	// the other one little to do.
	if _, err := checkpoint(ctx, conn, "PASSIVE"); err != nil {
		return err
	}
	// SQLite does not wait for a checkpoint of another connection, which a write starts
	// by itself while the log is as long as a compaction leaves it.
	for end := time.Now().Add(truncateLockWait); ; {
		busy, err := checkpoint(ctx, conn, "TRUNCATE")
		if err != nil || !busy {
			return err
		}
		if time.Now().After(end) {
			return errors.New("the database is in use")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func checkpoint(ctx context.Context, conn *sql.Conn, mode string) (busy bool, err error) {
	var pages, moved int
	err = conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(`+mode+`)`).Scan(&busy, &pages, &moved)
	return busy, err
}

// setLockWait changes how long conn waits for a lock until restore is called.
func setLockWait(ctx context.Context, conn *sql.Conn, wait time.Duration) (restore func(), err error) {
	var before int64
	if err := conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&before); err != nil {
		return nil, err
	}
	set := func(ctx context.Context, millis int64) error {
		_, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout = %d`, millis))
		return err
	}
	return func() { _ = set(context.WithoutCancel(ctx), before) }, set(ctx, wait.Milliseconds())
}
