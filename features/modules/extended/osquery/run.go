// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// This file is the only code that starts osquery. The rules of a run:
//
//   - Only a CheckedQuery is run. Its text goes in on stdin and never on the
//     command line, where every user of the host can read it.
//   - The argument list and the environment are fixed (rundir.go). Nothing of
//     the steward's environment is passed on.
//   - The query is sent only after every limit is in force. A limit that cannot
//     be applied or checked ends the run.
//   - The process is always reaped, and its private folder is removed, or the
//     run ends with an error. The next query starts only after that, also when a killed process hangs in the
//     kernel and the caller already has an error.

// Limits bounds one run.
type Limits struct {
	// Timeout is the longest time the process may live.
	Timeout time.Duration
	// MemoryBytes bounds the private memory of the process.
	MemoryBytes int64
	// TempBytes bounds what the process may write to files. The measured sum
	// also counts the answer, so its bound is TempBytes + OutputBytes.
	TempBytes int64
	// OutputBytes bounds the answer as osquery prints it (JSON).
	OutputBytes int64
	// Rows bounds the number of rows of the answer.
	Rows int
}

// DefaultLimits returns the limits every Runner starts with.
func DefaultLimits() Limits {
	return Limits{
		Timeout:     8 * time.Second,
		MemoryBytes: 512 << 20,
		TempBytes:   64 << 20,
		OutputBytes: 4 << 20,
		Rows:        MaxAnswerRows,
	}
}

// writeBudget is the cap on the write counter of the process. The counter of
// most systems includes the answer it writes to the pipe.
func (l Limits) writeBudget() int64 { return l.TempBytes + l.OutputBytes }

// Result is the answer to one query.
type Result struct {
	Rows []map[string]string
	// Partial is true when the row or output limit cut the answer off.
	Partial bool
	// PartialReason says which limit did. Empty when Partial is false.
	PartialReason string
}

// Errors of Run. They are sentinels for errors.Is. The text of an error is for
// the local log only: it can hold paths of this device. A caller that answers
// someone else picks its own text by the sentinel.
var (
	// ErrBusy means another query runs on this Runner.
	ErrBusy = errors.New("osquery: another query is running")
	// ErrBinaryRefused means the installed files failed a check before the start.
	ErrBinaryRefused = errors.New("osquery: installed binary refused")
	// ErrWorkFolder means the private folder of the run could not be made safely
	// or removed.
	ErrWorkFolder = errors.New("osquery: work folder refused")
	// ErrStillRunning means a killed process has not ended. Run returns ErrBusy
	// until it has.
	ErrStillRunning = errors.New("osquery: the killed process has not ended yet")
	// ErrTimeLimit means the query was stopped by the time limit.
	ErrTimeLimit = errors.New("osquery: query stopped by the time limit")
	// ErrMemoryLimit means the query was stopped by the memory limit.
	ErrMemoryLimit = errors.New("osquery: query stopped by the memory limit")
	// ErrTempLimit means the query was stopped by the limit on temporary files.
	ErrTempLimit = errors.New("osquery: query stopped by the limit on temporary files")
	// ErrLimitNotApplied means a limit could not be applied or checked, so the
	// query was not run to its end.
	ErrLimitNotApplied = errors.New("osquery: a limit could not be applied")
	// ErrOsqueryFailed means osquery could not run the query. The error text has
	// the exit state and the size of stderr, not its text: osquery can repeat the
	// query and values of the host there.
	ErrOsqueryFailed = errors.New("osquery: query failed")
	// ErrPanicked means the code of this package panicked during the run.
	ErrPanicked = errors.New("osquery: the run panicked")
)

// errEnough stops a process whose answer reached the row or output limit.
var errEnough = errors.New("osquery: answer limit reached")

const (
	// pollInterval is how often the use of the process is measured.
	pollInterval = 100 * time.Millisecond
	// exitGrace bounds the wait for the end of a process that cannot be measured any
	// more. A process that ends can refuse the measurement before the system reports
	// its end: it still has to give back its memory and files.
	exitGrace = time.Second
	// exitPoll is how often that end is looked for.
	exitPoll = 5 * time.Millisecond
	// maxStderrBytes is how much of stderr is kept to tell a memory failure.
	maxStderrBytes = 4096
	// pipeWaitDelay bounds the wait for stderr after the process ended.
	pipeWaitDelay = 2 * time.Second
	// killWait bounds the wait of the caller for a killed process.
	killWait = 5 * time.Second
	// killReserve is the end of the caller's time that no process may use. It is
	// left for the kill, so that the caller still gets the right error.
	killReserve = 500 * time.Millisecond
)

// Runner runs checked queries with the pinned osquery binary, one at a time.
type Runner struct {
	install Installation
	// locate, when set, replaces install: it is asked before each run.
	locate   func() (Installation, error)
	verifier *PreExecVerifier
	limits   Limits
	// pin is the SHA-256 the binary must have. Only tests change it.
	pin string
	// waitExit waits for the end of the process, killWait is how long the caller
	// waits for that after a kill. Only tests change them.
	waitExit func(*processGuard)
	killWait time.Duration
	// busy is held until the process of the last run is gone.
	busy sync.Mutex
}

// NewRunner returns a Runner for the installed bundle described by install.
func NewRunner(install Installation) *Runner {
	return newRunner(NewPreExecVerifier(), install)
}

// NewLocatedRunner returns a Runner that asks locate before each run, so that a
// bundle that is installed, replaced or removed later counts at the next query.
// One Runner must serve all queries of a steward: it is what keeps a second
// process from starting.
func NewLocatedRunner(locate func() (Installation, error)) *Runner {
	r := NewRunner(Installation{})
	r.locate = locate
	return r
}

func newRunner(verifier *PreExecVerifier, install Installation) *Runner {
	return &Runner{
		install: install, verifier: verifier, limits: DefaultLimits(), pin: hostPin(),
		waitExit: (*processGuard).waitExit, killWait: killWait,
	}
}

// runOutcome is what a run ended with.
type runOutcome struct {
	res *Result
	err error
}

// Run runs q and returns its rows. A second call during a run returns ErrBusy at
// once. Cancelling ctx kills the process. When the process does not end after a
// kill, Run returns ErrStillRunning and the Runner stays busy until it ends.
//
// A deadline of ctx bounds everything: the checks before the start, the process and
// the wait after a kill. ErrTimeLimit should be its cause (context.WithDeadlineCause),
// so that the error is the same whichever part took too long.
func (r *Runner) Run(ctx context.Context, q *CheckedQuery) (*Result, error) {
	if err := checkRunnable(q); err != nil {
		return nil, err
	}
	if !r.busy.TryLock() {
		return nil, ErrBusy
	}
	done := make(chan runOutcome, 1) // nobody may be waiting any more
	killed := &signal{c: make(chan struct{})}
	go func() {
		o := r.runGuarded(ctx, q, killed)
		r.busy.Unlock()
		done <- o
	}()
	select {
	case o := <-done:
		return o.res, o.err
	case <-killed.c:
	case <-ctx.Done():
	}
	select {
	case o := <-done:
		return o.res, o.err
	case <-time.After(r.waitAfterKill(ctx)):
	}
	select {
	case <-killed.c:
		return nil, ErrStillRunning
	default:
		return nil, fmt.Errorf("osquery: the checks before the start took too long: %w", context.Cause(ctx))
	}
}

// waitAfterKill returns how long the caller waits for a killed process: killWait,
// but not longer than ctx allows.
func (r *Runner) waitAfterKill(ctx context.Context) time.Duration {
	if end, ok := ctx.Deadline(); ok {
		return min(r.killWait, time.Until(end))
	}
	return r.killWait
}

// runGuarded is run with a panic turned into an error. The panic is on a goroutine
// of the Runner, where the caller cannot recover it.
func (r *Runner) runGuarded(ctx context.Context, q *CheckedQuery, killed *signal) (o runOutcome) {
	defer func() {
		if p := recover(); p != nil {
			o = runOutcome{err: fmt.Errorf("%w: %s", ErrPanicked, panicText(p))}
		}
	}()
	o.res, o.err = r.run(ctx, q, killed)
	return o
}

// panicText describes a panic without a value that could be part of a query.
func panicText(p any) string {
	if err, ok := p.(runtime.Error); ok {
		return err.Error()
	}
	return fmt.Sprintf("value of type %T", p)
}

// signal is closed at the first kill of a run.
type signal struct {
	once sync.Once
	c    chan struct{}
}

func (s *signal) fire() { s.once.Do(func() { close(s.c) }) }

// run does one whole run. It returns when the process and its folder are gone.
func (r *Runner) run(ctx context.Context, q *CheckedQuery, killed *signal) (res *Result, err error) {
	install := r.install
	if r.locate != nil {
		if install, err = r.locate(); err != nil {
			return nil, err
		}
	}
	binPath, err := r.verifiedBinPath(install)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("osquery: query not started: %w", context.Cause(ctx))
	}
	dir, err := newRunDir(install)
	if err != nil {
		return nil, err
	}
	defer func() { // also after a panic
		if rmErr := dir.remove(); rmErr != nil {
			res, err = nil, errors.Join(err, rmErr)
		}
	}()
	return r.execute(ctx, binPath, dir, q, killed)
}

// checkRunnable refuses a query that no check produced. An empty table list
// would switch on every table, and a line that starts with a dot is a command
// of the osquery shell, not SQL.
func checkRunnable(q *CheckedQuery) error {
	switch {
	case q == nil || strings.TrimSpace(q.sql) == "":
		return fmt.Errorf("%w: no query", ErrQueryRefused)
	case len(q.tables) == 0:
		return fmt.Errorf("%w: the query uses no table", ErrQueryRefused)
	case strings.ContainsAny(q.sql, "\r\n\x00") || strings.HasPrefix(strings.TrimSpace(q.sql), "."):
		return fmt.Errorf("%w: the query is not one line of SQL", ErrQueryRefused)
	}
	return nil
}

// execute runs the query in a new process and reads the answer. The process is
// gone when it returns.
func (r *Runner) execute(ctx context.Context, binPath string, dir runDir, q *CheckedQuery, killed *signal) (*Result, error) {
	runCtx, cancel := context.WithDeadlineCause(ctx, r.processDeadline(ctx), ErrTimeLimit)
	defer cancel()
	c, err := startChild(binPath, dir, q.Tables(), r.limits, killed)
	if err != nil {
		return nil, err
	}
	w := startWatch(runCtx, c, r.limits, killed)
	settled := false
	defer func() {
		if !settled { // a panic: no process may outlive it
			w.stop(ErrPanicked)
			_ = w.finish()
			_ = c.cmd.Wait()
		}
		c.guard.close()
	}()
	_, writeErr := c.stdin.Write([]byte(q.SQL() + " ;\n"))
	writeErr = errors.Join(writeErr, c.stdin.Close())
	res, readErr := readRows(c.stdout, r.limits)
	if res.Partial || (readErr != nil && !errors.Is(readErr, errAnswerCut)) {
		w.stop(errEnough)
	}
	r.waitExit(c.guard)
	settled = true
	cause := w.finish()
	c.guard.kill() // whatever the process left behind
	waitErr := c.cmd.Wait()

	if err := c.stopError(cause); err != nil {
		return nil, err
	}
	if res.Partial {
		return res, nil
	}
	if err := cmp.Or(readErr, errors.Join(writeErr, waitErr)); err != nil {
		return nil, fmt.Errorf("%w: %w%s", ErrOsqueryFailed, err, c.stderr.suffix())
	}
	return res, nil
}

// processDeadline returns when a process that starts now is stopped.
func (r *Runner) processDeadline(ctx context.Context) time.Time {
	end := time.Now().Add(r.limits.Timeout)
	if last, ok := ctx.Deadline(); ok && last.Add(-killReserve).Before(end) {
		return last.Add(-killReserve)
	}
	return end
}

// child is a started osquery process with every limit in force.
type child struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *headBuffer
	guard  *processGuard
	limits Limits
}

func startChild(binPath string, dir runDir, tables []string, limits Limits, killed *signal) (*child, error) {
	// #nosec G204 -- binPath passed the bundle check, the tree check and the
	// compiled-in pin. The arguments are fixed; the table names come from a
	// CheckedQuery.
	c := &child{cmd: exec.Command(binPath, dir.args(runtime.GOOS, tables)...), stderr: &headBuffer{max: maxStderrBytes}, limits: limits}
	c.cmd.Dir = dir.path
	c.cmd.Env = dir.env()
	c.cmd.WaitDelay = pipeWaitDelay
	c.cmd.Stderr = c.stderr
	configureProcess(c.cmd)

	var err error
	if c.stdin, err = c.cmd.StdinPipe(); err != nil {
		return nil, fmt.Errorf("%w: stdin: %w", ErrOsqueryFailed, err)
	}
	if c.stdout, err = c.cmd.StdoutPipe(); err != nil {
		return nil, fmt.Errorf("%w: stdout: %w", ErrOsqueryFailed, err)
	}
	if err := c.cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: start: %w", ErrOsqueryFailed, err)
	}
	if c.guard, err = guardProcess(c.cmd.Process, limits); err != nil {
		killed.fire()
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		return nil, fmt.Errorf("%w: %w", ErrLimitNotApplied, err)
	}
	return c, nil
}

// stopError explains why the process did not end by itself with success. It
// returns nil for a success and for a process this Runner stopped because it
// had read enough.
func (c *child) stopError(cause error) error {
	state := c.cmd.ProcessState
	switch {
	case errors.Is(cause, errEnough):
		return nil
	case errors.Is(cause, context.Canceled), errors.Is(cause, context.DeadlineExceeded):
		return fmt.Errorf("osquery: query stopped by the caller: %w", cause)
	case cause != nil:
		return cause
	case state == nil:
		return fmt.Errorf("%w: no exit state", ErrOsqueryFailed)
	case state.Success():
		return nil
	}
	reason := limitFromExit(state)
	if reason == nil && c.outOfMemory() {
		reason = ErrMemoryLimit
	}
	return fmt.Errorf("%w: %s%s", cmp.Or(reason, ErrOsqueryFailed), state, c.stderr.suffix())
}

// outOfMemory reports whether an ended process failed for memory: it said so, or
// it was over the limit and ended before the watch saw that.
func (c *child) outOfMemory() bool {
	if isOutOfMemory(c.stderr.String()) {
		return true
	}
	memory, _, err := c.guard.usage()
	return err == nil && memory > c.limits.MemoryBytes
}

// watch kills the process when the context ends or a limit is passed. The first
// cause wins.
type watch struct {
	guard     *processGuard
	closePipe func() error
	killed    *signal
	done      chan struct{}
	ended     chan struct{}

	mu    sync.Mutex
	cause error
}

func startWatch(ctx context.Context, c *child, limits Limits, killed *signal) *watch {
	w := &watch{guard: c.guard, closePipe: c.stdout.Close, killed: killed, done: make(chan struct{}), ended: make(chan struct{})}
	go w.loop(ctx, limits)
	return w
}

func (w *watch) loop(ctx context.Context, limits Limits) {
	defer close(w.ended)
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-ctx.Done():
			w.stop(context.Cause(ctx))
			return
		case <-tick.C:
			if err := checkUsage(ctx, w.guard, limits); err != nil {
				w.stop(err)
				return
			}
		}
	}
}

// stop records the first cause and kills the process. The pipe is closed too, so
// that a helper process that still holds it cannot block the reader.
func (w *watch) stop(cause error) {
	w.mu.Lock()
	if w.cause == nil {
		w.cause = cause
	}
	w.mu.Unlock()
	w.killed.fire()
	w.guard.kill()
	_ = w.closePipe()
}

// finish ends the watch and returns the cause of a stop, or nil.
func (w *watch) finish() error {
	close(w.done)
	<-w.ended
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cause
}

// checkUsage compares the measured use of the process with the limits.
func checkUsage(ctx context.Context, guard *processGuard, limits Limits) error {
	memory, written, err := guard.usage()
	switch {
	case err != nil:
		return awaitExit(ctx, guard.exited, err)
	case memory > limits.MemoryBytes:
		return ErrMemoryLimit
	case written > limits.writeBudget():
		return ErrTempLimit
	}
	return nil
}

// awaitExit decides about a process that could not be measured because of
// measureErr. It returns nil when the process has ended or ends within exitGrace:
// its exit state then tells why. A process that runs on without a measurement has
// a limit that is not checked, and one that is still there when ctx ends is stopped
// for that reason.
func awaitExit(ctx context.Context, exited func() bool, measureErr error) error {
	grace := time.NewTimer(exitGrace)
	defer grace.Stop()
	poll := time.NewTicker(exitPoll)
	defer poll.Stop()
	for !exited() {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-grace.C:
			return fmt.Errorf("%w: %w", ErrLimitNotApplied, measureErr)
		case <-poll.C:
		}
	}
	return nil
}

// isOutOfMemory reports whether osquery said that an allocation failed. "annot
// allocate memory" is the text of the system error ENOMEM, with either case of its
// first letter.
func isOutOfMemory(stderr string) bool {
	return strings.Contains(stderr, "out of memory") || strings.Contains(stderr, "annot allocate memory") ||
		strings.Contains(stderr, "bad_alloc")
}

// headBuffer keeps the first max bytes written to it, counts all and drops the
// rest, so a process can never block on it or fill memory. The process must have
// been waited for before it is read.
type headBuffer struct {
	max   int
	buf   []byte
	total int
}

func (b *headBuffer) Write(p []byte) (int, error) {
	b.total += len(p)
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (b *headBuffer) String() string { return string(b.buf) }

// suffix returns the size of the text for an error message. The text itself must
// not leave the Runner: osquery can repeat the query and values of the host in it.
func (b *headBuffer) suffix() string {
	return fmt.Sprintf(" (%d bytes on stderr)", b.total)
}
