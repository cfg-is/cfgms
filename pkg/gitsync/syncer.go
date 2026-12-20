// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package gitsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	gogithttp "github.com/go-git/go-git/v5/plumbing/transport/http"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// defaultWebhookLeaseRetry is how long a webhook-triggered sync waits before
// re-contending for a scope lease another node holds.
const defaultWebhookLeaseRetry = 2 * time.Second

// webhookLeaseMaxWait bounds how long a webhook-triggered sync keeps
// contending for a held scope lease before giving up. The holder's own sync
// pulls the origin head, so a webhook that never wins the lease is not lost
// work as long as the holder started after the push; a later poll or webhook
// converges the rest.
const webhookLeaseMaxWait = 2 * time.Minute

// gitsyncLeaseNamePrefix namespaces per-scope lease names so they cannot
// collide with any other package's cluster-singleton lease population
// (ADR-031 Decision 4).
const gitsyncLeaseNamePrefix = "controller-gitsync-scope-"

// LeaseJobFactory constructs the lease.SingletonJob a scope's polling cycle
// runs behind, given that scope's unique key. Each scope is an independent
// singleton (many scopes may legitimately sync concurrently across a
// cluster), so the factory is called once per scope rather than sharing one
// lease name across all of them.
type LeaseJobFactory func(name string) (lease.SingletonJob, error)

// SyncState represents the current state of a scope sync.
type SyncState string

const (
	SyncStateIdle    SyncState = "idle"
	SyncStateSyncing SyncState = "syncing"
	SyncStateError   SyncState = "error"
)

// ScopeStatus reports the current sync status for a scope.
type ScopeStatus struct {
	TenantPath    string     `json:"tenant_path"`
	Namespace     string     `json:"namespace"`
	State         SyncState  `json:"state"`
	LastSyncedSHA string     `json:"last_synced_sha,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	// LastError describes the newest outcome: the error of the last sync, with
	// the refusals of the last import attempt appended when there were any, or,
	// when it succeeded but refused documents, a message naming them.
	LastError string `json:"last_error,omitempty"`
	// Refused lists the config files the most recent import attempt (also one
	// that then failed) did not apply because the document guard refused them
	// (see WithDocumentGuard), with the reason. A successful sync's commit still
	// counts as synced: a refused file is imported again with the
	// next commit, not on every poll. Held in memory, like the rest of the status.
	Refused []RefusedEntry `json:"refused,omitempty"`
}

// Syncer pulls config entries from external git origins and writes them
// through to a ConfigStore. It is v1 read-only — it never writes back to
// any git origin.
type Syncer struct {
	mu            sync.RWMutex
	scopeWG       sync.WaitGroup // running polling goroutines; Stop waits for them
	stopped       bool           // set by Stop under mu; no polling goroutine starts after it
	store         cfgconfig.ConfigStore
	bindings      *BindingStore
	workDir       string // local directory for cloned repos
	logger        logging.Logger
	statusMap     map[string]*ScopeStatus
	cancelFuncs   map[string]context.CancelFunc
	scopeLocks    sync.Map // scope key -> *sync.Mutex; serializes syncScope per scope
	ctx           context.Context
	cancel        context.CancelFunc
	newTickerFunc func(d time.Duration) (<-chan time.Time, func())
	syncNotify    chan<- struct{} // optional; receives a value after each TriggerSync call
	secretStore   secretsif.SecretStore
	maxFileSize   int64 // largest config file importConfigs reads; larger files are skipped

	// leaseJobFactory, when non-nil, builds the per-scope cluster-singleton
	// lease claim (ADR-031 Decision 4) each scope's polling cycle runs behind.
	// nil (the default) means no shared lease substrate is wired — polling runs
	// unconditionally, the correct behavior for a single-node deployment.
	// Webhook-triggered syncs (TriggerWebhookSync) contend for the same lease,
	// so a webhook and a poll, or webhooks on different nodes, never sync one
	// scope at the same time.
	leaseJobFactory LeaseJobFactory

	// auditManager, when non-nil, receives one event per store entry pruned
	// because its config file was removed at the origin.
	auditManager *audit.Manager

	// guard, when non-nil, judges every document a sync stores or prunes (see
	// WithDocumentGuard).
	guard DocumentGuard

	webhookPending    sync.Map // scope key -> *webhookWaiter; a webhook sync is waiting for the lease
	webhookLeaseRetry time.Duration

	// webhookCoalesced, when non-nil, is called each time a webhook trigger is
	// coalesced into an already-waiting sync, before it blocks on that sync's
	// outcome. Test-only observation point; nil in production.
	webhookCoalesced func()

	// webhookSyncStarted, when non-nil, is called once a webhook sync holds the
	// lease and has stopped accepting coalesced triggers, just before it syncs.
	// Test-only observation point; nil in production.
	webhookSyncStarted func()
}

// Option is a functional option for NewSyncer.
type Option func(*Syncer)

// WithTickerFunc replaces the ticker factory used by polling goroutines.
// The factory must return a channel that emits ticks and a stop function.
// This option is intended for testing; production code should not set it.
func WithTickerFunc(fn func(d time.Duration) (<-chan time.Time, func())) Option {
	return func(s *Syncer) {
		s.newTickerFunc = fn
	}
}

// WithSyncNotify sets a channel that receives an empty struct after each
// TriggerSync call completes (whether successful or not). This option is
// intended for testing; production code should not set it.
func WithSyncNotify(ch chan<- struct{}) Option {
	return func(s *Syncer) {
		s.syncNotify = ch
	}
}

// WithSecretStore configures the SecretStore used to resolve "secret:<key>"
// credential and webhook-secret references. When nil (the default), any ref
// with the "secret:" prefix returns an error.
func WithSecretStore(store secretsif.SecretStore) Option {
	return func(s *Syncer) {
		s.secretStore = store
	}
}

// DefaultMaxConfigFileSize is the default largest config file the import will
// read (1 MiB, the same cap the webhook handler applies to request bodies).
const DefaultMaxConfigFileSize int64 = 1 << 20

// WithMaxConfigFileSize sets the largest config file, in bytes, that an import
// will read. Larger files are skipped with a warning. Values <= 0 or
// MaxInt64 keep the default (DefaultMaxConfigFileSize).
func WithMaxConfigFileSize(n int64) Option {
	return func(s *Syncer) {
		if n > 0 && n < math.MaxInt64 { // limit+1 must not overflow
			s.maxFileSize = n
		}
	}
}

// WithLeaseJobFactory configures the per-scope cluster-singleton lease claim
// (ADR-031 Decision 4) each scope's polling cycle runs behind. See
// Syncer.leaseJobFactory.
func WithLeaseJobFactory(f LeaseJobFactory) Option {
	return func(s *Syncer) {
		s.leaseJobFactory = f
	}
}

// WithAuditManager configures the audit manager that records every store
// entry pruned by a sync. When nil (the default), prunes are not audited.
func WithAuditManager(m *audit.Manager) Option {
	return func(s *Syncer) {
		s.auditManager = m
	}
}

// WithWebhookLeaseRetry overrides the interval at which a webhook-triggered
// sync re-contends for a scope lease held elsewhere. Intended for testing.
func WithWebhookLeaseRetry(d time.Duration) Option {
	return func(s *Syncer) {
		s.webhookLeaseRetry = d
	}
}

// NewSyncer creates a new Syncer. workDir is used for local git clones and is
// created if it does not already exist. Optional functional options (see
// WithTickerFunc, WithSyncNotify) may be provided for testing.
func NewSyncer(
	store cfgconfig.ConfigStore,
	bindings *BindingStore,
	workDir string,
	logger logging.Logger,
	opts ...Option,
) (*Syncer, error) {
	if err := os.MkdirAll(workDir, 0750); err != nil {
		return nil, fmt.Errorf("gitsync: failed to create work directory: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Syncer{
		store:             store,
		bindings:          bindings,
		workDir:           workDir,
		logger:            logger,
		statusMap:         make(map[string]*ScopeStatus),
		cancelFuncs:       make(map[string]context.CancelFunc),
		ctx:               ctx,
		cancel:            cancel,
		webhookLeaseRetry: defaultWebhookLeaseRetry,
		maxFileSize:       DefaultMaxConfigFileSize,
		newTickerFunc: func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		},
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// Start begins polling goroutines for all bindings that have a non-zero
// polling interval. Bindings added after Start is called also need an
// explicit AddBinding call to begin polling.
func (s *Syncer) Start(ctx context.Context) error {
	for _, b := range s.bindings.List() {
		s.startScope(b)
	}
	return nil
}

// startScope starts (or restarts) the polling goroutine for b. It initializes
// status if this is the first time we have seen this scope. If b.PollingInterval
// is zero, only a status entry is created — no goroutine is launched.
func (s *Syncer) startScope(b ScopeBinding) {
	key := b.key()
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.statusMap[key]; !ok {
		s.statusMap[key] = &ScopeStatus{
			TenantPath:    b.TenantPath,
			Namespace:     b.Namespace,
			State:         SyncStateIdle,
			LastSyncedSHA: b.LastSyncedSHA,
		}
	}

	if b.PollingInterval == 0 {
		return // webhook-only scope; no polling goroutine
	}
	if s.stopped {
		return
	}

	// Cancel existing polling goroutine if any.
	if cancel, ok := s.cancelFuncs[key]; ok {
		cancel()
	}

	scopeCtx, cancel := context.WithCancel(s.ctx)
	s.cancelFuncs[key] = cancel

	// Built once per scope-start (not per tick): the lease claim is stable for
	// the lifetime of this polling goroutine, matching every other converted
	// background loop's construction-time wiring (ADR-031 Decision 4).
	leaseJob := lease.SingletonJob{}
	if s.leaseJobFactory != nil {
		job, err := s.leaseJobFactory(gitsyncLeaseNamePrefix + key)
		if err != nil {
			s.logger.Error("gitsync: failed to construct per-scope lease job; polling will run ungated",
				"tenant_path", logging.SanitizeLogValue(b.TenantPath),
				"namespace", logging.SanitizeLogValue(b.Namespace),
				"error", logging.SanitizeLogValue(err.Error()))
		} else {
			leaseJob = job
		}
	}

	s.scopeWG.Add(1)
	go func() {
		defer s.scopeWG.Done()
		tickCh, stopTicker := s.newTickerFunc(b.PollingInterval)
		defer stopTicker()
		for {
			select {
			case <-scopeCtx.Done():
				return
			case <-tickCh:
				leaseJob.RunIfLeader(scopeCtx, func(ctx context.Context) {
					if err := s.TriggerSync(ctx, b); err != nil {
						s.logger.Error("gitsync: polling sync failed",
							"tenant_path", logging.SanitizeLogValue(b.TenantPath),
							"namespace", logging.SanitizeLogValue(b.Namespace),
							"error", logging.SanitizeLogValue(err.Error()))
					}
				})
			}
		}
	}()
}

// Stop shuts down all polling goroutines and waits for them to return, so a
// sync that was in flight has finished writing to the work directory and the
// store by the time Stop returns. After Stop returns, no further polling syncs
// are initiated.
func (s *Syncer) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.cancel()
	s.scopeWG.Wait()
}

// TriggerSync performs an immediate sync for the given scope binding.
// Errors in one scope do not propagate to others — the caller is responsible
// for per-scope error handling (e.g., logging and continuing).
func (s *Syncer) TriggerSync(ctx context.Context, b ScopeBinding) error {
	key := b.key()

	s.mu.Lock()
	status, ok := s.statusMap[key]
	if !ok {
		status = &ScopeStatus{
			TenantPath: b.TenantPath,
			Namespace:  b.Namespace,
			State:      SyncStateIdle,
		}
		s.statusMap[key] = status
	}
	status.State = SyncStateSyncing
	s.mu.Unlock()

	err := s.syncScope(ctx, b)

	s.mu.Lock()
	now := time.Now()
	if err != nil {
		status.State = SyncStateError
		status.LastError = syncOutcome(err, status.Refused)
		s.logger.Error("gitsync: sync failed",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"origin_url", logging.SanitizeLogValue(b.OriginURL),
			"error", logging.SanitizeLogValue(err.Error()))
	} else {
		status.State = SyncStateIdle
		// A sync whose last import refused documents is not reported clean.
		status.LastError = syncOutcome(nil, status.Refused)
		status.LastSyncedAt = &now
	}
	s.mu.Unlock()

	// Notify test observers (WithSyncNotify option) that this sync cycle is done.
	if s.syncNotify != nil {
		select {
		case s.syncNotify <- struct{}{}:
		default:
		}
	}

	return err
}

// webhookWaiter records the outcome of the webhook call waiting for a scope's
// lease. done is closed exactly once, after err is set, on every exit path.
type webhookWaiter struct {
	done chan struct{}
	err  error
}

// TriggerWebhookSync syncs b like TriggerSync, but only while holding the
// scope's cluster lease (the one polling uses), so syncs of one scope never run
// on two nodes at once. If the lease is held elsewhere the call keeps
// contending until it is free or webhookLeaseMaxWait elapses. Webhooks for a
// scope that arrive while one is already waiting are coalesced into it: the
// waiting sync pulls the latest head when it runs. A coalesced call blocks until
// the waiter finishes and returns its outcome, including a failure to sync.
func (s *Syncer) TriggerWebhookSync(ctx context.Context, b ScopeBinding) (err error) {
	key := b.key()
	rec := &webhookWaiter{done: make(chan struct{})}
	if actual, loaded := s.webhookPending.LoadOrStore(key, rec); loaded {
		// Coalesced into the waiting sync: report its outcome, so a waiter that
		// exits without syncing never leaves an acknowledged-but-lost trigger.
		w := actual.(*webhookWaiter)
		if s.webhookCoalesced != nil {
			s.webhookCoalesced()
		}
		select {
		case <-w.done:
			return w.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// release clears the claim so later triggers start a fresh sync.
	release := func() { s.webhookPending.CompareAndDelete(key, rec) }
	defer func() {
		release()
		rec.err = err // written before done is closed
		close(rec.done)
	}()

	leaseJob := lease.SingletonJob{}
	if s.leaseJobFactory != nil {
		job, err := s.leaseJobFactory(gitsyncLeaseNamePrefix + key)
		if err != nil {
			return fmt.Errorf("gitsync: failed to construct per-scope lease job: %w", err)
		}
		leaseJob = job
	}

	deadline := time.NewTimer(webhookLeaseMaxWait)
	defer deadline.Stop()
	// Triggers coalesced into this call depend on its sync, so the sync must not
	// die with this caller's context. It is detached from ctx's cancellation and
	// still ends when the Syncer stops or the lease is lost.
	syncCtx, cancelSync := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelSync()
	stopOnClose := context.AfterFunc(s.ctx, cancelSync)
	defer stopOnClose()

	var syncErr error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ran := leaseJob.RunIfLeader(syncCtx, func(runCtx context.Context) {
			// Triggers arriving from here on start a fresh sync.
			release()
			if s.webhookSyncStarted != nil {
				s.webhookSyncStarted()
			}
			syncErr = s.TriggerSync(runCtx, b)
		})
		if ran {
			return syncErr
		}
		retry := time.NewTimer(s.webhookLeaseRetry)
		select {
		case <-ctx.Done():
			retry.Stop()
			return ctx.Err()
		case <-s.ctx.Done():
			retry.Stop()
			return s.ctx.Err()
		case <-deadline.C:
			retry.Stop()
			return fmt.Errorf("gitsync: scope lease still held elsewhere after %s", webhookLeaseMaxWait)
		case <-retry.C:
		}
	}
}

// cloneOrigin clones a single branch of originURL into repoDir.
func cloneOrigin(ctx context.Context, repoDir, originURL, branch string, auth *gogithttp.BasicAuth) (*gogit.Repository, error) {
	repo, err := gogit.PlainCloneContext(ctx, repoDir, false, &gogit.CloneOptions{
		URL:           originURL,
		Auth:          auth,
		ReferenceName: plumbing.NewBranchReferenceName(branch),
		SingleBranch:  true,
	})
	if err != nil {
		return nil, classifyGitError(err)
	}
	return repo, nil
}

// syncScope performs the actual git clone/pull and config import for one
// binding.
//
// Syncs of one scope are serialized: webhook goroutines and the polling loop
// may call in concurrently, and an interleaved import/prune/SHA update could
// delete entries the other sync just wrote.
func (s *Syncer) syncScope(ctx context.Context, b ScopeBinding) error {
	lk, _ := s.scopeLocks.LoadOrStore(b.key(), &sync.Mutex{})
	mu := lk.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	// sanitizeKey already replaces "/" (TenantPath and Namespace are attacker-
	// influenceable via the binding API), but a ".."-only segment or a stray
	// backslash on Windows could otherwise still walk outside workDir — bound
	// the result against workDir by a cleaned, symlink-resolved containment
	// check rather than trusting the character replacement alone (Issue #4340).
	repoDir, err := security.ValidateAndCleanPath(s.workDir, sanitizeKey(b.key()))
	if err != nil {
		return fmt.Errorf("gitsync: invalid scope path: %w", err)
	}

	// ValidateAndCleanPath returns the RESOLVED path, so a link at the scope
	// directory (e.g. to another scope's checkout inside workDir) is invisible
	// to an lstat of repoDir. Lstat the unresolved join, and the .git entry,
	// immediately before the clone/open (Issue #5313).
	if err := refuseLinkedPath(filepath.Join(s.workDir, sanitizeKey(b.key()))); err != nil {
		return err
	}
	if err := refuseNonDirGitEntry(filepath.Join(repoDir, ".git")); err != nil {
		return err
	}

	auth, err := resolveCredentials(ctx, b.CredentialsRef, s.secretStore)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}

	branch := b.Branch
	if branch == "" {
		branch = "main"
	}

	var repo *gogit.Repository
	if _, statErr := os.Stat(filepath.Join(repoDir, ".git")); os.IsNotExist(statErr) {
		// Initial clone.
		repo, err = cloneOrigin(ctx, repoDir, b.OriginURL, branch, auth)
		if err != nil {
			return err
		}
	} else {
		// Incremental pull.
		repo, err = gogit.PlainOpen(repoDir)
		if err != nil {
			return fmt.Errorf("gitsync: failed to open local repo: %w", err)
		}
		// The checkout keeps pulling from the remote recorded when it was
		// cloned. If the binding's OriginURL has changed since, replace the
		// checkout so nothing is imported from the previous origin.
		remote, err := repo.Remote("origin")
		if err != nil {
			return fmt.Errorf("gitsync: failed to read origin remote: %w", err)
		}
		urls := remote.Config().URLs
		if len(urls) == 0 {
			return fmt.Errorf("gitsync: origin remote has no URL")
		}
		if urls[0] != b.OriginURL {
			s.logger.Info("gitsync: origin URL changed, re-cloning",
				"tenant_path", logging.SanitizeLogValue(b.TenantPath),
				"namespace", logging.SanitizeLogValue(b.Namespace))
			// repoDir was bounded inside workDir by ValidateAndCleanPath.
			if err := os.RemoveAll(repoDir); err != nil {
				return fmt.Errorf("gitsync: failed to remove stale checkout: %w", err)
			}
			repo, err = cloneOrigin(ctx, repoDir, b.OriginURL, branch, auth)
			if err != nil {
				return err
			}
		}
		worktree, err := repo.Worktree()
		if err != nil {
			return fmt.Errorf("gitsync: failed to get worktree: %w", err)
		}
		pullOpts := &gogit.PullOptions{
			RemoteName:    "origin",
			ReferenceName: plumbing.NewBranchReferenceName(branch),
			Auth:          auth,
			Force:         false,
		}
		if pullErr := worktree.PullContext(ctx, pullOpts); pullErr != nil && pullErr != gogit.NoErrAlreadyUpToDate {
			return classifyGitError(pullErr)
		}
	}

	// Determine current HEAD SHA.
	head, err := repo.Head()
	if err != nil {
		return fmt.Errorf("gitsync: failed to read HEAD: %w", err)
	}
	currentSHA := head.Hash().String()

	// Idempotency check: skip if we already imported this commit.
	currentBinding, ok := s.bindings.Get(b.TenantPath, b.Namespace)
	if ok && currentBinding.LastSyncedSHA == currentSHA {
		s.logger.Info("gitsync: already up to date, skipping import",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"sha", currentSHA[:min(8, len(currentSHA))])
		return nil
	}

	// Import all config files from the repo root.
	if err := s.importScope(ctx, b, repoDir, currentSHA); err != nil {
		return err
	}

	s.recordSynced(b, currentSHA)
	s.logger.Info("gitsync: sync complete",
		"tenant_path", logging.SanitizeLogValue(b.TenantPath),
		"namespace", logging.SanitizeLogValue(b.Namespace),
		"sha", currentSHA[:min(8, len(currentSHA))])
	return nil
}

// importScope imports the config files of the checkout at sha and removes the
// store entries of files deleted or renamed at the origin. The files the
// document guard refused in this attempt are recorded in the scope status
// whatever its outcome, so the status never shows an older attempt's refusals.
func (s *Syncer) importScope(ctx context.Context, b ScopeBinding, repoDir, sha string) error {
	var refused []RefusedEntry
	written, err := s.importConfigs(ctx, b, repoDir, sha, &refused)
	if err == nil {
		err = s.pruneRemoved(ctx, b, written, &refused)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.statusMap[b.key()]; st != nil {
		st.Refused = refused
	}
	return err
}

// recordSynced advances the scope's last-synced SHA in the persistent store and
// records the imported commit in the in-memory status.
func (s *Syncer) recordSynced(b ScopeBinding, sha string) {
	if updateErr := s.bindings.UpdateSHA(b.TenantPath, b.Namespace, sha); updateErr != nil {
		// Non-fatal: configs were imported; only the idempotency check for the
		// next call is affected.
		s.logger.Error("gitsync: failed to update last-synced SHA",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"error", logging.SanitizeLogValue(updateErr.Error()))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.statusMap[b.key()]; st != nil {
		st.LastSyncedSHA = sha
	}
}

// importConfigs scans the top-level directory of repoDir for YAML and JSON
// files and writes each one as a ConfigEntry to the ConfigStore. Subdirectories
// are skipped (v1 flat-file-per-config layout only). It returns the set of
// config names written or refused by the document guard (whose stored entries
// are kept, so a prune must leave them); the set is only valid when the error is
// nil. Each refusal is reported and appended to refused.
func (s *Syncer) importConfigs(ctx context.Context, b ScopeBinding, repoDir, sha string, refused *[]RefusedEntry) (map[string]struct{}, error) {
	dirEntries, err := os.ReadDir(repoDir)
	if err != nil {
		return nil, fmt.Errorf("gitsync: failed to read repo directory: %w", err)
	}

	// All reads go through a root handle so a path cannot resolve outside the
	// checkout, even if an entry is swapped for a link after the type check.
	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, fmt.Errorf("gitsync: failed to open repo directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	written := make(map[string]struct{})

	sourceSHA := sha
	if len(sourceSHA) > 8 {
		sourceSHA = sourceSHA[:8]
	}
	sourceTag := gitSyncSourcePrefix + logging.SanitizeLogValue(b.OriginURL) + "@" + sourceSHA

	for _, dirEntry := range dirEntries {
		if dirEntry.IsDir() {
			continue // skip directories including .git
		}

		name := dirEntry.Name()
		configName, format, ok := configFileKind(name)
		if !ok {
			continue // skip non-config files
		}

		// Only regular files are imported. DirEntry.Type() does not follow
		// links, so symlinks and other special entries are refused here.
		if !dirEntry.Type().IsRegular() {
			s.warnSkippedEntry(b, name)
			continue
		}

		if !validConfigName(configName) {
			s.warnSkippedEntry(b, name)
			continue
		}

		data, readErr := readRegularFile(root, name, s.maxFileSize)
		if readErr != nil {
			if errors.Is(readErr, errNotRegular) || errors.Is(readErr, errTooLarge) {
				s.warnSkippedEntry(b, name)
				continue
			}
			return nil, fmt.Errorf("gitsync: failed to read config file %s: %w", name, readErr)
		}

		configEntry := &cfgconfig.ConfigEntry{
			Key: &cfgconfig.ConfigKey{
				TenantID:  b.TenantPath,
				Namespace: b.Namespace,
				Name:      configName,
			},
			Data:      data,
			Format:    format,
			Source:    sourceTag,
			CreatedBy: "git-sync",
			UpdatedBy: "git-sync",
		}

		refusal, storeErr := s.storeEntry(ctx, configEntry)
		if storeErr != nil {
			return nil, configOpFailure("store", configName, storeErr)
		}
		if refusal != nil {
			s.reportRefused(ctx, b, configName, refusal, refused)
		}
		written[configName] = struct{}{}
	}
	return written, nil
}

// configFileKind returns the config name and format of a config file name
// (.yaml, .yml or .json); ok is false for any other file.
func configFileKind(name string) (configName string, format cfgconfig.ConfigFormat, ok bool) {
	switch {
	case strings.HasSuffix(name, ".yaml"):
		return strings.TrimSuffix(name, ".yaml"), cfgconfig.ConfigFormatYAML, true
	case strings.HasSuffix(name, ".yml"):
		return strings.TrimSuffix(name, ".yml"), cfgconfig.ConfigFormatYAML, true
	case strings.HasSuffix(name, ".json"):
		return strings.TrimSuffix(name, ".json"), cfgconfig.ConfigFormatJSON, true
	}
	return "", "", false
}

// gitSyncSourcePrefix marks store entries written by importConfigs.
const gitSyncSourcePrefix = "git-sync:"

// pruneRemoved deletes every entry in the binding's tenant and namespace that
// git sync wrote (Source starts with "git-sync:") but whose name is not in
// written. A tenant and namespace pair has exactly one binding, so any such
// entry belongs to it. Entries not written by git sync are never deleted. With
// a document guard, the guard may have an entry replaced instead of deleted, or
// refuse the prune (reported and appended to refused; the entry is kept).
func (s *Syncer) pruneRemoved(ctx context.Context, b ScopeBinding, written map[string]struct{}, refused *[]RefusedEntry) error {
	entries, err := s.store.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID:  b.TenantPath,
		Namespace: b.Namespace,
	})
	if err != nil {
		return fmt.Errorf("gitsync: failed to list configs for pruning: %w", err)
	}

	stale := staleEntries(entries, written)
	if len(stale) > 0 && len(written) == 0 {
		s.logger.Warn("gitsync: repository root yielded no config files, removing all git-sync entries",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"count", len(stale))
	}

	for _, key := range stale {
		if err := s.pruneStale(ctx, b, key, refused); err != nil {
			return err
		}
	}
	return nil
}

// staleEntries returns the keys of the git-sync entries whose names are not in
// written.
func staleEntries(entries []*cfgconfig.ConfigEntry, written map[string]struct{}) []*cfgconfig.ConfigKey {
	var stale []*cfgconfig.ConfigKey
	for _, e := range entries {
		if e == nil || e.Key == nil || !strings.HasPrefix(e.Source, gitSyncSourcePrefix) {
			continue
		}
		if _, ok := written[e.Key.Name]; ok {
			continue
		}
		stale = append(stale, e.Key)
	}
	return stale
}

// pruneStale prunes one stale entry and reports what was done.
func (s *Syncer) pruneStale(ctx context.Context, b ScopeBinding, key *cfgconfig.ConfigKey, refused *[]RefusedEntry) error {
	out, err := s.pruneEntry(ctx, key)
	if err != nil {
		return configOpFailure("delete", key.Name, err)
	}
	switch {
	case out.refusal != nil:
		s.reportRefused(ctx, b, key.Name, out.refusal, refused)
	case out.action == pruneDeleted:
		s.auditPrune(ctx, b, key)
	case out.action == pruneReplaced:
		s.logger.Warn("gitsync: config file removed at the origin; the guard kept part of its stored entry",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"config_name", logging.SanitizeLogValue(key.Name))
		s.auditGuard(ctx, b, key.Name, "git_sync_config_retained", business.AuditResultSuccess, "")
	}
	return nil
}

// auditPrune records that a sync removed key from the store. A failure to
// record is logged, not returned: the delete already happened and a retry
// would not repeat it.
func (s *Syncer) auditPrune(ctx context.Context, b ScopeBinding, key *cfgconfig.ConfigKey) {
	s.auditGuard(ctx, b, key.Name, "git_sync_config_pruned", business.AuditResultSuccess, "")
}

// Status returns a snapshot of the current sync status for all known scopes.
func (s *Syncer) Status() []ScopeStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ScopeStatus, 0, len(s.statusMap))
	for _, st := range s.statusMap {
		out = append(out, *st)
	}
	return out
}

// AddBinding adds a scope binding to the persistent store and starts (or
// restarts) its polling goroutine.
func (s *Syncer) AddBinding(b ScopeBinding) error {
	if err := s.bindings.Add(b); err != nil {
		return err
	}
	s.startScope(b)
	return nil
}

// refuseLinkedPath fails closed if path is a symlink or reparse point. A
// non-existent path is allowed so a first clone still works.
func refuseLinkedPath(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("gitsync: cannot inspect repository path: %w", err)
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("gitsync: refusing linked repository path %q", filepath.Base(path))
	}
	return nil
}

// refuseNonDirGitEntry fails closed unless the .git entry is absent or a real
// directory. A link would point the open at another scope's repository, and so
// would a regular .git file: go-git follows its "gitdir:" pointer (relative or
// absolute). Clones made by this package always have a .git directory.
func refuseNonDirGitEntry(path string) error {
	if err := refuseLinkedPath(path); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("gitsync: cannot inspect repository path: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("gitsync: refusing non-directory .git entry in repository path")
	}
	return nil
}

// sanitizeKey converts a binding key to a filesystem-safe directory name by
// replacing path separators and other special characters with underscores.
func sanitizeKey(key string) string {
	return strings.NewReplacer("/", "_", ":", "_", " ", "_", "@", "_").Replace(key)
}

// resolveCredentials resolves a CredentialsRef string to a go-git auth method.
//
// Resolution rules:
//
//	"" (empty)       → anonymous access (nil auth)
//	"secret:<KEY>"   → retrieve password from SecretStore using KEY
//	"env:<VAR>"      → read password from environment variable VAR
//	any other string → treat as a filesystem path; read the password from the file
func resolveCredentials(ctx context.Context, ref string, store secretsif.SecretStore) (*gogithttp.BasicAuth, error) {
	if ref == "" {
		return nil, nil
	}
	if strings.HasPrefix(ref, "secret:") {
		if store == nil {
			return nil, fmt.Errorf("gitsync: secret: credential reference requires a configured SecretStore")
		}
		key := strings.TrimPrefix(ref, "secret:")
		s, err := store.GetSecret(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("failed to retrieve credential from SecretStore for key %q: %w", key, err)
		}
		return &gogithttp.BasicAuth{Username: "git", Password: s.Value}, nil
	}
	if strings.HasPrefix(ref, "env:") {
		envVar := strings.TrimPrefix(ref, "env:")
		token := os.Getenv(envVar)
		if token == "" {
			return nil, fmt.Errorf("environment variable %s is not set or is empty", envVar)
		}
		return &gogithttp.BasicAuth{Username: "git", Password: token}, nil
	}
	// Treat as file path.
	raw, err := os.ReadFile(ref) // #nosec G304 - admin-supplied credential file path
	if err != nil {
		return nil, fmt.Errorf("failed to read credentials file %q: %w", ref, err)
	}
	token := strings.TrimSpace(string(raw))
	return &gogithttp.BasicAuth{Username: "git", Password: token}, nil
}

// classifyGitError maps go-git errors to gitsync sentinel errors where
// possible. Unknown errors are wrapped and returned as-is.
func classifyGitError(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "authentication required") ||
		strings.Contains(msg, "authorization failed") ||
		strings.Contains(msg, "invalid credentials"):
		return fmt.Errorf("%w: %v", ErrAuthFailed, err)
	case strings.Contains(msg, "repository not found") ||
		strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "unable to connect") ||
		strings.Contains(msg, "dial tcp") ||
		strings.Contains(msg, "connection refused"):
		return fmt.Errorf("%w: %v", ErrOriginUnreachable, err)
	case strings.Contains(msg, "reference not found") ||
		strings.Contains(msg, "couldn't find remote ref"):
		return fmt.Errorf("%w: %v", ErrBranchNotFound, err)
	case strings.Contains(msg, "non-fast-forward") ||
		strings.Contains(msg, "diverged"):
		return fmt.Errorf("%w: %v", ErrConflictDetected, err)
	default:
		return fmt.Errorf("gitsync: git operation failed: %w", err)
	}
}

// errNotRegular reports that an opened entry is not a regular file.
var errNotRegular = errors.New("not a regular file")

// errTooLarge reports that a config file exceeds the size limit.
var errTooLarge = errors.New("config file exceeds size limit")

// validConfigName reports whether a name derived from a file name is safe to
// use as a config key: non-empty, no leading/trailing dot or whitespace, and
// no path separators or NUL.
func validConfigName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	if strings.TrimSpace(name) != name {
		return false
	}
	return !strings.ContainsAny(name, "/\\\x00")
}

// readRegularFile reads name through root and confirms, on the open handle,
// that it is a regular file before using its bytes. It reads at most limit
// bytes and returns errTooLarge if the file is longer.
func readRegularFile(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

// warnSkippedEntry logs a refused config entry (non-regular, oversized or
// invalid name). The link target is deliberately not logged.
func (s *Syncer) warnSkippedEntry(b ScopeBinding, name string) {
	s.logger.Warn("gitsync: skipping refused config entry",
		"tenant_path", logging.SanitizeLogValue(b.TenantPath),
		"namespace", logging.SanitizeLogValue(b.Namespace),
		"entry", logging.SanitizeLogValue(name))
}
