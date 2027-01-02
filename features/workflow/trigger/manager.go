// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ErrTriggerNotFound is the one answer for a trigger id that does not exist and for a
// trigger of another tenant: the two are never told apart.
var ErrTriggerNotFound = errors.New("trigger not found")

// extractTenantFromContext reads the authenticated tenant from ctxkeys.TenantID,
// the single canonical context key the authentication middleware sets (Issue
// #4326). Every trigger authorization decision (CreateTrigger, ListTriggers,
// GetTrigger, UpdateTrigger, DeleteTrigger, ExecuteTrigger) reads the tenant
// through this helper — never through logging.ExtractTenantFromContext, a
// logging-only accessor that reads a different context key the middleware never
// writes and therefore always returned "".
func extractTenantFromContext(ctx context.Context) string {
	if tenantID, ok := ctx.Value(ctxkeys.TenantID).(string); ok {
		return tenantID
	}
	return ""
}

// extractPrincipalFromContext reads the authenticated principal ID from
// ctxkeys.UserIDKey, which the controller API middleware places on the request
// context for every principal type (session, web session, API key, mTLS). The
// trigger owner record (CreatedBy/UpdatedBy) is always derived from it, never from
// a request body.
func extractPrincipalFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(ctxkeys.UserIDKey).(string); ok {
		return id
	}
	return ""
}

// StoreRequirements declares the storage stores required by the workflow-trigger subsystem.
// Collected by collectActiveStorageRequirements in features/controller/server and validated
// at startup via interfaces.ValidateStorageRequirements — a missing TriggerStore fails
// closed rather than silently degrading trigger persistence when a provider cannot supply it.
var StoreRequirements = []interfaces.StoreRequirement{
	{Subsystem: "workflow-trigger", Store: interfaces.StoreNameTrigger, Severity: interfaces.RequirementRequired},
}

// TriggerManagerImpl implements the TriggerManager interface
type TriggerManagerImpl struct {
	logger          *logging.ModuleLogger
	storage         interfaces.StorageProvider
	triggerStore    business.TriggerStore
	secretStore     secretsif.SecretStore
	scheduler       Scheduler
	webhookHandler  WebhookHandler
	siemIntegration SIEMIntegration
	workflowTrigger WorkflowTrigger
	triggers        map[string]*Trigger
	// fireSeen is what the reconcile last read of each trigger's stored fire record
	// (refreshFireFieldsLocked); guarded by mutex.
	fireSeen map[string]fireSeen
	// storeReadAt is when this node last began to read all triggers from the store
	// (armedSinceLocked); guarded by mutex.
	storeReadAt time.Time
	clock       func() time.Time // nil is time.Now; a test sets it
	mutex       sync.RWMutex
	// syncStop ends the periodic reconcile loop started by Start; syncInterval
	// is how often it runs (triggerSyncInterval unless a test shortens it).
	syncStop     chan struct{}
	syncInterval time.Duration
	running      bool
	// setupAuthorizer and setupAuditor are the ADR-036 Amendment 3 set-up seams
	// (setup.go); nil means fail-closed authorization and no audit.
	setupAuthorizer SetupAuthorizer
	setupAuditor    SetupAuditor
}

// NewTriggerManager creates a new trigger manager
func NewTriggerManager(
	storage interfaces.StorageProvider,
	scheduler Scheduler,
	webhookHandler WebhookHandler,
	siemIntegration SIEMIntegration,
	workflowTrigger WorkflowTrigger,
	secretStore secretsif.SecretStore,
) *TriggerManagerImpl {
	logger := logging.ForModule("workflow.trigger.manager").WithField("component", "manager")

	var triggerStore business.TriggerStore
	if storage != nil {
		ts, err := storage.CreateTriggerStore(nil)
		if err != nil {
			if !errors.Is(err, business.ErrNotSupported) {
				logger.Warn("failed to initialize trigger store", "error", logging.SanitizeLogValue(err.Error()))
			}
			// ErrNotSupported: provider does not implement trigger persistence — silent skip
		} else {
			triggerStore = ts
		}
	}

	return &TriggerManagerImpl{
		logger:          logger,
		storage:         storage,
		triggerStore:    triggerStore,
		secretStore:     secretStore,
		scheduler:       scheduler,
		webhookHandler:  webhookHandler,
		siemIntegration: siemIntegration,
		workflowTrigger: workflowTrigger,
		triggers:        make(map[string]*Trigger),
	}
}

// leaseJobSetter is implemented by Scheduler implementations that support a
// cluster-singleton lease claim (ADR-031 Decision 4) — currently CronScheduler
// only. Type-asserted rather than added to the Scheduler interface so test
// doubles that implement Scheduler without lease support are unaffected.
type leaseJobSetter interface {
	SetLeaseJob(job lease.SingletonJob)
}

// SetSchedulerLease wires the cluster-singleton lease claim the scheduler's
// due-trigger check runs behind, if the configured Scheduler supports one. A
// scheduler that does not (e.g. a test double) makes this a no-op.
func (tm *TriggerManagerImpl) SetSchedulerLease(job lease.SingletonJob) {
	if setter, ok := tm.scheduler.(leaseJobSetter); ok {
		setter.SetLeaseJob(job)
	}
}

// Start starts the trigger manager and all its components
func (tm *TriggerManagerImpl) Start(ctx context.Context) error {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	if tm.running {
		return fmt.Errorf("trigger manager is already running")
	}

	tenantID := extractTenantFromContext(ctx)
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Starting trigger manager")

	// Start all components
	if err := tm.scheduler.Start(ctx); err != nil {
		logger.ErrorCtx(ctx, "Failed to start scheduler", "error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to start scheduler: %w", err)
	}

	if err := tm.webhookHandler.Start(ctx); err != nil {
		logger.ErrorCtx(ctx, "Failed to start webhook handler", "error", logging.SanitizeLogValue(err.Error()))
		if stopErr := tm.scheduler.Stop(ctx); stopErr != nil {
			logger.ErrorCtx(ctx, "Failed to stop scheduler during cleanup", "error", logging.SanitizeLogValue(stopErr.Error()))
		}
		return fmt.Errorf("failed to start webhook handler: %w", err)
	}

	if err := tm.siemIntegration.Start(ctx); err != nil {
		logger.ErrorCtx(ctx, "Failed to start SIEM integration", "error", logging.SanitizeLogValue(err.Error()))
		if stopErr := tm.scheduler.Stop(ctx); stopErr != nil {
			logger.ErrorCtx(ctx, "Failed to stop scheduler during cleanup", "error", logging.SanitizeLogValue(stopErr.Error()))
		}
		if stopErr := tm.webhookHandler.Stop(ctx); stopErr != nil {
			logger.ErrorCtx(ctx, "Failed to stop webhook handler during cleanup", "error", logging.SanitizeLogValue(stopErr.Error()))
		}
		return fmt.Errorf("failed to start SIEM integration: %w", err)
	}

	// Load existing triggers from storage
	if err := tm.loadTriggersFromStorage(ctx); err != nil {
		logger.WarnCtx(ctx, "Failed to load triggers from storage", "error", logging.SanitizeLogValue(err.Error()))
		// Don't fail startup for this, but log it
	}

	tm.running = true
	tm.startStoreSync()

	logger.InfoCtx(ctx, "Trigger manager started successfully")
	return nil
}

// Stop stops the trigger manager and all its components. The manager lock is released
// before the handlers are stopped: the webhook handler waits for its in-flight fires, and
// a fire takes the manager lock to record its outcome.
func (tm *TriggerManagerImpl) Stop(ctx context.Context) error {
	tm.mutex.Lock()
	if !tm.running {
		tm.mutex.Unlock()
		return fmt.Errorf("trigger manager is not running")
	}
	if tm.syncStop != nil {
		close(tm.syncStop)
		tm.syncStop = nil
	}
	tm.running = false
	scheduler, webhookHandler, siem := tm.scheduler, tm.webhookHandler, tm.siemIntegration
	tm.mutex.Unlock()

	logger := tm.logger.WithTenant(logging.SanitizeLogValue(extractTenantFromContext(ctx)))
	logger.InfoCtx(ctx, "Stopping trigger manager")

	var errs []error
	if err := scheduler.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("failed to stop scheduler: %w", err))
	}
	if err := webhookHandler.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("failed to stop webhook handler: %w", err))
	}
	if err := siem.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("failed to stop SIEM integration: %w", err))
	}
	if len(errs) > 0 {
		logger.ErrorCtx(ctx, "Errors occurred while stopping trigger manager",
			"error_count", len(errs))
		return fmt.Errorf("multiple errors occurred during shutdown: %v", errs)
	}

	logger.InfoCtx(ctx, "Trigger manager stopped successfully")
	return nil
}

// triggerCredentialRef names a new trigger credential within its tenant's secrets
// (Issue #4641). The tenant is not part of the name: the credential is stored
// with the trigger's tenant, and a tenant ID may itself contain "/", which in
// the name would make the combined "<tenant>/<ref>" key ambiguous. Every write gets a
// fresh name (Epic #6490): a write that does not apply (a refused insert, a lost
// compare, an undo) deletes only its own new keys and never touches the credential of
// the stored trigger. Readers follow the reference in the record, never rebuild the
// name; records written with the earlier fixed names keep working.
func triggerCredentialRef(triggerID, kind string) string {
	return "trigger-" + triggerID + "-" + kind + "-" + uuid.New().String()
}

// credentialRefsIn lists record's non-empty webhook credential references.
func credentialRefsIn(record *business.TriggerRecord) []string {
	var refs []string
	for _, ref := range []string{record.BearerTokenRef, record.HMACSecretRef, record.APICredentialRef,
		record.BasicUsernameRef, record.BasicCredentialRef} {
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	return refs
}

// deleteTriggerSecrets deletes refs, credentials of a trigger of tenantID; a failure is
// logged only (an orphaned credential is referenced by no record).
func (tm *TriggerManagerImpl) deleteTriggerSecrets(ctx context.Context, tenantID string, refs []string) {
	if tm.secretStore == nil {
		return
	}
	for _, ref := range refs {
		if err := tm.deleteTriggerSecret(ctx, tenantID, ref); err != nil {
			tm.logger.WarnCtx(ctx, "failed to clean up a trigger credential",
				"ref", logging.SanitizeLogValue(ref), "error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// dropUnreferencedRefs deletes the credentials of refs that triggerID's stored record,
// re-read now, does not reference. It follows a store call whose error leaves open
// whether the write applied; a failed re-read leaves every credential in place (an
// orphaned credential is acceptable, a record naming a deleted one is not). It reads
// detached from the request.
func (tm *TriggerManagerImpl) dropUnreferencedRefs(ctx context.Context, tenantID, triggerID string, refs []string) {
	if len(refs) == 0 || tm.triggerStore == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTailTimeout)
	defer cancel()
	record, err := tm.storedRecord(rctx, triggerID)
	if err != nil {
		tm.logger.WarnCtx(ctx, "trigger credentials left in place: the stored record could not be read",
			"trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	keep := map[string]bool{}
	for _, ref := range credentialRefsIn(record) {
		keep[ref] = true
	}
	var drop []string
	for _, ref := range refs {
		if !keep[ref] {
			drop = append(drop, ref)
		}
	}
	tm.deleteTriggerSecrets(rctx, tenantID, drop)
}

// dropReplacedRefs deletes the credentials before references that after no longer
// does: run once a write that replaced before with after is final.
func (tm *TriggerManagerImpl) dropReplacedRefs(ctx context.Context, before, after *business.TriggerRecord) {
	if before == nil || after == nil {
		return
	}
	kept := map[string]bool{}
	for _, ref := range credentialRefsIn(after) {
		kept[ref] = true
	}
	var gone []string
	for _, ref := range credentialRefsIn(before) {
		if !kept[ref] {
			gone = append(gone, ref)
		}
	}
	tm.deleteTriggerSecrets(ctx, before.TenantID, gone)
}

// validateTriggerID refuses a trigger ID that could not be used safely as part
// of a secret name or a path: one containing a path separator or "..".
func validateTriggerID(id string) error {
	if strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return invalidDefinition("invalid trigger id: must not contain '/', '\\' or '..': %q", id)
	}
	return nil
}

// getTriggerCredential reads a trigger credential stored under the trigger's tenant.
// It addresses the secret by (tenant, ref) through secretsif.TenantSecretAccessor
// when the store offers it: a tenant ID may contain "/", which makes the combined
// "<tenant>/<ref>" key the plain SecretStore API takes ambiguous (Issue #4641).
// Stores without the accessor are addressed by the combined key.
func (tm *TriggerManagerImpl) getTriggerCredential(ctx context.Context, tenantID, ref string) (*secretsif.Secret, error) {
	if acc, ok := tm.secretStore.(secretsif.TenantSecretAccessor); ok {
		return acc.GetTenantSecret(ctx, tenantID, ref)
	}
	return tm.secretStore.GetSecret(ctx, tenantID+"/"+ref)
}

// deleteTriggerSecret removes a trigger credential, addressed as getTriggerCredential
// reads it.
func (tm *TriggerManagerImpl) deleteTriggerSecret(ctx context.Context, tenantID, ref string) error {
	if acc, ok := tm.secretStore.(secretsif.TenantSecretAccessor); ok {
		return acc.DeleteTenantSecret(ctx, tenantID, ref)
	}
	return tm.secretStore.DeleteSecret(ctx, tenantID+"/"+ref)
}

// SetPersistence gives the manager the durable trigger store and the secret
// store for trigger credentials (Issue #4641). The controller passes the storage
// manager's trigger store — a StorageProvider such as flatfile may not implement
// one, and without a store triggers live in memory only and are lost on restart.
// Call before Start, which reloads every tenant's triggers from the store.
func (tm *TriggerManagerImpl) SetPersistence(triggerStore business.TriggerStore, secretStore secretsif.SecretStore) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	tm.triggerStore = triggerStore
	tm.secretStore = secretStore
}

// CreateTrigger creates a new trigger
func (tm *TriggerManagerImpl) CreateTrigger(ctx context.Context, trigger *Trigger) error {
	bad := badExpressions(trigger)
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	tenantID := extractTenantFromContext(ctx)
	if tenantID == "" {
		return fmt.Errorf("tenant context required to create a trigger")
	}
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	// Generate ID if not provided
	generatedID := trigger.ID == ""
	if generatedID {
		trigger.ID = tm.generateTriggerID()
	}
	if err := validateTriggerID(trigger.ID); err != nil {
		return err
	}

	// The tenant always comes from the authenticated context, never from the
	// caller-supplied trigger body (Issue #4326) — otherwise a request body could
	// name any tenant and create a trigger outside the caller's own tenant.
	trigger.TenantID = tenantID

	// The owner is the authenticated principal, never a value in the request body:
	// a caller must not be able to name another principal as the trigger's creator.
	// The ownerless marker is computed on read and never stored.
	principal := extractPrincipalFromContext(ctx)
	trigger.CreatedBy = principal
	trigger.UpdatedBy = principal
	clearComputed(trigger)

	// Set timestamps
	now := time.Now()
	trigger.CreatedAt = now
	trigger.UpdatedAt = now

	// The owner and the authorization record are server-set (ADR-036 Amendment 3), and
	// only a set-up authorizer vouches for them: without one the trigger has no owner
	// and the fire-time check refuses it (owner_unknown). The pinned content hash is set
	// by the authorizer only.
	tm.setCreatedOwner(trigger, principal, now)
	// The fire record is server-set only, never taken from a request body.
	trigger.LastFire = nil
	trigger.RecentFires = nil
	trigger.Stopped, trigger.ScheduleFailures = nil, nil
	trigger.LastDisabledAt = time.Time{}
	carryScheduledAt(trigger, &Trigger{})

	// Set default status
	if trigger.Status == "" {
		trigger.Status = TriggerStatusActive
	}

	logger.InfoCtx(ctx, "Creating trigger",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"type", logging.SanitizeLogValue(string(trigger.Type)),
		"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName))

	// Validate trigger configuration
	if err := validateTrigger(trigger, nil, bad); err != nil {
		return fmt.Errorf("trigger validation failed: %w", err)
	}

	// Refuse a duplicate ID, then run the set-up check and audit, before anything
	// is stored.
	if err := tm.admitNewLocked(ctx, trigger); err != nil {
		return err
	}

	// Store in memory
	tm.triggers[trigger.ID] = trigger

	// Persist to storage: insert-only, never over an existing record of any tenant.
	if err := tm.insertTriggerLocked(ctx, trigger, generatedID); err != nil {
		// Remove from memory if storage fails
		delete(tm.triggers, trigger.ID)
		tm.recordNotMade(ctx, SetupActionCreate, trigger, nil, notMadeStoreFailed)
		logger.ErrorCtx(ctx, "Failed to save trigger to storage",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to save trigger: %w", err)
	}

	// Register with appropriate handler
	if err := tm.registerTriggerWithHandler(ctx, trigger); err != nil {
		// Clean up on registration failure
		delete(tm.triggers, trigger.ID)
		reason := notMadeRegisterFailed
		if delErr := tm.deleteTriggerFromStorage(ctx, trigger.ID); delErr != nil {
			reason = "register_failed_not_undone"
			logger.ErrorCtx(ctx, "Failed to delete trigger from storage during cleanup", "trigger_id", logging.SanitizeLogValue(trigger.ID), "error", logging.SanitizeLogValue(delErr.Error()))
		}
		tm.recordNotMade(ctx, SetupActionCreate, trigger, nil, reason)
		logger.ErrorCtx(ctx, "Failed to register trigger with handler",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to register trigger: %w", err)
	}

	logger.InfoCtx(ctx, "Trigger created successfully",
		"trigger_id", logging.SanitizeLogValue(trigger.ID))

	return nil
}

// UpdateTrigger updates an existing trigger. The write is conditional on the stored
// record the update was decided on (writeExistingLocked); when it changed in between, the
// update is decided again once on the fresh record.
func (tm *TriggerManagerImpl) UpdateTrigger(ctx context.Context, trigger *Trigger) error {
	bad := badExpressions(trigger)
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	status, stopped := trigger.Status, trigger.Stopped
	err := tm.retryOnChangeLocked(func() error {
		trigger.Status, trigger.Stopped = status, stopped
		return tm.updateTriggerLocked(ctx, trigger, bad)
	})
	tm.recordLostCompare(ctx, SetupActionUpdate, trigger, err)
	return err
}

// updateTriggerLocked is one attempt of UpdateTrigger on this node's copy, reconciled
// from the store first. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) updateTriggerLocked(ctx context.Context, trigger *Trigger, bad map[string]string) error {
	_ = tm.reconcileFromStoreLocked(ctx) // logged there; this node's copy answers

	tenantID := extractTenantFromContext(ctx)
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Updating trigger",
		"trigger_id", logging.SanitizeLogValue(trigger.ID))

	// Decided on the stored record as read now (this node's copy when it is current).
	base, err := tm.decisionBaseLocked(ctx, trigger.ID)
	if err != nil {
		return err
	}
	existingTrigger := base.t

	// Ensure tenant ID matches (security check)
	if existingTrigger.TenantID != tenantID {
		logger.WarnCtx(ctx, "Attempted to update trigger from different tenant",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"existing_tenant", logging.SanitizeLogValue(existingTrigger.TenantID),
			"request_tenant", logging.SanitizeLogValue(tenantID))
		return ErrTriggerNotFound
	}

	// Preserve creation timestamp and update modification timestamp
	trigger.CreatedAt = existingTrigger.CreatedAt
	trigger.UpdatedAt = time.Now()
	trigger.TenantID = existingTrigger.TenantID
	// The update body is decoded into a fresh Trigger, so the owner must be carried
	// over from the stored trigger or it would be wiped; UpdatedBy is the caller.
	trigger.CreatedBy = existingTrigger.CreatedBy
	principal := extractPrincipalFromContext(ctx)
	trigger.UpdatedBy = principal
	clearComputed(trigger)
	// The owner is carried over, never taken from the body; the SetupAuthorizer
	// refuses an update by anyone but the owner (ErrNotTriggerOwner).
	trigger.Owner = existingTrigger.Owner
	// The fire record is server-set: the last fire is carried over and a successful
	// update clears a stop.
	trigger.LastFire = existingTrigger.LastFire
	trigger.RecentFires = existingTrigger.RecentFires
	trigger.ScheduleFailures = nil
	// A body that names no status keeps the stored one, and so does one that sends back the
	// error a read answered: stored, either would stop the trigger for good.
	if trigger.Status == "" || trigger.Status == TriggerStatusError {
		trigger.Status = existingTrigger.Status
	}
	// A revoked set-up stays revoked and inactive (only a claim resumes it); any other
	// stop is cleared.
	keepRevokedInactive(trigger, existingTrigger)
	carryLastDisabled(trigger, existingTrigger)
	carryScheduledAt(trigger, existingTrigger)
	// The pinned content hash and the grant tenant are set by the set-up authorizer,
	// never by the body.
	trigger.WorkflowHash = ""
	clearServerSetAuthority(trigger)
	trigger.AuthorizedBy = principal
	trigger.AuthorizedAt = trigger.UpdatedAt

	// Validate updated configuration
	if err := validateTrigger(trigger, existingTrigger, bad); err != nil {
		return fmt.Errorf("trigger validation failed: %w", err)
	}

	// Set-up check before anything is stored; its success is audited once the write
	// applied.
	if err := tm.authorizeSetupAudited(ctx, SetupActionUpdate, trigger, existingTrigger); err != nil {
		return err
	}
	if tm.setupAuthorizer == nil {
		// Nothing re-pinned the content: keep the stored pin.
		trigger.WorkflowHash = existingTrigger.WorkflowHash
	}
	if setupFieldsEqual(trigger, existingTrigger) {
		trigger.AuthorizedBy = existingTrigger.AuthorizedBy
		trigger.AuthorizedAt = existingTrigger.AuthorizedAt
	}

	// The update body decides the webhook credentials, as on this node's copy.
	update := setupWrite{action: SetupActionUpdate, rule: keepRevocation, plan: writeCredentials, inMemory: true}
	if err := tm.replaceTriggerLocked(ctx, base, trigger, update); err != nil {
		return err
	}

	logger.InfoCtx(ctx, "Trigger updated successfully",
		"trigger_id", logging.SanitizeLogValue(trigger.ID))

	return nil
}

// setupWrite is how replaceTriggerLocked writes an update or a claim: the audited
// action, the rule for a revocation found at write time, the credential plan, and
// whether the written trigger goes into memory (false: it holds no credential values,
// so the next reconcile loads it from the store).
type setupWrite struct {
	action   SetupAction
	rule     revocationRule
	plan     credPlan
	inMemory bool
}

// setupTailTimeout bounds what follows an applied update or claim (registration, the
// success audit, an undo and the credential clean-up). That runs detached from the
// request, so a client that goes away cannot leave an applied change unaudited.
const setupTailTimeout = 30 * time.Second

// replaceTriggerLocked writes trigger over base (the record it was decided on),
// conditional on base.expected (writeExistingLocked), swaps it in memory and in its
// handler, and makes it final: its success is audited and the credentials it replaced
// are deleted. A write that fails restores base. Once the write applied, the rest runs
// detached from the request (setupTailTimeout). It fails closed: a registration or a
// success audit that fails undoes the write (undoOrReportLocked). Only an active trigger
// is registered with its handler. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) replaceTriggerLocked(ctx context.Context, base writeBase, trigger *Trigger, w setupWrite) error {
	base.rearm = tm.keepArmedLocked(base)
	armed := !base.fromStore && replacesArmed(base.t, trigger)
	if !armed {
		tm.unregisterReplacedLocked(ctx, base, trigger.ID)
	}
	applied, err := tm.writeExistingLocked(ctx, trigger, base.expected, w.rule, w.plan)
	if err != nil {
		tm.restoreUnwrittenLocked(ctx, base, trigger.ID, err)
		return fmt.Errorf("failed to save trigger: %w", err)
	}
	if armed { // the write can have found a revocation, and stored the trigger inactive
		tm.unregisterForLocked(ctx, base.t, trigger, "failed to unregister a revoked trigger")
	}
	tail, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTailTimeout)
	defer cancel()
	if err := tm.installWrittenLocked(tail, trigger, w.inMemory); err != nil {
		return tm.undoOrReportLocked(tail, w.action, base, trigger, applied, "register_failed_not_undone",
			fmt.Errorf("failed to register trigger: %w", err))
	}
	if err := tm.recordSetupSuccess(tail, w.action, trigger, base.t); err != nil {
		return tm.undoOrReportLocked(tail, w.action, base, trigger, applied, "audit_failed_not_undone", err)
	}
	tm.dropReplacedRefs(tail, applied.prev, applied.written)
	return nil
}

// restoreUnwrittenLocked puts base back after a write over it failed (a base rebuilt
// from the store is left for the next reconcile). The caller holds tm.mutex.
func (tm *TriggerManagerImpl) restoreUnwrittenLocked(ctx context.Context, base writeBase, triggerID string, cause error) {
	if base.fromStore {
		tm.forgetCopyLocked(ctx, triggerID)
	} else {
		tm.registerIfActive(ctx, base.t, "Failed to re-register old trigger during rollback")
		base.rearm()
	}
	tm.logger.WithTenant(logging.SanitizeLogValue(base.t.TenantID)).ErrorCtx(ctx, "Failed to save updated trigger to storage",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"error", logging.SanitizeLogValue(cause.Error()))
}

// installWrittenLocked puts the written trigger in memory and, when active, registers
// it with its handler; without inMemory it leaves this node's copy for the next
// reconcile. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) installWrittenLocked(ctx context.Context, trigger *Trigger, inMemory bool) error {
	if !inMemory {
		tm.forgetCopyLocked(ctx, trigger.ID)
		return nil
	}
	tm.triggers[trigger.ID] = trigger
	if trigger.Status != TriggerStatusActive {
		return nil
	}
	if err := tm.registerTriggerWithHandler(ctx, trigger); err != nil {
		tm.logger.WithTenant(logging.SanitizeLogValue(trigger.TenantID)).ErrorCtx(ctx, "Failed to register updated trigger",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return err
	}
	return nil
}

// errSetupUnaudited: a written update or claim could not be completed and audited and
// could not be undone either, so it stays. The answer does not say it was not made.
var errSetupUnaudited = NewSetupError(ErrSetupAuditUnavailable, "audit_failed",
	"the change could not be audited; reload the trigger to see its current state")

// undoOrReportLocked undoes an applied write that could not be completed (cause): when
// the undo applies, the change was not made and cause is returned. When it does not,
// the write stays: a failure event with reason says it was not undone, and the answer
// (errSetupUnaudited) does not claim the change was not made. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) undoOrReportLocked(ctx context.Context, action SetupAction, base writeBase, written *Trigger, applied *appliedWrite, reason string, cause error) error {
	if tm.undoWriteLocked(ctx, base, written, applied) {
		if errors.Is(cause, ErrSetupAuditUnavailable) {
			tm.recordNotMade(ctx, action, written, base.t, notMadeAuditFailed)
		}
		return cause
	}
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: "trigger." + string(action), Trigger: written,
		Previous: base.t, Settled: true, Result: SetupAuditFailure, Reason: reason})
	return errSetupUnaudited
}

// unregisterReplacedLocked unregisters what a write over base replaces: base itself, or,
// for a base rebuilt from the store, this node's own copy, which may still be registered
// while not current. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) unregisterReplacedLocked(ctx context.Context, base writeBase, triggerID string) {
	if base.fromStore {
		if local, ok := tm.triggers[triggerID]; ok {
			tm.unregisterActiveLocked(ctx, local, "failed to unregister this node's copy of a trigger written from the store")
		}
		return
	}
	if err := tm.unregisterTriggerFromHandler(ctx, base.t); err != nil {
		tm.logger.WithTenant(logging.SanitizeLogValue(base.t.TenantID)).WarnCtx(ctx, "Failed to unregister old trigger",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// undoWriteLocked undoes the applied write of written over base: base is written back
// with the credential references it had (their credentials are not deleted until a
// write is final), conditional on what was just written, the new credentials are
// deleted, and base takes written's place in memory and in its handler (a base rebuilt
// from the store is left for the next reconcile). It reports whether the undo applied;
// when it did not, the write stays, this node's copy is left for the next reconcile and
// nothing of base is registered. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) undoWriteLocked(ctx context.Context, base writeBase, written *Trigger, applied *appliedWrite) bool {
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(base.t.TenantID))
	if current, ok := tm.triggers[written.ID]; ok && current == written {
		tm.unregisterActiveLocked(ctx, written, "failed to unregister a trigger being restored")
	}
	rollback := *base.t
	undone, err := tm.writeExistingLocked(ctx, &rollback, written.UpdatedAt, liftRevocation, credPlan{from: applied.prev})
	if err != nil {
		logger.ErrorCtx(ctx, "Failed to undo a trigger write; the write stays", "trigger_id", logging.SanitizeLogValue(base.t.ID), "error", logging.SanitizeLogValue(err.Error()))
		tm.forgetCopyLocked(ctx, written.ID)
		// Which credentials the store still names is read, not assumed: the undo may
		// have applied before its error.
		refs := append(credentialRefsIn(applied.prev), credentialRefsIn(applied.written)...)
		tm.dropUnreferencedRefs(ctx, base.t.TenantID, written.ID, refs)
		return false
	}
	tm.dropReplacedRefs(ctx, applied.written, undone.written)
	if base.fromStore {
		tm.forgetCopyLocked(ctx, written.ID)
		return true
	}
	tm.triggers[written.ID] = &rollback
	tm.registerIfActive(ctx, &rollback, "Failed to re-register old trigger during rollback")
	base.rearm()
	return true
}

// recordLostCompare records, once per request, an update or claim that lost its
// conditional write twice (ErrTriggerChanged) as a failure.
func (tm *TriggerManagerImpl) recordLostCompare(ctx context.Context, action SetupAction, t *Trigger, err error) {
	if !errors.Is(err, ErrTriggerChanged) || t == nil {
		return
	}
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: "trigger." + string(action), Trigger: t,
		Result: SetupAuditFailure, Reason: ReasonTriggerChanged})
}

// registerIfActive registers t with its handler when it is active, logging msg on a
// failure.
func (tm *TriggerManagerImpl) registerIfActive(ctx context.Context, t *Trigger, msg string) {
	if t.Status != TriggerStatusActive {
		return
	}
	if err := tm.registerTriggerWithHandler(ctx, t); err != nil {
		tm.logger.WithTenant(logging.SanitizeLogValue(t.TenantID)).ErrorCtx(ctx, msg, "trigger_id", logging.SanitizeLogValue(t.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// DeleteTrigger deletes a trigger
func (tm *TriggerManagerImpl) DeleteTrigger(ctx context.Context, triggerID string) error {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	_ = tm.reconcileFromStoreLocked(ctx) // logged there; this node's copy answers

	tenantID := extractTenantFromContext(ctx)
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Deleting trigger",
		"trigger_id", logging.SanitizeLogValue(triggerID))

	// Check if trigger exists
	trigger, exists := tm.triggers[triggerID]
	if !exists {
		return tm.absentTrigger(ctx, triggerID, tenantID)
	}

	// Ensure tenant ID matches (security check)
	if trigger.TenantID != tenantID {
		logger.WarnCtx(ctx, "Attempted to delete trigger from different tenant",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"trigger_tenant", logging.SanitizeLogValue(trigger.TenantID),
			"request_tenant", logging.SanitizeLogValue(tenantID))
		return ErrTriggerNotFound
	}

	// Unregister from handler
	if err := tm.unregisterTriggerFromHandler(ctx, trigger); err != nil {
		logger.WarnCtx(ctx, "Failed to unregister trigger from handler",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))
		// Continue with deletion despite unregistration failure
	}

	// Remove from memory
	delete(tm.triggers, triggerID)

	// Remove from storage
	if err := tm.deleteTriggerFromStorage(ctx, triggerID); err != nil {
		logger.ErrorCtx(ctx, "Failed to delete trigger from storage",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))
		// Don't restore to memory since we want to delete it
		return fmt.Errorf("failed to delete trigger from storage: %w", err)
	}
	tm.recordDone(ctx, "trigger.delete", trigger)

	logger.InfoCtx(ctx, "Trigger deleted successfully",
		"trigger_id", logging.SanitizeLogValue(triggerID))

	return nil
}

// errTriggerUnreadable means that the trigger is stored and this node cannot decode it, so
// it is not loaded here. Another node may still fire it.
var errTriggerUnreadable = errors.New("the stored trigger cannot be read by this node; nothing was changed")

// absentTrigger returns the error for a trigger of tenantID that is not loaded:
// errTriggerUnreadable when its record is stored and does not decode, else
// ErrTriggerNotFound, also for a trigger of another tenant.
func (tm *TriggerManagerImpl) absentTrigger(ctx context.Context, triggerID, tenantID string) error {
	if tm.triggerStore == nil {
		return ErrTriggerNotFound
	}
	record, err := tm.triggerStore.GetTrigger(ctx, triggerID)
	if err != nil || record.TenantID != tenantID {
		return ErrTriggerNotFound
	}
	if _, err := triggerFromRecord(record); err != nil {
		return errTriggerUnreadable
	}
	return ErrTriggerNotFound
}

// GetTrigger retrieves a trigger by ID
func (tm *TriggerManagerImpl) GetTrigger(ctx context.Context, triggerID string) (*Trigger, error) {
	_ = tm.reconcileFromStore(ctx) // logged there; this node's copy answers
	tm.mutex.RLock()
	defer tm.mutex.RUnlock()

	tenantID := extractTenantFromContext(ctx)

	trigger, exists := tm.triggers[triggerID]
	if !exists {
		return nil, ErrTriggerNotFound
	}

	// Ensure tenant ID matches (security check)
	if trigger.TenantID != tenantID {
		return nil, ErrTriggerNotFound
	}

	// Return a copy to prevent external modification
	return tm.answeredCopy(trigger), nil
}

// ListTriggers lists triggers with optional filtering
func (tm *TriggerManagerImpl) ListTriggers(ctx context.Context, filter *TriggerFilter) ([]*Trigger, error) {
	if err := tm.reconcileFromStore(ctx); err != nil && filter != nil && filter.RequireStore {
		return nil, fmt.Errorf("failed to read the triggers from the store: %w", err)
	}
	tm.mutex.RLock()
	defer tm.mutex.RUnlock()

	tenantID := extractTenantFromContext(ctx)
	if tenantID == "" {
		return nil, fmt.Errorf("tenant context required to list triggers")
	}

	triggers := make([]*Trigger, 0)

	for _, trigger := range tm.triggers {
		// Apply tenant filter (security): an absent tenant is refused above, never
		// treated as admin access to every tenant's triggers (Issue #4326).
		if trigger.TenantID != tenantID {
			continue
		}

		// Apply filters if provided
		if filter != nil {
			if !tm.matchesFilter(trigger, filter) {
				continue
			}
		}

		// Create a copy to prevent external modification; the ownerless marker is
		// set on the copy so stored state is never mutated.
		triggers = append(triggers, tm.answeredCopy(trigger))
	}

	// One order for every read, so that pages neither repeat nor skip a trigger.
	slices.SortFunc(triggers, func(a, b *Trigger) int { return strings.Compare(a.ID, b.ID) })
	return paginate(triggers, filter), nil
}

// paginate applies the filter's offset and limit to an already filtered list.
func paginate[T any](triggers []T, filter *TriggerFilter) []T {
	if filter == nil {
		return triggers
	}
	if filter.Offset > 0 && filter.Offset < len(triggers) {
		triggers = triggers[filter.Offset:]
	} else if filter.Offset >= len(triggers) {
		triggers = []T{}
	}
	if filter.Limit > 0 && filter.Limit < len(triggers) {
		triggers = triggers[:filter.Limit]
	}
	return triggers
}

// EnableTrigger enables a disabled trigger
func (tm *TriggerManagerImpl) EnableTrigger(ctx context.Context, triggerID string) error {
	return tm.setTriggerStatus(ctx, triggerID, TriggerStatusActive)
}

// DisableTrigger disables an active trigger
func (tm *TriggerManagerImpl) DisableTrigger(ctx context.Context, triggerID string) error {
	return tm.setTriggerStatus(ctx, triggerID, TriggerStatusInactive)
}

// runNowRefusalReason is the reason code of a run now that started nothing: a fire-time
// refusal, or the caller's SetupError (a caller who may not trigger the run). It is ""
// for any other outcome.
func runNowRefusalReason(err error) string {
	if reason := FireRefusalReason(err); reason != "" {
		return reason
	}
	var se *SetupError
	if errors.As(err, &se) {
		return setupReason(err)
	}
	return ""
}

// WorkflowTrigger returns the seam every fire path of this manager starts a run
// through: the cron scheduler, the in-process webhook and SIEM processors and run now
// (in the controller, the adapter that runs trigger.Firer).
func (tm *TriggerManagerImpl) WorkflowTrigger() WorkflowTrigger {
	return tm.workflowTrigger
}

// ExecuteTrigger manually executes a trigger
func (tm *TriggerManagerImpl) ExecuteTrigger(ctx context.Context, triggerID string, data map[string]interface{}) (*TriggerExecution, error) {
	_ = tm.reconcileFromStore(ctx) // logged there; this node's copy answers
	tm.mutex.RLock()
	stored, exists := tm.triggers[triggerID]
	var trigger *Trigger
	if exists {
		// A private copy: the fire path never shares the stored object.
		c := *stored
		trigger = &c
	}
	tm.mutex.RUnlock()

	if !exists {
		return nil, ErrTriggerNotFound
	}

	tenantID := extractTenantFromContext(ctx)
	// Create a fresh logger instance to avoid race conditions in concurrent tests
	logger := logging.ForModule("workflow.trigger.manager").WithTenant(logging.SanitizeLogValue(tenantID))

	// Ensure tenant ID matches (security check)
	if trigger.TenantID != tenantID {
		return nil, ErrTriggerNotFound
	}
	// A run now is started by the caller the context names: the fire-time check also
	// requires that caller, when not the owner, to be one who may trigger the run.
	ctx = withRunNow(ctx)

	logger.InfoCtx(ctx, "Manually executing trigger",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName))

	// Create execution record
	execution := &TriggerExecution{
		ID:        tm.generateExecutionID(),
		TriggerID: triggerID,
		Status:    TriggerExecutionStatusPending,
		StartTime: time.Now(),
		TriggerData: map[string]interface{}{
			"trigger_type": "manual",
			"trigger_id":   triggerID,
			"manual_data":  data,
		},
	}

	// Merge trigger variables with provided data
	workflowVariables := make(map[string]interface{})
	for k, v := range trigger.Variables {
		workflowVariables[k] = v
	}
	for k, v := range data {
		workflowVariables[k] = v
	}
	for k, v := range execution.TriggerData {
		workflowVariables[k] = v
	}

	// Execute workflow
	workflowExecution, err := tm.workflowTrigger.TriggerWorkflow(ctx, trigger, workflowVariables)

	endTime := time.Now()
	execution.EndTime = &endTime
	execution.Duration = execution.EndTime.Sub(execution.StartTime)

	if reason := runNowRefusalReason(err); reason != "" {
		// The fire-time check refused the run, or the caller may not trigger it: nothing
		// started, and the caller is told so (the REST route answers 409 with the
		// reason code, or 403 for the caller).
		logger.WarnCtx(ctx, "Manual trigger execution refused",
			"trigger_id", logging.RedactedID(triggerID), "reason", logging.SanitizeLogValue(reason))
		return nil, err
	}
	if err != nil {
		execution.Status = TriggerExecutionStatusFailed
		execution.Error = err.Error()
		execution.failureReason, _ = startFailureOf(err)
		logger.ErrorCtx(ctx, "Manual trigger execution failed",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"execution_id", logging.SanitizeLogValue(execution.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	} else {
		execution.Status = TriggerExecutionStatusSuccess
		execution.WorkflowExecutionID = workflowExecution.ID
		logger.InfoCtx(ctx, "Manual trigger execution successful",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"execution_id", logging.SanitizeLogValue(execution.ID),
			"workflow_execution_id", logging.SanitizeLogValue(workflowExecution.ID))
	}

	return execution, nil
}

// GetTriggerExecutions lists the trigger's recent fires, newest first, one entry per run
// of each fire, at most limit (limit <= 0 lists the whole history, MaxRecentFires fires).
// It reads the trigger fresh from the durable store, not this node's copy, and so needs
// no reconcile of every trigger. A
// manager whose store cannot update conditionally, or has none, reads its own copy. A trigger outside the caller's tenant is
// not found.
func (tm *TriggerManagerImpl) GetTriggerExecutions(ctx context.Context, triggerID string, limit int) ([]*TriggerExecution, error) {
	trigger, err := tm.loadForHistory(ctx, triggerID)
	if err != nil {
		return nil, err
	}
	if trigger.TenantID != extractTenantFromContext(ctx) {
		return nil, ErrTriggerNotFound
	}
	return executionsOfFires(trigger, limit), nil
}

// loadForHistory returns the trigger as stored now (see GetTriggerExecutions).
func (tm *TriggerManagerImpl) loadForHistory(ctx context.Context, triggerID string) (*Trigger, error) {
	tm.mutex.RLock()
	store := tm.triggerStore
	tm.mutex.RUnlock()
	// A store without the conditional update never receives fire records
	// (RecordTriggerFire keeps them on this node), so this node's copy is the history.
	if _, durable := store.(business.TriggerStateUpdater); store == nil || !durable {
		tm.mutex.RLock()
		defer tm.mutex.RUnlock()
		existing, ok := tm.triggers[triggerID]
		if !ok {
			return nil, ErrTriggerNotFound
		}
		c := *existing
		return &c, nil
	}
	record, err := store.GetTrigger(ctx, triggerID)
	if errors.Is(err, business.ErrTriggerNotFound) {
		return nil, ErrTriggerNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read trigger fire history: %w", err)
	}
	return triggerFromRecord(record)
}

// executionsOfFires turns the trigger's fire history into trigger executions: a started
// run is success with its workflow execution id and tenant, a target whose start failed
// is failed with its error reason (and the refused run's id when the engine recorded one), a refused fire is skipped with its reason code. IDs
// derive from the fire time and the run, so they are the same on every read.
func executionsOfFires(trigger *Trigger, limit int) []*TriggerExecution {
	out := make([]*TriggerExecution, 0)
	for _, fire := range trigger.RecentFires {
		for _, e := range executionsOfFire(trigger.ID, fire) {
			if limit > 0 && len(out) >= limit {
				return out
			}
			out = append(out, e)
		}
	}
	return out
}

func executionsOfFire(triggerID string, fire FireRecord) []*TriggerExecution {
	kind := fire.Kind
	if kind == "" {
		kind = "unknown"
	}
	data := map[string]interface{}{"trigger_type": kind, "trigger_id": triggerID}
	if fire.RunNowBy != "" {
		data["run_now_by"] = fire.RunNowBy
	}
	base := func(id string) *TriggerExecution {
		return &TriggerExecution{ID: id, TriggerID: triggerID, StartTime: fire.At, TriggerData: data}
	}
	stamp := strconv.FormatInt(fire.At.UnixNano(), 10)
	if fire.Outcome == FireOutcomeRefused {
		e := base("fire-" + stamp)
		e.Status, e.Error = TriggerExecutionStatusSkipped, fire.Reason
		return []*TriggerExecution{e}
	}
	var out []*TriggerExecution
	for i, run := range fire.Runs {
		id := run.ExecutionID
		if id == "" {
			id = fmt.Sprintf("fire-%s-%d", stamp, i)
		}
		e := base(id)
		e.TenantID, e.WorkflowExecutionID = run.Tenant, run.ExecutionID
		e.Status, e.Error = runStatus(run), run.ErrorReason
		out = append(out, e)
	}
	if len(out) == 0 { // a record without Runs (written before they existed)
		e := base("fire-" + stamp)
		e.Status, e.Error = TriggerExecutionStatusFailed, fire.Reason
		if fire.Outcome == FireOutcomeStarted {
			e.Status, e.Error = TriggerExecutionStatusSuccess, ""
			if len(fire.ExecutionIDs) > 0 {
				e.WorkflowExecutionID = fire.ExecutionIDs[0]
			}
		}
		out = append(out, e)
	}
	return out
}

// runStatus is the status of one run of a fire. A start the engine refused has an
// execution (the refused run) and a reason.
func runStatus(run FireRun) TriggerExecutionStatus {
	if run.ErrorReason != "" || run.ExecutionID == "" {
		return TriggerExecutionStatusFailed
	}
	return TriggerExecutionStatusSuccess
}

// Helper methods

func (tm *TriggerManagerImpl) generateTriggerID() string {
	return fmt.Sprintf("trigger_%s", uuid.New().String())
}

func (tm *TriggerManagerImpl) generateExecutionID() string {
	return fmt.Sprintf("exec_%s", uuid.New().String())
}

// validateTrigger refuses a definition that is not valid, with a SetupError whose message
// names the field and the reason. stored is the trigger an update replaces, nil for a create,
// and bad is badExpressions(trigger).
func validateTrigger(trigger, stored *Trigger, bad map[string]string) error {
	if trigger.Name == "" {
		return invalidDefinition("trigger name is required")
	}

	if trigger.WorkflowName == "" {
		return invalidDefinition("workflow name is required")
	}

	if trigger.Type == "" {
		return invalidDefinition("trigger type is required")
	}

	if err := refuseErrorNotify(trigger.ErrorHandling); err != nil {
		return err
	}
	if err := validateTypeConfig(trigger); err != nil {
		return err
	}
	return refuseUnknownValues(trigger, stored, bad)
}

// validateTypeConfig is validateTrigger for the configuration block of the trigger's type.
func validateTypeConfig(trigger *Trigger) error {
	switch trigger.Type {
	case TriggerTypeSchedule:
		return checkSchedule(trigger)

	case TriggerTypeWebhook:
		if trigger.Webhook == nil {
			return invalidDefinition("webhook configuration is required for webhook triggers")
		}
		return validateWebhookConfig(trigger.ID, trigger.Webhook)

	case TriggerTypeSIEM:
		if trigger.SIEM == nil {
			return invalidDefinition("SIEM configuration is required for SIEM triggers")
		}
		return validateSIEMDefinition(trigger.SIEM)

	case TriggerTypeManual:
		// Manual triggers don't require additional configuration
		return nil

	default:
		return invalidDefinition("unsupported trigger type: %q", trigger.Type)
	}
}

// refuseUnrunnable refuses status active for t when its schedule cannot run: it would show
// active and never fire.
func refuseUnrunnable(t *Trigger, status TriggerStatus) error {
	if status != TriggerStatusActive {
		return nil
	}
	return checkSchedule(t)
}

// checkSchedule refuses a schedule trigger whose schedule cannot run or is missing; nil for
// a trigger of another type.
func checkSchedule(t *Trigger) error {
	if t.Type != TriggerTypeSchedule {
		return nil
	}
	if t.Schedule == nil {
		return scheduleRefusal("the trigger has no schedule")
	}
	_, _, err := new(CronScheduler).firstDue(t.Schedule, time.Now()) // reads no scheduler state
	return err
}

// nodeTimezones are the names of the time zone of whichever node reads the schedule.
var nodeTimezones = []string{"Local", "localtime", "posixrules"}

// refuseNodeTimezone refuses a schedule in the time zone of the node. A schedule stored so
// (nil for a new trigger) by an earlier release still runs, and a change of something else
// keeps it.
func refuseNodeTimezone(proposed, stored *Trigger) error {
	if proposed.Type != TriggerTypeSchedule || proposed.Schedule == nil || !slices.Contains(nodeTimezones, proposed.Schedule.Timezone) {
		return nil
	}
	if stored != nil && stored.Schedule != nil && stored.Schedule.Timezone == proposed.Schedule.Timezone {
		return nil
	}
	return scheduleRefusal(fmt.Sprintf("time zone %q is that of a controller node: name one, for example \"Europe/Berlin\" or \"UTC\"", proposed.Schedule.Timezone))
}

func validateWebhookConfig(triggerID string, config *WebhookConfig) error {
	if config.Path == "" {
		return invalidDefinition("webhook path is required")
	}
	if config.Authentication.holdsCredential() {
		return validateCredentialID(triggerID)
	}
	return nil
}

// maxCredentialIDBytes is the longest id of a trigger with a webhook credential: the name of
// its secret (triggerCredentialRef) must fit in a file name on every secret store.
const maxCredentialIDBytes = 190

// validateCredentialID refuses the id of a trigger with a webhook credential when no secret
// can be stored under a name that holds it.
func validateCredentialID(id string) error {
	if strings.ContainsAny(id, ":*?<>|\"\x00") {
		return invalidDefinition("invalid trigger id: with a webhook credential it must not contain any of : * ? < > | \" or a null byte: %q", id)
	}
	if len(id) > maxCredentialIDBytes {
		return invalidDefinition("invalid trigger id: with a webhook credential it must be at most %d bytes long: %q", maxCredentialIDBytes, id)
	}
	return nil
}

// validateSIEMDefinition checks a siem block with the rules its registration has, before
// anything is stored.
func validateSIEMDefinition(config *SIEMConfig) error {
	if len(config.EventTypes) == 0 {
		return invalidDefinition("at least one event type is required (event_types)")
	}
	if err := validateSIEMConfig(config); err != nil {
		return invalidDefinition("%s", err.Error())
	}
	return nil
}

func (tm *TriggerManagerImpl) registerTriggerWithHandler(ctx context.Context, trigger *Trigger) error {
	switch trigger.Type {
	case TriggerTypeSchedule:
		if tm.scheduler == nil {
			return fmt.Errorf("no scheduler to register trigger %s with", trigger.ID)
		}
		return tm.scheduler.ScheduleWorkflow(ctx, trigger, tm.armedSinceLocked(trigger))

	case TriggerTypeWebhook:
		if tm.webhookHandler == nil {
			return fmt.Errorf("no webhook handler to register trigger %s with", trigger.ID)
		}
		return tm.webhookHandler.RegisterWebhook(ctx, trigger)

	case TriggerTypeSIEM:
		if tm.siemIntegration == nil {
			return fmt.Errorf("no SIEM integration to register trigger %s with", trigger.ID)
		}
		return tm.siemIntegration.RegisterSIEMTrigger(ctx, trigger)

	case TriggerTypeManual:
		// Manual triggers don't need registration with handlers
		return nil

	default:
		return fmt.Errorf("unsupported trigger type: %s", trigger.Type)
	}
}

func (tm *TriggerManagerImpl) unregisterTriggerFromHandler(ctx context.Context, trigger *Trigger) error {
	switch trigger.Type {
	case TriggerTypeSchedule:
		return tm.scheduler.UnscheduleWorkflow(ctx, trigger.ID)

	case TriggerTypeWebhook:
		return tm.webhookHandler.UnregisterWebhook(ctx, trigger.ID)

	case TriggerTypeSIEM:
		return tm.siemIntegration.UnregisterSIEMTrigger(ctx, trigger.ID)

	case TriggerTypeManual:
		// Manual triggers don't need unregistration from handlers
		return nil

	default:
		return fmt.Errorf("unsupported trigger type: %s", trigger.Type)
	}
}

// carryLastDisabled keeps next's server-set LastDisabledAt from existing, and records
// it now (next.UpdatedAt) when the update makes the trigger inactive or active again
// (Epic #6900): a run started before either stays revoked.
func carryLastDisabled(next, existing *Trigger) {
	next.LastDisabledAt = existing.LastDisabledAt
	if next.Status != existing.Status && (next.Status != TriggerStatusActive || existing.Status != TriggerStatusActive) {
		next.LastDisabledAt = next.UpdatedAt.UTC()
	}
}

// setTriggerStatus enables or disables a trigger. The write is conditional on the
// stored record the change was decided on; when it changed in between (a revocation, a
// stop, a claim), the change is decided again once on the fresh record.
func (tm *TriggerManagerImpl) setTriggerStatus(ctx context.Context, triggerID string, status TriggerStatus) error {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	return tm.retryOnChangeLocked(func() error { return tm.setTriggerStatusLocked(ctx, triggerID, status) })
}

// setTriggerStatusLocked is one attempt of setTriggerStatus on this node's copy,
// reconciled from the store first. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) setTriggerStatusLocked(ctx context.Context, triggerID string, status TriggerStatus) error {
	_ = tm.reconcileFromStoreLocked(ctx) // logged there; this node's copy answers

	tenantID := extractTenantFromContext(ctx)
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	// Decided on the stored record as read now (this node's copy when it is current), so
	// a trigger whose reload failed on this node can still be disabled.
	base, err := tm.decisionBaseLocked(ctx, triggerID)
	if err != nil {
		return err
	}
	trigger := base.t

	// Ensure tenant ID matches (security check)
	if trigger.TenantID != tenantID {
		return ErrTriggerNotFound
	}
	if err := tm.refuseEnable(ctx, trigger, status); err != nil {
		return err
	}

	// Copy-on-write: scheduler, webhook and fire goroutines may hold the old object.
	oldStatus := trigger.Status
	next := *trigger
	next.Status = status
	next.UpdatedAt = time.Now()
	// Stamped when the trigger is made inactive and again when it is made active
	// (Epic #6900): no run starts while it is inactive, so every run started before
	// the re-enable stays revoked, whatever the clocks of the nodes that did either.
	if status != TriggerStatusActive || oldStatus != TriggerStatusActive {
		next.LastDisabledAt = next.UpdatedAt.UTC()
	}
	next.UpdatedBy = extractPrincipalFromContext(ctx)
	// Enabling clears a stop (the next fire checks the owner again); an admin's disable
	// clears it too, since the disable is now why the trigger is inactive, so a later
	// claim does not re-activate it. A revocation is kept by a disable (an enable of a
	// revoked trigger is refused above): only a claim resumes it. The last fire is kept
	// either way.
	next.Stopped = revocationKeptBy(keptRevocation(trigger), status)
	next.ScheduleFailures = nil
	carryScheduledAt(&next, trigger)

	// Update in storage, conditional on the record this was decided on.
	rule := keepRevocation
	if status == TriggerStatusActive {
		rule = refuseIfRevoked
	}
	if _, err := tm.writeExistingLocked(ctx, &next, base.expected, rule, keepCredentials); err != nil {
		logger.ErrorCtx(ctx, "Failed to update trigger status in storage",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to update trigger status: %w", err)
	}
	trigger = &next
	if base.fromStore {
		// No credential values in memory: the next reconcile loads it from the store.
		tm.forgetCopyLocked(ctx, triggerID)
	} else {
		tm.triggers[triggerID] = &next
		tm.syncHandlerForStatus(ctx, base.t, trigger)
	}
	if status == TriggerStatusActive {
		tm.recordDone(ctx, "trigger.enable", trigger)
	} else {
		tm.recordDone(ctx, "trigger.disable", trigger)
	}

	logger.InfoCtx(ctx, "Trigger status updated",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"old_status", logging.SanitizeLogValue(string(oldStatus)),
		"new_status", logging.SanitizeLogValue(string(status)))

	return nil
}

// refuseEnable refuses, and audits as a denied trigger.enable, an enable of a trigger whose
// set-up was revoked with its owner's access (a person must claim it) or whose schedule
// cannot run.
func (tm *TriggerManagerImpl) refuseEnable(ctx context.Context, t *Trigger, status TriggerStatus) error {
	err := refuseUnrunnable(t, status)
	if status == TriggerStatusActive && t.Revoked() {
		err = errTriggerRevoked
	}
	if err != nil {
		tm.recordDenied(ctx, "trigger.enable", t, err)
	}
	return err
}

// syncHandlerForStatus registers or unregisters the trigger with its handler when a
// status change of old activates or deactivates a handler-backed trigger. A schedule that
// error_handling stopped is armed anew: the due time it holds came while it was stopped.
// Handler failures are logged and never fail the status update.
func (tm *TriggerManagerImpl) syncHandlerForStatus(ctx context.Context, old, trigger *Trigger) {
	oldStatus, status := old.Status, trigger.Status
	if old.scheduleStopped() {
		tm.unregisterActiveLocked(ctx, old, "failed to unregister a stopped schedule")
		oldStatus = TriggerStatusInactive
	}
	logger := tm.logger.WithTenant(logging.SanitizeLogValue(trigger.TenantID))
	// Handle handler registration/unregistration for every handler-backed trigger type
	if slices.Contains([]TriggerType{TriggerTypeSchedule, TriggerTypeWebhook, TriggerTypeSIEM}, trigger.Type) {
		if status == TriggerStatusActive && oldStatus != TriggerStatusActive {
			// Register with scheduler when activating
			if err := tm.registerTriggerWithHandler(ctx, trigger); err != nil {
				logger.WarnCtx(ctx, "Failed to register trigger with scheduler during activation",
					"trigger_id", logging.SanitizeLogValue(trigger.ID),
					"error", logging.SanitizeLogValue(err.Error()))
				// Don't fail the status update for this
			}
		} else if status == TriggerStatusInactive && oldStatus == TriggerStatusActive {
			// Unregister from scheduler when deactivating
			if err := tm.unregisterTriggerFromHandler(ctx, trigger); err != nil {
				logger.WarnCtx(ctx, "Failed to unregister trigger from scheduler during deactivation",
					"trigger_id", logging.SanitizeLogValue(trigger.ID),
					"error", logging.SanitizeLogValue(err.Error()))
				// Don't fail the status update for this
			}
		}
	}
}

func (tm *TriggerManagerImpl) matchesFilter(trigger *Trigger, filter *TriggerFilter) bool {
	if filter.TenantID != "" && trigger.TenantID != filter.TenantID {
		return false
	}

	if filter.Type != "" && trigger.Type != filter.Type {
		return false
	}

	if filter.Status != "" && trigger.Status != filter.Status {
		return false
	}

	if len(filter.Tags) > 0 {
		hasMatchingTag := false
		for _, filterTag := range filter.Tags {
			for _, triggerTag := range trigger.Tags {
				if filterTag == triggerTag {
					hasMatchingTag = true
					break
				}
			}
			if hasMatchingTag {
				break
			}
		}
		if !hasMatchingTag {
			return false
		}
	}

	if !matchesCreatedWindow(trigger, filter) {
		return false
	}

	if !matchesAttention(trigger, filter.Attention) {
		return false
	}

	return true
}

func (tm *TriggerManagerImpl) loadTriggersFromStorage(ctx context.Context) error {
	if tm.triggerStore == nil {
		return nil
	}

	tenantID := extractTenantFromContext(ctx)
	tm.storeReadAt = tm.now() // also when the read fails: this node starts now
	records, err := tm.triggerStore.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: tenantID})
	if err != nil {
		return fmt.Errorf("failed to list triggers from storage: %w", err)
	}

	for _, record := range records {
		trigger, restoreErr := tm.restoreTriggerFromRecord(ctx, record)
		if restoreErr != nil {
			// Degraded load: skip trigger whose creds cannot be recovered; warn already emitted inside.
			continue
		}
		// A restored trigger must fire, not just be listed: re-register every
		// active trigger with its scheduler / webhook / SIEM handler (Issue
		// #4641). One that cannot be registered is marked errored rather than
		// shown as active while nothing would ever run it.
		tm.registerRestoredLocked(ctx, trigger)
		tm.triggers[record.ID] = trigger
	}

	return nil
}

// triggerSyncInterval is how often each controller node reconciles its trigger
// registrations with the shared trigger store (Issue #4660).
const triggerSyncInterval = 15 * time.Second

// startStoreSync starts the periodic reconcile loop. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) startStoreSync() {
	if tm.triggerStore == nil || tm.syncStop != nil {
		return
	}
	interval := tm.syncInterval
	if interval <= 0 {
		interval = triggerSyncInterval
	}
	stop := make(chan struct{})
	tm.syncStop = stop
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = tm.reconcileFromStore(context.Background()) // logged there; this node's copy answers
			}
		}
	}()
}

// reconcileFromStore brings this node's trigger registrations in line with the
// shared trigger store (Issue #4660). See reconcileFromStoreLocked.
func (tm *TriggerManagerImpl) reconcileFromStore(ctx context.Context) error {
	if tm.triggerStore == nil {
		return nil
	}
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	return tm.reconcileFromStoreLocked(ctx)
}

// reconcileFromStoreLocked makes the durable trigger store the source of truth
// for this node (Issue #4660). Every controller node in a cluster runs its own
// trigger manager over one shared store, and each previously read only its own
// in-memory map, loaded once at start: a trigger created, changed or deleted
// through another node was invisible here, a schedule armed only on the node it
// was created on never fired when another node held the scheduler lease, and a
// webhook was reachable only through its creating node. Triggers new or changed
// in the store are (re)registered, and triggers gone from it are unregistered
// and dropped. A trigger whose updated_at is unchanged only takes the stored fire
// record (refreshFireFieldsLocked). A store that cannot be read is logged and returned,
// and this node's copy stays as it was. Caller holds tm.mutex for writing.
func (tm *TriggerManagerImpl) reconcileFromStoreLocked(ctx context.Context) error {
	if tm.triggerStore == nil {
		return nil
	}
	readAt := tm.now()
	records, err := tm.triggerStore.ListTriggers(ctx, business.TriggerStoreFilter{})
	if err != nil {
		tm.logger.WarnCtx(ctx, "failed to reconcile triggers with the store", "error", logging.SanitizeLogValue(err.Error()))
		return err
	}

	inStore := make(map[string]bool, len(records))
	for _, record := range records {
		inStore[record.ID] = true
		existing, known := tm.triggers[record.ID]
		// Any difference from this node's copy is a change: the store is the
		// source of truth, and UpdatedAt is stamped by whichever node wrote it,
		// so "newer" would skip every edit made through a node whose clock is
		// behind this one's.
		if known && record.UpdatedAt.Equal(existing.UpdatedAt) {
			tm.refreshFireFieldsLocked(ctx, existing, record)
			continue
		}
		restored, restoreErr := tm.restoreTriggerFromRecord(ctx, record)
		if restoreErr != nil {
			// A never-seen trigger is skipped. A known one whose record changed
			// fails closed: the change may be a deactivation or a rotated or
			// revoked credential, so the old registration must not stay armed.
			// Its UpdatedAt is left as it was, so the next reconcile retries.
			if known {
				tm.unregisterActiveLocked(ctx, existing, "failed to unregister trigger that could not be restored")
				errored := *existing
				markNotSetUp(&errored, restoreErr)
				tm.triggers[record.ID] = &errored
			}
			continue
		}
		if known {
			tm.unregisterForLocked(ctx, existing, restored, "failed to unregister changed trigger")
		}
		tm.registerRestoredLocked(ctx, restored)
		tm.triggers[record.ID] = restored
	}
	tm.dropDeletedLocked(ctx, inStore)
	tm.storeReadAt = readAt
	return nil
}

// registerRestoredLocked arms restored, a trigger read from the store, when it is active,
// and sets it in error when it cannot be registered. Caller holds tm.mutex for writing.
func (tm *TriggerManagerImpl) registerRestoredLocked(ctx context.Context, restored *Trigger) {
	if restored.Status != TriggerStatusActive {
		return
	}
	if err := tm.registerTriggerWithHandler(ctx, restored); err != nil {
		tm.logger.WarnCtx(ctx, "failed to register trigger from the store",
			"trigger_id", logging.SanitizeLogValue(restored.ID), "error", logging.SanitizeLogValue(err.Error()))
		markNotSetUp(restored, err)
	}
}

// markNotSetUp sets t in error when err says it could not be set up to fire. Its reason is a
// refusal's own sentence, else a general one, since any other error's text can name what a
// caller must not see.
func markNotSetUp(t *Trigger, err error) {
	if err == nil {
		return
	}
	t.Status, t.StatusReason = TriggerStatusError, "the controller could not set the trigger up; its log says why"
	var refused *SetupError
	if errors.As(err, &refused) {
		t.StatusReason = refused.Message
	}
}

// dropDeletedLocked unregisters and forgets the triggers that are not in the store.
// Caller holds tm.mutex for writing.
func (tm *TriggerManagerImpl) dropDeletedLocked(ctx context.Context, inStore map[string]bool) {
	for id, trigger := range tm.triggers {
		if inStore[id] {
			continue
		}
		tm.unregisterActiveLocked(ctx, trigger, "failed to unregister deleted trigger")
		delete(tm.triggers, id)
	}
	tm.pruneFireSeenLocked(inStore)
}

// unregisterActiveLocked unregisters t from its handler when it is active and the
// handlers are wired; a failure is logged with msg. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) unregisterActiveLocked(ctx context.Context, t *Trigger, msg string) {
	if t.Status != TriggerStatusActive || !tm.handlersReady() {
		return
	}
	if err := tm.unregisterTriggerFromHandler(ctx, t); err != nil {
		tm.logger.WarnCtx(ctx, msg, "trigger_id", logging.RedactedID(t.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// handlersReady reports whether the scheduler, webhook handler and SIEM
// integration are wired, so unregistering cannot dereference a missing one.
func (tm *TriggerManagerImpl) handlersReady() bool {
	return tm.scheduler != nil && tm.webhookHandler != nil && tm.siemIntegration != nil
}

func (tm *TriggerManagerImpl) saveTriggerToStorage(ctx context.Context, trigger *Trigger) error {
	if tm.triggerStore == nil {
		return nil
	}
	record, newRefs, err := tm.triggerRecordFor(ctx, trigger, true)
	if err != nil {
		return err
	}
	if err := tm.storeRecordMirrored(ctx, trigger, record); err != nil {
		tm.dropUnreferencedRefs(ctx, record.TenantID, record.ID, newRefs)
		return err
	}
	return nil
}

// storeRecordMirrored writes record with the store's upsert and sets trigger.UpdatedAt
// to the stored value.
func (tm *TriggerManagerImpl) storeRecordMirrored(ctx context.Context, trigger *Trigger, record *business.TriggerRecord) error {
	if err := tm.triggerStore.StoreTrigger(ctx, record); err != nil {
		return err
	}
	// Mirror the timestamp as the store recorded it (stores keep less precision
	// than time.Time), so this node's copy compares equal to the record and the
	// next reconcile does not mistake its own write for a change (Issue #4660).
	if stored, err := tm.triggerStore.GetTrigger(ctx, record.ID); err == nil {
		trigger.UpdatedAt = stored.UpdatedAt
	}
	return nil
}

// triggerRecordFor is the store record of trigger: its columns, its config payload
// with the fire fields as the store holds them now (payloadWithStoredFires) and, when
// writeCreds, its webhook credentials stored in the secret store under fresh names
// (newRefs) and named by reference. Without writeCreds the record names no credential:
// the caller sets the references. On an error every new credential is deleted again.
func (tm *TriggerManagerImpl) triggerRecordFor(ctx context.Context, trigger *Trigger, writeCreds bool) (record *business.TriggerRecord, newRefs []string, err error) {
	record = &business.TriggerRecord{
		ID:           trigger.ID,
		TenantID:     trigger.TenantID,
		Name:         trigger.Name,
		Type:         string(trigger.Type),
		Status:       string(trigger.Status),
		WorkflowName: trigger.WorkflowName,
		CreatedAt:    trigger.CreatedAt,
		UpdatedAt:    trigger.UpdatedAt,
	}
	defer func() {
		if err != nil {
			tm.deleteTriggerSecrets(ctx, trigger.TenantID, newRefs)
			newRefs = nil
		}
	}()
	if trigger.Webhook != nil {
		record.WebhookPath, record.WebhookMethod = trigger.Webhook.Path, trigger.Webhook.Method
	}
	if writeCreds {
		if err = tm.persistWebhookCredentials(ctx, trigger, record); err != nil {
			return nil, credentialRefsIn(record), err
		}
		newRefs = credentialRefsIn(record)
	}

	payload, err := tm.payloadWithStoredFires(ctx, trigger)
	if err != nil {
		return nil, newRefs, err
	}
	configBytes, err := marshalTriggerConfig(payload)
	if err != nil {
		return nil, newRefs, err
	}
	record.ConfigPayload = configBytes
	return record, newRefs, nil
}

// webhookCredential is one credential of a webhook: its reference kind, its value, the
// name used in an error, and the record field that names its reference.
type webhookCredential struct {
	kind, value, label string
	ref                *string
}

// persistWebhookCredentials stores each credential of trigger's webhook in the secret
// store and names its reference on record; the record never holds a credential.
func (tm *TriggerManagerImpl) persistWebhookCredentials(ctx context.Context, trigger *Trigger, record *business.TriggerRecord) error {
	if trigger.Webhook == nil {
		return nil
	}
	auth := trigger.Webhook.Authentication
	if auth == nil {
		return nil
	}
	creds := []webhookCredential{
		{"bearer", auth.BearerToken, "bearer token", &record.BearerTokenRef},
		{"hmac-secret", auth.Secret, "hmac secret", &record.HMACSecretRef},
		{"api-key", auth.APIKey, "api key", &record.APICredentialRef},
	}
	if auth.BasicAuth != nil {
		creds = append(creds,
			webhookCredential{"basic-user", auth.BasicAuth.Username, "basic username", &record.BasicUsernameRef},
			webhookCredential{"basic-pass", auth.BasicAuth.Password, "basic password", &record.BasicCredentialRef})
	}
	for _, c := range creds {
		if err := tm.storeTriggerCredential(ctx, trigger, c); err != nil {
			return err
		}
	}
	return nil
}

// storeTriggerCredential stores c's value, when set, under the trigger's credential
// reference for its kind and names that reference in its record field.
func (tm *TriggerManagerImpl) storeTriggerCredential(ctx context.Context, trigger *Trigger, c webhookCredential) error {
	if c.value == "" {
		return nil
	}
	if tm.secretStore == nil {
		return fmt.Errorf("secret store required to persist trigger credentials")
	}
	refKey := triggerCredentialRef(trigger.ID, c.kind)
	if err := tm.secretStore.StoreSecret(ctx, &secretsif.SecretRequest{
		Key:      refKey,
		Value:    c.value,
		TenantID: trigger.TenantID,
	}); err != nil {
		return fmt.Errorf("failed to store %s: %w", c.label, err)
	}
	*c.ref = refKey
	return nil
}

// payloadWithStoredFires returns the copy of trigger whose config payload is written.
// A fire is recorded by another node without changing updated_at, so this node's
// copy of the fire fields can be stale until its next reconcile. Every write of an existing trigger keeps the
// fire fields (LastFire, RecentFires) as the store holds them now. This is a read
// just before the write, not an atomic update: a fire recorded between the two is
// lost (the store's conditional update writes only status and payload, not the
// record columns this write sets). A create has no stored record and writes none.
// A store without the conditional update never holds fire records (they stay in this
// node's memory), so the history is not persisted there.
// The stored fire fields go on the copy: the caller's trigger (a rollback passes the
// registered one) is not changed. A failed read fails the write rather than writing
// this node's stale history; only a missing record (a create) has nothing to keep.
func (tm *TriggerManagerImpl) payloadWithStoredFires(ctx context.Context, trigger *Trigger) (*Trigger, error) {
	payload := *trigger
	if _, holdsFires := tm.triggerStore.(business.TriggerStateUpdater); !holdsFires {
		payload.RecentFires = nil
		return &payload, nil
	}
	current, err := tm.triggerStore.GetTrigger(ctx, trigger.ID)
	if errors.Is(err, business.ErrTriggerNotFound) {
		return &payload, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read stored fire history: %w", err)
	}
	stored, err := triggerFromRecord(current)
	if err != nil {
		return nil, fmt.Errorf("failed to read stored fire history: %w", err)
	}
	payload.LastFire, payload.RecentFires = stored.LastFire, stored.RecentFires
	return &payload, nil
}

func (tm *TriggerManagerImpl) deleteTriggerFromStorage(ctx context.Context, triggerID string) error {
	if tm.triggerStore == nil {
		return nil
	}

	// Retrieve the record first so we know which secret refs to clean up.
	record, err := tm.triggerStore.GetTrigger(ctx, triggerID)
	if err != nil {
		if errors.Is(err, business.ErrTriggerNotFound) {
			// Already gone — treat as success (trigger may never have been persisted).
			return nil
		}
		return fmt.Errorf("failed to fetch trigger record for deletion: %w", err)
	}

	if err := tm.triggerStore.DeleteTrigger(ctx, triggerID); err != nil && !errors.Is(err, business.ErrTriggerNotFound) {
		return fmt.Errorf("failed to delete trigger from store: %w", err)
	}

	// Clean up secret refs; partial failure is non-critical (trigger record already deleted).
	if tm.secretStore != nil {
		for _, refKey := range []string{
			record.BearerTokenRef,
			record.HMACSecretRef,
			record.APICredentialRef,
			record.BasicUsernameRef,
			record.BasicCredentialRef,
		} {
			if refKey == "" {
				continue
			}
			if delErr := tm.deleteTriggerSecret(ctx, record.TenantID, refKey); delErr != nil {
				tm.logger.Warn("failed to clean up secret ref", "ref", logging.SanitizeLogValue(refKey), "error", logging.SanitizeLogValue(delErr.Error()))
			}
		}
	}

	return nil
}

// triggerConfigPayloadVersion marks a ConfigPayload holding the whole trigger
// configuration (Issue #4641). Payloads without it hold only a webhook config —
// the format written before schedule and SIEM configuration were persisted.
const triggerConfigPayloadVersion = 2

type triggerConfigPayload struct {
	Version int      `json:"v"`
	Trigger *Trigger `json:"trigger"`
}

// marshalTriggerConfig serializes trigger's configuration for every trigger
// type, with webhook credentials zeroed — they live in the secret store, and the
// record holds only references to them.
func marshalTriggerConfig(trigger *Trigger) ([]byte, error) {
	clone := *trigger
	// Computed on read, never persisted.
	clearComputed(&clone)
	if clone.Webhook != nil {
		webhook := *clone.Webhook
		if webhook.Authentication != nil {
			// Keep the non-secret authentication settings (type, header names) —
			// without the type a restored webhook rejects every request — and
			// clear every credential value.
			auth := *webhook.Authentication
			auth.Secret = ""
			auth.APIKey = ""
			auth.BearerToken = ""
			auth.BasicAuth = nil
			webhook.Authentication = &auth
		}
		clone.Webhook = &webhook
	}
	data, err := json.Marshal(triggerConfigPayload{Version: triggerConfigPayloadVersion, Trigger: &clone})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal trigger config: %w", err)
	}
	return data, nil
}

// applyTriggerConfig restores trigger's configuration from payload and returns
// its webhook config (nil when it has none) for credential restoration.
// Identity, status and timestamps come from the record columns, never the payload.
func applyTriggerConfig(trigger *Trigger, payload []byte) (*WebhookConfig, error) {
	var envelope triggerConfigPayload
	if err := json.Unmarshal(payload, &envelope); err == nil && envelope.Version == triggerConfigPayloadVersion && envelope.Trigger != nil {
		stored := envelope.Trigger
		trigger.Description = stored.Description
		trigger.Variables = stored.Variables
		trigger.Schedule = stored.Schedule
		trigger.SIEM = stored.SIEM
		trigger.Timeout = stored.Timeout
		trigger.Concurrency = stored.Concurrency
		trigger.Conditions = stored.Conditions
		trigger.WorkflowPath = stored.WorkflowPath
		trigger.ErrorHandling = loadedErrorHandling(stored.ErrorHandling)
		trigger.Monitoring = stored.Monitoring
		trigger.Tags = stored.Tags
		// Owner record: not a record column, so it survives a restart only if copied
		// back here.
		trigger.CreatedBy = stored.CreatedBy
		trigger.UpdatedBy = stored.UpdatedBy
		// ADR-036 Amendment 3 set-up record. The owner comes only from its own field:
		// a payload written before the owner was recorded loads as owner unknown and
		// does not fire until a person claims it.
		trigger.Owner = stored.Owner
		trigger.Scope = stored.Scope
		trigger.Authority = stored.Authority
		trigger.WorkflowVersion = stored.WorkflowVersion
		trigger.WorkflowHash = stored.WorkflowHash
		trigger.AuthorizedBy = stored.AuthorizedBy
		trigger.AuthorizedAt = stored.AuthorizedAt
		// Fire-time record (fire.go).
		trigger.LastFire = stored.LastFire
		trigger.RecentFires = stored.RecentFires
		trigger.ScheduleFailures = stored.ScheduleFailures
		trigger.Stopped = stored.Stopped
		trigger.LastDisabledAt = stored.LastDisabledAt
		trigger.ScheduledAt = stored.ScheduledAt
		return stored.Webhook, nil
	}
	var webhook WebhookConfig
	if err := json.Unmarshal(payload, &webhook); err != nil {
		return nil, err
	}
	return &webhook, nil
}

// restoreTriggerFromRecord reconstructs a Trigger from a stored TriggerRecord, recovering
// credential values from the secretStore. Returns an error (and emits a WARN log) for any
// ref that cannot be resolved; callers should skip the trigger on error (degraded load).
func (tm *TriggerManagerImpl) restoreTriggerFromRecord(ctx context.Context, record *business.TriggerRecord) (*Trigger, error) {
	trigger, err := triggerFromRecord(record)
	if err != nil || len(record.ConfigPayload) == 0 {
		return trigger, err
	}
	refs := credentialRefsOf(record)
	if len(refs) > 0 && tm.secretStore == nil {
		return nil, fmt.Errorf("trigger %s has credential refs but no secret store is configured", record.ID)
	}
	if len(refs) == 0 {
		return trigger, nil
	}
	if trigger.Webhook == nil {
		return nil, fmt.Errorf("trigger %s has webhook credentials but no webhook config", record.ID)
	}
	// Start from the persisted non-secret authentication settings and add the
	// credential values recovered from the secret store.
	auth := &WebhookAuth{}
	if trigger.Webhook.Authentication != nil {
		stored := *trigger.Webhook.Authentication
		auth = &stored
	}
	if record.BasicUsernameRef != "" || record.BasicCredentialRef != "" {
		auth.BasicAuth = &BasicAuth{}
	}
	for _, c := range refs {
		secret, err := tm.getTriggerCredential(ctx, record.TenantID, c.ref)
		if err != nil {
			tm.logger.WarnCtx(ctx, "failed to restore trigger credential",
				"trigger_id", logging.SanitizeLogValue(record.ID), "ref", logging.SanitizeLogValue(c.ref), "error", logging.SanitizeLogValue(err.Error()))
			return nil, fmt.Errorf("failed to get %s for trigger %s: %w", c.kind, record.ID, err)
		}
		c.set(auth, secret.Value)
	}
	trigger.Webhook.Authentication = auth
	return trigger, nil
}

// credentialRef is one stored webhook credential reference and where its value goes.
type credentialRef struct {
	ref  string
	kind string
	set  func(*WebhookAuth, string)
}

// credentialRefsOf lists the non-empty credential references of record.
func credentialRefsOf(record *business.TriggerRecord) []credentialRef {
	all := []credentialRef{
		{record.BearerTokenRef, "bearer token", func(a *WebhookAuth, v string) { a.BearerToken = v }},
		{record.HMACSecretRef, "hmac secret", func(a *WebhookAuth, v string) { a.Secret = v }},
		{record.APICredentialRef, "api key", func(a *WebhookAuth, v string) { a.APIKey = v }},
		{record.BasicUsernameRef, "basic username", func(a *WebhookAuth, v string) { a.BasicAuth.Username = v }},
		{record.BasicCredentialRef, "basic password", func(a *WebhookAuth, v string) { a.BasicAuth.Password = v }},
	}
	out := all[:0]
	for _, c := range all {
		if c.ref != "" {
			out = append(out, c)
		}
	}
	return out
}

// triggerFromRecordColumns builds a Trigger from a record's identity, status and
// timestamp columns, without its config payload or credentials. Status error is never
// stored on purpose: a record with it, or with none (updates of an earlier release left
// both), does not fire and is read as inactive, so it can be enabled.
func triggerFromRecordColumns(record *business.TriggerRecord) *Trigger {
	status := TriggerStatus(record.Status)
	if status == "" || status == TriggerStatusError {
		status = TriggerStatusInactive
	}
	return &Trigger{
		ID:           record.ID,
		TenantID:     record.TenantID,
		Name:         record.Name,
		Type:         TriggerType(record.Type),
		Status:       status,
		WorkflowName: record.WorkflowName,
		CreatedAt:    record.CreatedAt,
		UpdatedAt:    record.UpdatedAt,
	}
}

// triggerFromRecord builds a Trigger from a record's columns and config payload, without
// reading any credential: the fire path and the fire record need no secret.
func triggerFromRecord(record *business.TriggerRecord) (*Trigger, error) {
	t := triggerFromRecordColumns(record)
	if len(record.ConfigPayload) == 0 {
		return t, nil
	}
	webhook, err := applyTriggerConfig(t, record.ConfigPayload)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal config payload for trigger %s: %w", record.ID, err)
	}
	t.Webhook = webhook
	return t, nil
}

// setCreatedOwner sets the server-set owner fields of a new trigger: the creating
// principal only when a set-up authorizer vouches for it, else none. The pinned content
// hash is cleared; only the authorizer sets it.
func (tm *TriggerManagerImpl) setCreatedOwner(t *Trigger, principal string, now time.Time) {
	t.Owner, t.AuthorizedBy, t.AuthorizedAt, t.WorkflowHash = "", "", time.Time{}, ""
	clearServerSetAuthority(t)
	if tm.setupAuthorizer != nil {
		t.Owner, t.AuthorizedBy, t.AuthorizedAt = principal, principal, now
	}
}

// admitNewLocked refuses a trigger whose ID is taken and runs the create set-up check
// and audit. The caller holds tm.mutex.
func (tm *TriggerManagerImpl) admitNewLocked(ctx context.Context, trigger *Trigger) error {
	if _, exists := tm.triggers[trigger.ID]; exists {
		return fmt.Errorf("trigger with ID %s already exists", trigger.ID)
	}
	return tm.checkSetup(ctx, SetupActionCreate, trigger, nil)
}

// matchesCreatedWindow reports whether trigger was created inside the filter's window.
func matchesCreatedWindow(trigger *Trigger, filter *TriggerFilter) bool {
	if filter.CreatedAfter != nil && trigger.CreatedAt.Before(*filter.CreatedAfter) {
		return false
	}
	return filter.CreatedBefore == nil || !trigger.CreatedAt.After(*filter.CreatedBefore)
}
