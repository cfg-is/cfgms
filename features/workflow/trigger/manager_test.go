// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// triggerHarness wires a TriggerManagerImpl to the real trigger-system components:
// TestStorageProvider (a real StorageProvider backed by an in-memory TriggerStore),
// the production CronScheduler, HTTPWebhookHandler and SIEMProcessor, the real
// TestWorkflowTrigger and the in-memory SecretStore. Tests assert on the observable
// state of those components rather than on recorded interactions.
type triggerHarness struct {
	manager         *TriggerManagerImpl
	storage         *TestStorageProvider
	scheduler       *CronScheduler
	webhookHandler  *HTTPWebhookHandler
	siemProcessor   *SIEMProcessor
	workflowTrigger *TestWorkflowTrigger
	triggerStore    *inMemoryTriggerStore
	secretStore     secretsif.SecretStore
}

// newTriggerHarness builds a fully wired trigger manager from real components.
func newTriggerHarness(t *testing.T) *triggerHarness {
	t.Helper()

	storage := NewTestStorageProvider()
	workflowTrigger := NewTestWorkflowTrigger()
	secretStore := newTestSecretStore(t)

	// Components need the manager and the manager needs the components, so the
	// manager is constructed first and the components are attached afterwards
	// (same wiring order the controller factory uses).
	manager := NewTriggerManager(storage, nil, nil, nil, workflowTrigger, secretStore)

	scheduler := NewCronScheduler(manager, workflowTrigger)
	// These tests assert scheduling state, not fired executions: a long tick keeps
	// the scheduler loop from executing triggers concurrently with the assertions.
	scheduler.SetTickerInterval(time.Hour)
	webhookHandler := NewHTTPWebhookHandler(manager, workflowTrigger, "127.0.0.1", 0)
	siemProcessor := NewSIEMProcessor(manager, workflowTrigger)

	manager.scheduler = scheduler
	manager.webhookHandler = webhookHandler
	manager.siemIntegration = siemProcessor

	triggerStore, ok := manager.triggerStore.(*inMemoryTriggerStore)
	require.True(t, ok, "NewTriggerManager must build a TriggerStore from the storage provider")

	t.Cleanup(func() {
		manager.mutex.RLock()
		running := manager.running
		manager.mutex.RUnlock()
		if running {
			require.NoError(t, manager.Stop(context.Background()))
		}
	})

	return &triggerHarness{
		manager:         manager,
		storage:         storage,
		scheduler:       scheduler,
		webhookHandler:  webhookHandler,
		siemProcessor:   siemProcessor,
		workflowTrigger: workflowTrigger,
		triggerStore:    triggerStore,
		secretStore:     secretStore,
	}
}

func TestTriggerManagerImpl_NewTriggerManager(t *testing.T) {
	h := newTriggerHarness(t)

	require.NotNil(t, h.manager)
	assert.Same(t, h.storage, h.manager.storage)
	assert.Same(t, h.scheduler, h.manager.scheduler)
	assert.Same(t, h.webhookHandler, h.manager.webhookHandler)
	assert.Same(t, h.siemProcessor, h.manager.siemIntegration)
	assert.Same(t, h.workflowTrigger, h.manager.workflowTrigger)
	assert.Same(t, h.secretStore, h.manager.secretStore)
	assert.NotNil(t, h.manager.triggers)
	assert.NotNil(t, h.manager.executions)
	assert.False(t, h.manager.running)

	// The manager must derive its TriggerStore from the storage provider.
	assert.NotNil(t, h.manager.triggerStore)
}

func TestTriggerManagerImpl_StartStop(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := context.Background()

	require.NoError(t, h.manager.Start(ctx))
	assert.True(t, h.manager.running)

	// Each real component must now be running: starting one directly reports it.
	assert.Error(t, h.scheduler.Start(ctx), "scheduler must already be running")
	assert.Error(t, h.webhookHandler.Start(ctx), "webhook handler must already be running")
	assert.Error(t, h.siemProcessor.Start(ctx), "SIEM processor must already be running")

	// The running SIEM processor accepts log entries; a stopped one rejects them.
	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "manager-test-tenant")
	require.NoError(t, h.siemProcessor.ProcessLogEntry(tenantCtx, map[string]interface{}{
		"timestamp": time.Now().Format(time.RFC3339),
		"level":     "info",
		"message":   "startup probe",
		"source":    "manager-test",
	}))

	// Double start (should fail)
	err := h.manager.Start(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trigger manager is already running")

	require.NoError(t, h.manager.Stop(ctx))
	assert.False(t, h.manager.running)

	// Each real component must now be stopped.
	assert.Error(t, h.scheduler.Stop(ctx), "scheduler must already be stopped")
	assert.Error(t, h.webhookHandler.Stop(ctx), "webhook handler must already be stopped")
	assert.Error(t, h.siemProcessor.Stop(ctx), "SIEM processor must already be stopped")
	assert.Error(t, h.siemProcessor.ProcessLogEntry(tenantCtx, map[string]interface{}{
		"timestamp": time.Now().Format(time.RFC3339),
		"level":     "info",
		"message":   "shutdown probe",
		"source":    "manager-test",
	}), "stopped SIEM processor must reject log entries")

	// Double stop (should fail)
	err = h.manager.Stop(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trigger manager is not running")
}

func TestTriggerManagerImpl_CreateTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := contextWithTenant("tenant-123")

	tests := []struct {
		name        string
		trigger     *Trigger
		expectError bool
		errorMsg    string
		verify      func(t *testing.T)
	}{
		{
			name: "create schedule trigger",
			trigger: &Trigger{
				ID:           "schedule-1",
				Name:         "Daily Backup",
				Type:         TriggerTypeSchedule,
				Status:       TriggerStatusActive,
				TenantID:     "tenant-123",
				WorkflowName: "backup-workflow",
				Schedule: &ScheduleConfig{
					CronExpression: "0 2 * * *",
					Enabled:        true,
				},
				CreatedAt: time.Now(),
				UpdatedAt: time.Now(),
			},
			expectError: false,
			verify: func(t *testing.T) {
				scheduled := h.scheduler.GetScheduledTriggers()
				require.Contains(t, scheduled, "schedule-1", "schedule trigger must be registered with the scheduler")
				assert.Equal(t, "backup-workflow", scheduled["schedule-1"].WorkflowName)

				next, err := h.scheduler.GetNextExecutionTime("schedule-1")
				require.NoError(t, err)
				assert.False(t, next.IsZero(), "scheduler must compute a next execution time")
			},
		},
		{
			name: "create webhook trigger",
			trigger: &Trigger{
				ID:           "webhook-1",
				Name:         "API Integration",
				Type:         TriggerTypeWebhook,
				Status:       TriggerStatusActive,
				TenantID:     "tenant-123",
				WorkflowName: "api-workflow",
				Webhook: &WebhookConfig{
					Path:    "/webhook/api",
					Method:  []string{"POST"},
					Enabled: true,
				},
				CreatedAt: time.Now(),
				UpdatedAt: time.Now(),
			},
			expectError: false,
			verify: func(t *testing.T) {
				registered := h.webhookHandler.GetRegisteredWebhooks()
				require.Contains(t, registered, "webhook-1", "webhook trigger must be registered with the webhook handler")
				assert.Equal(t, "/webhook/api", registered["webhook-1"].Webhook.Path)
			},
		},
		{
			name: "create SIEM trigger",
			trigger: &Trigger{
				ID:           "siem-1",
				Name:         "Security Alert",
				Type:         TriggerTypeSIEM,
				Status:       TriggerStatusActive,
				TenantID:     "tenant-123",
				WorkflowName: "security-workflow",
				SIEM: &SIEMConfig{
					EventTypes: []string{"auth_failure"},
					WindowSize: 5 * time.Minute,
					Enabled:    true,
				},
				CreatedAt: time.Now(),
				UpdatedAt: time.Now(),
			},
			expectError: false,
			verify: func(t *testing.T) {
				registered := h.siemProcessor.GetRegisteredSIEMTriggers()
				require.Contains(t, registered, "siem-1", "SIEM trigger must be registered with the SIEM processor")
				assert.Equal(t, []string{"auth_failure"}, registered["siem-1"].SIEM.EventTypes)
			},
		},
		{
			name: "trigger with empty ID",
			trigger: &Trigger{
				ID:           "",
				Name:         "Test Trigger",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
			},
			expectError: true,
			errorMsg:    "schedule configuration is required for schedule triggers",
		},
		{
			name: "trigger with empty workflow name",
			trigger: &Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeSchedule,
				WorkflowName: "",
			},
			expectError: true,
			errorMsg:    "workflow name is required",
		},
		{
			name: "invalid trigger type",
			trigger: &Trigger{
				ID:           "invalid-1",
				Name:         "Invalid Trigger",
				Type:         TriggerType("invalid"),
				WorkflowName: "test-workflow",
			},
			expectError: true,
			errorMsg:    "unsupported trigger type",
		},
		{
			name: "trigger persisted to trigger store",
			trigger: &Trigger{
				ID:           "storage-test-1",
				Name:         "Storage Test",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
				Schedule: &ScheduleConfig{
					CronExpression: "0 2 * * *",
					Enabled:        true,
				},
			},
			expectError: false,
			verify: func(t *testing.T) {
				record, err := h.triggerStore.GetTrigger(ctx, "storage-test-1")
				require.NoError(t, err, "trigger must be persisted to the trigger store")
				assert.Equal(t, "Storage Test", record.Name)
				assert.Equal(t, string(TriggerTypeSchedule), record.Type)
				assert.Equal(t, "test-workflow", record.WorkflowName)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := h.manager.CreateTrigger(ctx, tt.trigger)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.Contains(t, h.manager.triggers, tt.trigger.ID)
			assert.Equal(t, tt.trigger, h.manager.triggers[tt.trigger.ID])
			if tt.verify != nil {
				tt.verify(t)
			}
		})
	}
}

// TestTriggerManagerImpl_CreateTrigger_NoTenantContextRefused proves CreateTrigger
// refuses a caller with no tenant on the context, rather than creating an
// unowned trigger (Issue #4326 required test).
func TestTriggerManagerImpl_CreateTrigger_NoTenantContextRefused(t *testing.T) {
	h := newTriggerHarness(t)

	trigger := &Trigger{
		ID:           "no-tenant-1",
		Name:         "No Tenant Trigger",
		Type:         TriggerTypeManual,
		WorkflowName: "test-workflow",
	}

	err := h.manager.CreateTrigger(context.Background(), trigger)
	require.Error(t, err)
	assert.NotContains(t, h.manager.triggers, "no-tenant-1")
}

// TestTriggerManagerImpl_CreateTrigger_IgnoresBodyTenant proves the trigger's tenant
// always comes from the authenticated context, never from a caller-supplied body
// field (Issue #4326 required test). Before the fix, CreateTrigger only defaulted
// the tenant from context when the body left TenantID empty, so a request body
// naming a different tenant was accepted as-is.
func TestTriggerManagerImpl_CreateTrigger_IgnoresBodyTenant(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := contextWithTenant("tenant-real")

	trigger := &Trigger{
		ID:           "spoofed-tenant-1",
		Name:         "Spoofed Tenant Trigger",
		Type:         TriggerTypeManual,
		TenantID:     "tenant-attacker-supplied",
		WorkflowName: "test-workflow",
	}

	require.NoError(t, h.manager.CreateTrigger(ctx, trigger))
	assert.Equal(t, "tenant-real", trigger.TenantID,
		"the stored trigger must carry the authenticated context's tenant, not the body-supplied one")
	assert.Equal(t, "tenant-real", h.manager.triggers["spoofed-tenant-1"].TenantID)
}

func TestTriggerManagerImpl_UpdateTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := logging.WithTenant(context.Background(), "tenant-123")

	existingTrigger := &Trigger{
		ID:           "schedule-1",
		Name:         "Daily Backup",
		Type:         TriggerTypeSchedule,
		Status:       TriggerStatusActive,
		TenantID:     "tenant-123",
		WorkflowName: "backup-workflow",
		Schedule: &ScheduleConfig{
			CronExpression: "0 2 * * *",
			Enabled:        true,
		},
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, existingTrigger))

	tests := []struct {
		name        string
		trigger     *Trigger
		expectError bool
		errorMsg    string
		verify      func(t *testing.T)
	}{
		{
			name: "update existing trigger",
			trigger: &Trigger{
				ID:           "schedule-1",
				Name:         "Daily Backup Updated",
				Type:         TriggerTypeSchedule,
				Status:       TriggerStatusActive,
				TenantID:     "tenant-123",
				WorkflowName: "backup-workflow-v2",
				Schedule: &ScheduleConfig{
					CronExpression: "0 3 * * *", // Changed time
					Enabled:        true,
				},
			},
			expectError: false,
			verify: func(t *testing.T) {
				// The scheduler must hold the re-registered trigger with the new cron.
				scheduled := h.scheduler.GetScheduledTriggers()
				require.Contains(t, scheduled, "schedule-1")
				assert.Equal(t, "0 3 * * *", scheduled["schedule-1"].Schedule.CronExpression)
				assert.Equal(t, "backup-workflow-v2", scheduled["schedule-1"].WorkflowName)

				record, err := h.triggerStore.GetTrigger(ctx, "schedule-1")
				require.NoError(t, err)
				assert.Equal(t, "Daily Backup Updated", record.Name)
				assert.Equal(t, "backup-workflow-v2", record.WorkflowName)
			},
		},
		{
			name: "update non-existent trigger",
			trigger: &Trigger{
				ID:           "non-existent",
				Name:         "Non-existent",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
			},
			expectError: true,
			errorMsg:    "trigger non-existent not found",
		},
		{
			name: "update with validation error",
			trigger: &Trigger{
				ID:           "schedule-1",
				Name:         "Invalid Update",
				Type:         TriggerTypeSchedule,
				WorkflowName: "invalid-workflow",
				Schedule: &ScheduleConfig{
					CronExpression: "", // Empty cron expression will fail validation
					Enabled:        true,
				},
			},
			expectError: true,
			errorMsg:    "cron expression is required",
			verify: func(t *testing.T) {
				// Rejected update must leave the previously stored trigger intact.
				assert.Equal(t, "Daily Backup Updated", h.manager.triggers["schedule-1"].Name)
				scheduled := h.scheduler.GetScheduledTriggers()
				require.Contains(t, scheduled, "schedule-1")
				assert.Equal(t, "0 3 * * *", scheduled["schedule-1"].Schedule.CronExpression)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := h.manager.UpdateTrigger(ctx, tt.trigger)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				updatedTrigger := h.manager.triggers[tt.trigger.ID]
				assert.Equal(t, tt.trigger.Name, updatedTrigger.Name)
				assert.Equal(t, tt.trigger.WorkflowName, updatedTrigger.WorkflowName)
			}

			if tt.verify != nil {
				tt.verify(t)
			}
		})
	}
}

func TestTriggerManagerImpl_DeleteTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := logging.WithTenant(context.Background(), "tenant-123")

	scheduleTrigger := &Trigger{
		ID:           "schedule-1",
		Name:         "Schedule Delete",
		Type:         TriggerTypeSchedule,
		TenantID:     "tenant-123",
		WorkflowName: "schedule-workflow",
		Schedule: &ScheduleConfig{
			CronExpression: "0 2 * * *",
			Enabled:        true,
		},
	}
	webhookTrigger := &Trigger{
		ID:           "webhook-1",
		Name:         "Webhook Delete",
		Type:         TriggerTypeWebhook,
		TenantID:     "tenant-123",
		WorkflowName: "webhook-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/test",
			Enabled: true,
		},
	}
	siemTrigger := &Trigger{
		ID:           "siem-1",
		Name:         "SIEM Delete",
		Type:         TriggerTypeSIEM,
		TenantID:     "tenant-123",
		WorkflowName: "siem-workflow",
		SIEM: &SIEMConfig{
			EventTypes: []string{"error"},
			WindowSize: 5 * time.Minute,
			Enabled:    true,
		},
	}

	tests := []struct {
		name        string
		triggerID   string
		trigger     *Trigger
		expectError bool
		errorMsg    string
		verify      func(t *testing.T)
	}{
		{
			name:      "delete schedule trigger",
			triggerID: "schedule-1",
			trigger:   scheduleTrigger,
			verify: func(t *testing.T) {
				assert.NotContains(t, h.scheduler.GetScheduledTriggers(), "schedule-1",
					"deleted schedule trigger must be unscheduled")
			},
		},
		{
			name:      "delete webhook trigger",
			triggerID: "webhook-1",
			trigger:   webhookTrigger,
			verify: func(t *testing.T) {
				assert.NotContains(t, h.webhookHandler.GetRegisteredWebhooks(), "webhook-1",
					"deleted webhook trigger must be unregistered")
			},
		},
		{
			name:      "delete SIEM trigger",
			triggerID: "siem-1",
			trigger:   siemTrigger,
			verify: func(t *testing.T) {
				assert.NotContains(t, h.siemProcessor.GetRegisteredSIEMTriggers(), "siem-1",
					"deleted SIEM trigger must be unregistered")
			},
		},
		{
			name:        "delete non-existent trigger",
			triggerID:   "non-existent",
			expectError: true,
			errorMsg:    "trigger non-existent not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.trigger != nil {
				require.NoError(t, h.manager.CreateTrigger(ctx, tt.trigger))
			}

			err := h.manager.DeleteTrigger(ctx, tt.triggerID)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.NotContains(t, h.manager.triggers, tt.triggerID)

			_, storeErr := h.triggerStore.GetTrigger(ctx, tt.triggerID)
			assert.ErrorIs(t, storeErr, business.ErrTriggerNotFound,
				"deleted trigger must be removed from the trigger store")

			if tt.verify != nil {
				tt.verify(t)
			}
		})
	}
}

func TestTriggerManagerImpl_GetTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	// The harness installs no set-up authorizer, so the created trigger has no owner
	// even with a principal on the context (setup.go authorizeSetup).
	ctx := contextWithTenantAndPrincipal("tenant-test", "test-principal")

	trigger := &Trigger{
		ID:           "test-1",
		Name:         "Test Trigger",
		Type:         TriggerTypeManual,
		WorkflowName: "test-workflow",
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, trigger))
	// A returned trigger carries the default scope and authority and its attention
	// markers (ADR-036 Amendment 3); the stored one does not.
	want := *trigger
	want.Scope = &TriggerScope{Mode: ScopeModeOwn}
	want.Authority = &TriggerAuthority{Kind: AuthorityOwner}
	want.Ownerless = true
	want.Attention = []string{AttentionOwnerUnknown, AttentionNotPinned}

	tests := []struct {
		name        string
		triggerID   string
		expected    *Trigger
		expectError bool
		errorMsg    string
	}{
		{
			name:        "get existing trigger",
			triggerID:   "test-1",
			expected:    &want,
			expectError: false,
		},
		{
			name:        "get non-existent trigger",
			triggerID:   "non-existent",
			expected:    nil,
			expectError: true,
			errorMsg:    "trigger non-existent not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := h.manager.GetTrigger(ctx, tt.triggerID)

			if tt.expectError {
				require.Error(t, err)
				assert.Nil(t, result)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

func TestTriggerManagerImpl_ListTriggers(t *testing.T) {
	h := newTriggerHarness(t)

	// Triggers are created through the manager for each tenant so the filter runs
	// against state produced by the real create path.
	triggers := []*Trigger{
		{
			ID:           "schedule-1",
			Name:         "Schedule Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			TenantID:     "tenant-123",
			WorkflowName: "schedule-workflow",
			Tags:         []string{"backup", "daily"},
		},
		{
			ID:           "webhook-1",
			Name:         "Webhook Trigger",
			Type:         TriggerTypeWebhook,
			Status:       TriggerStatusActive,
			TenantID:     "tenant-123",
			WorkflowName: "webhook-workflow",
			Tags:         []string{"api", "integration"},
			Webhook: &WebhookConfig{
				Path:    "/webhook/list",
				Enabled: true,
			},
		},
		{
			ID:           "siem-1",
			Name:         "SIEM Trigger",
			Type:         TriggerTypeSIEM,
			Status:       TriggerStatusInactive,
			TenantID:     "tenant-456",
			WorkflowName: "siem-workflow",
			Tags:         []string{"security", "monitoring"},
			SIEM: &SIEMConfig{
				EventTypes: []string{"error"},
				WindowSize: time.Minute,
				Enabled:    true,
			},
		},
	}

	for _, trigger := range triggers {
		tenantCtx := contextWithTenant(trigger.TenantID)
		require.NoError(t, h.manager.CreateTrigger(tenantCtx, trigger))
	}

	ctx123 := contextWithTenant("tenant-123")
	ctx456 := contextWithTenant("tenant-456")

	tests := []struct {
		name        string
		ctx         context.Context
		filter      *TriggerFilter
		expectedLen int
		expectedIDs []string
		expectError bool
	}{
		{
			// Issue #4326 required test: a caller authenticated to tenant-123 lists
			// triggers and sees only tenant-123's, never tenant-456's siem-1.
			name:        "caller sees only their own tenant's triggers",
			ctx:         ctx123,
			filter:      &TriggerFilter{},
			expectedLen: 2,
			expectedIDs: []string{"schedule-1", "webhook-1"},
		},
		{
			name:        "a different tenant sees only their own trigger",
			ctx:         ctx456,
			filter:      &TriggerFilter{},
			expectedLen: 1,
			expectedIDs: []string{"siem-1"},
		},
		{
			name: "filter by type within own tenant",
			ctx:  ctx123,
			filter: &TriggerFilter{
				Type: TriggerTypeWebhook,
			},
			expectedLen: 1,
			expectedIDs: []string{"webhook-1"},
		},
		{
			name: "filter by status within own tenant",
			ctx:  ctx123,
			filter: &TriggerFilter{
				Status: TriggerStatusActive,
			},
			expectedLen: 2,
			expectedIDs: []string{"schedule-1", "webhook-1"},
		},
		{
			name: "filter by tags within own tenant",
			ctx:  ctx456,
			filter: &TriggerFilter{
				Tags: []string{"security"},
			},
			expectedLen: 1,
			expectedIDs: []string{"siem-1"},
		},
		{
			name: "filter with limit within own tenant",
			ctx:  ctx123,
			filter: &TriggerFilter{
				Limit: 1,
			},
			expectedLen: 1,
		},
		{
			// filter.TenantID cannot be used to escalate beyond the authenticated
			// caller's own tenant: the ctx-based restriction and the query filter
			// AND together, so naming another tenant in the filter narrows to nothing
			// rather than reaching across tenants.
			name: "filter.TenantID cannot escalate beyond the caller's own tenant",
			ctx:  ctx123,
			filter: &TriggerFilter{
				TenantID: "tenant-456",
			},
			expectedLen: 0,
			expectedIDs: []string{},
		},
		{
			// Issue #4326 required test: an absent tenant is refused, not treated as
			// admin access to every tenant's triggers.
			name:        "no tenant context is refused",
			ctx:         context.Background(),
			filter:      &TriggerFilter{},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := h.manager.ListTriggers(tt.ctx, tt.filter)

			if tt.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Len(t, result, tt.expectedLen)

			if tt.expectedIDs != nil {
				actualIDs := make([]string, len(result))
				for i, trigger := range result {
					actualIDs[i] = trigger.ID
				}
				assert.ElementsMatch(t, tt.expectedIDs, actualIDs)
			}
		})
	}
}

func TestTriggerManagerImpl_EnableDisableTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := contextWithTenant("tenant-test")

	trigger := &Trigger{
		ID:           "test-1",
		Name:         "Enable Disable Trigger",
		Type:         TriggerTypeSchedule,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
		Schedule: &ScheduleConfig{
			CronExpression: "0 2 * * *",
			Enabled:        true,
		},
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, trigger))
	require.Contains(t, h.scheduler.GetScheduledTriggers(), "test-1")

	t.Run("disable trigger", func(t *testing.T) {
		require.NoError(t, h.manager.DisableTrigger(ctx, "test-1"))
		disabled, err := h.manager.GetTrigger(ctx, "test-1")
		require.NoError(t, err)
		assert.Equal(t, TriggerStatusInactive, disabled.Status)
		assert.NotContains(t, h.scheduler.GetScheduledTriggers(), "test-1",
			"disabled trigger must be removed from the scheduler")

		record, err := h.triggerStore.GetTrigger(ctx, "test-1")
		require.NoError(t, err)
		assert.Equal(t, string(TriggerStatusInactive), record.Status)
	})

	t.Run("enable trigger", func(t *testing.T) {
		require.NoError(t, h.manager.EnableTrigger(ctx, "test-1"))
		assert.Equal(t, TriggerStatusActive, trigger.Status)
		assert.Contains(t, h.scheduler.GetScheduledTriggers(), "test-1",
			"enabled trigger must be re-registered with the scheduler")

		record, err := h.triggerStore.GetTrigger(ctx, "test-1")
		require.NoError(t, err)
		assert.Equal(t, string(TriggerStatusActive), record.Status)
	})

	t.Run("enable non-existent trigger", func(t *testing.T) {
		err := h.manager.EnableTrigger(ctx, "non-existent")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "trigger non-existent not found")
	})
}

func TestTriggerManagerImpl_ExecuteTrigger(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := contextWithTenant("tenant-test")

	trigger := &Trigger{
		ID:           "test-1",
		Name:         "Manual Trigger",
		Type:         TriggerTypeManual,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, trigger))

	triggerData := map[string]interface{}{
		"manual_execution": true,
		"user_id":          "user-123",
	}

	execution, err := h.manager.ExecuteTrigger(ctx, "test-1", triggerData)

	require.NoError(t, err)
	require.NotNil(t, execution)
	assert.Equal(t, "test-1", execution.TriggerID)
	assert.Equal(t, TriggerExecutionStatusSuccess, execution.Status)

	// The real workflow trigger recorded exactly one execution, and the manager
	// linked the trigger execution to that workflow execution ID.
	workflowExecutions := h.workflowTrigger.GetExecutions()
	require.Len(t, workflowExecutions, 1)
	assert.Equal(t, "test-workflow", workflowExecutions[0].WorkflowName)
	assert.Equal(t, workflowExecutions[0].ID, execution.WorkflowExecutionID)

	// Verify execution is stored
	assert.Contains(t, h.manager.executions, execution.ID)
}

func TestTriggerManagerImpl_ExecuteTriggerFailure(t *testing.T) {
	h := newTriggerHarness(t)
	ctx := contextWithTenant("tenant-test")

	trigger := &Trigger{
		ID:           "test-fail",
		Name:         "Failing Manual Trigger",
		Type:         TriggerTypeManual,
		Status:       TriggerStatusActive,
		WorkflowName: "failing-workflow",
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, trigger))

	// The real workflow trigger fails the next execution.
	h.workflowTrigger.SetFailNext(true)

	execution, err := h.manager.ExecuteTrigger(ctx, "test-fail", nil)

	require.NoError(t, err, "a failing workflow must not fail the trigger execution call")
	require.NotNil(t, execution)
	assert.Equal(t, TriggerExecutionStatusFailed, execution.Status)
	assert.NotEmpty(t, execution.Error)
	assert.Empty(t, execution.WorkflowExecutionID)
}
func TestTriggerManagerImpl_NilStoragePersistence(t *testing.T) {
	// When storage is nil (e.g. composite OSS manager where GetProvider returns nil),
	// save and delete should be no-ops, not panics.
	manager := &TriggerManagerImpl{
		storage:    nil,
		triggers:   make(map[string]*Trigger),
		executions: make(map[string]*TriggerExecution),
		logger:     logging.ForModule("workflow.trigger.manager.test"),
	}

	ctx := contextWithTenant("tenant-test")
	trigger := &Trigger{ID: "t-nil-storage", Name: "nil-storage-trigger"}

	t.Run("saveTriggerToStorage returns nil when storage is nil", func(t *testing.T) {
		err := manager.saveTriggerToStorage(ctx, trigger)
		assert.NoError(t, err, "saveTriggerToStorage must not error when storage is nil")
	})

	t.Run("deleteTriggerFromStorage returns nil when storage is nil", func(t *testing.T) {
		err := manager.deleteTriggerFromStorage(ctx, trigger.ID)
		assert.NoError(t, err, "deleteTriggerFromStorage must not error when storage is nil")
	})
}

func TestTriggerManagerSaveRejectsCredentialsWithoutSecretStore(t *testing.T) {
	ts := newInMemoryTriggerStore()
	ctx := contextWithTenant("tenant-test")

	mgr := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  nil,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}

	tests := []struct {
		name    string
		trigger *Trigger
	}{
		{
			name: "bearer token requires secret store",
			trigger: &Trigger{
				ID: "t-cred", TenantID: "tenant-test", Name: "n", Type: TriggerTypeWebhook,
				Status: TriggerStatusActive, WorkflowName: "wf",
				Webhook: &WebhookConfig{Path: "/x", Authentication: &WebhookAuth{BearerToken: "tok"}},
			},
		},
		{
			name: "hmac secret requires secret store",
			trigger: &Trigger{
				ID: "t-cred", TenantID: "tenant-test", Name: "n", Type: TriggerTypeWebhook,
				Status: TriggerStatusActive, WorkflowName: "wf",
				Webhook: &WebhookConfig{Path: "/x", Authentication: &WebhookAuth{Secret: "hmac"}},
			},
		},
		{
			name: "api key requires secret store",
			trigger: &Trigger{
				ID: "t-cred", TenantID: "tenant-test", Name: "n", Type: TriggerTypeWebhook,
				Status: TriggerStatusActive, WorkflowName: "wf",
				Webhook: &WebhookConfig{Path: "/x", Authentication: &WebhookAuth{APIKey: "key"}},
			},
		},
		{
			name: "basic username requires secret store",
			trigger: &Trigger{
				ID: "t-cred", TenantID: "tenant-test", Name: "n", Type: TriggerTypeWebhook,
				Status: TriggerStatusActive, WorkflowName: "wf",
				Webhook: &WebhookConfig{Path: "/x", Authentication: &WebhookAuth{BasicAuth: &BasicAuth{Username: "u"}}},
			},
		},
		{
			name: "basic password requires secret store",
			trigger: &Trigger{
				ID: "t-cred", TenantID: "tenant-test", Name: "n", Type: TriggerTypeWebhook,
				Status: TriggerStatusActive, WorkflowName: "wf",
				Webhook: &WebhookConfig{Path: "/x", Authentication: &WebhookAuth{BasicAuth: &BasicAuth{Password: "p"}}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mgr.saveTriggerToStorage(ctx, tt.trigger)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "secret store required to persist trigger credentials")
		})
	}
}

// ---------------------------------------------------------------------------
// In-memory test helpers for persistence tests
// ---------------------------------------------------------------------------

// inMemoryTriggerStore is a thread-safe in-memory TriggerStore for testing.
type inMemoryTriggerStore struct {
	mu      sync.RWMutex
	records map[string]*business.TriggerRecord
}

func newInMemoryTriggerStore() *inMemoryTriggerStore {
	return &inMemoryTriggerStore{records: make(map[string]*business.TriggerRecord)}
}

func (s *inMemoryTriggerStore) StoreTrigger(_ context.Context, record *business.TriggerRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[record.ID] = record
	return nil
}

func (s *inMemoryTriggerStore) GetTrigger(_ context.Context, id string) (*business.TriggerRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.records[id]
	if !ok {
		return nil, business.ErrTriggerNotFound
	}
	return r, nil
}

func (s *inMemoryTriggerStore) DeleteTrigger(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[id]; !ok {
		return business.ErrTriggerNotFound
	}
	delete(s.records, id)
	return nil
}

func (s *inMemoryTriggerStore) ListTriggers(_ context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*business.TriggerRecord
	for _, r := range s.records {
		if filter.TenantID != "" && r.TenantID != filter.TenantID {
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

func (s *inMemoryTriggerStore) Close() error { return nil }

// newTestSecretStore returns a real SOPS secret store in a temp directory with a
// generated key. Trigger credentials are read and deleted by "<tenant>/<ref>"
// exactly as production stores address them (Issue #4641); an in-memory stand-in
// that accepted bare refs hid that the manager never addressed them that way.
func newTestSecretStore(t *testing.T) secretsif.SecretStore {
	t.Helper()
	base := t.TempDir()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	keyPath := filepath.Join(base, "secrets.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0o600))
	store, err := secretsif.CreateSecretStoreFromConfig("sops", map[string]interface{}{
		"storage_provider": "flatfile",
		"storage_config":   map[string]interface{}{"root": filepath.Join(base, "data")},
		"cache_enabled":    false,
		"key_file":         keyPath,
	})
	require.NoError(t, err, "create SOPS test store")
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newManagerWithPersistence creates a TriggerManagerImpl wired to real in-memory
// TriggerStore and SecretStore. Used by persistence-focused tests.
func newManagerWithPersistence(t *testing.T, tenantID string) (*TriggerManagerImpl, *inMemoryTriggerStore, secretsif.SecretStore) {
	t.Helper()
	ts := newInMemoryTriggerStore()
	ss := newTestSecretStore(t)
	mgr := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}
	return mgr, ts, ss
}

// contextWithTenant returns a context carrying the given tenant ID under
// ctxkeys.TenantID, the same key the authentication middleware sets in production
// (Issue #4326).
func contextWithTenant(tenantID string) context.Context {
	return context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
}

// ---------------------------------------------------------------------------
// Required persistence tests
// ---------------------------------------------------------------------------

func TestTriggerManagerSaveRedactsAllCredentials(t *testing.T) {
	mgr, ts, _ := newManagerWithPersistence(t, "tenant-save")
	ctx := contextWithTenant("tenant-save")

	trigger := &Trigger{
		ID:           "t-redact",
		TenantID:     "tenant-save",
		Name:         "Redact Test",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "wf",
		Webhook: &WebhookConfig{
			Path: "/test",
			Authentication: &WebhookAuth{
				BearerToken: "secret-bearer",
				Secret:      "secret-hmac",
				APIKey:      "secret-apikey",
				BasicAuth: &BasicAuth{
					Username: "secret-user",
					Password: "secret-pass",
				},
			},
		},
	}

	require.NoError(t, mgr.saveTriggerToStorage(ctx, trigger))

	record, err := ts.GetTrigger(ctx, "t-redact")
	require.NoError(t, err)

	// Verify all five ref fields are populated.
	assert.NotEmpty(t, record.BearerTokenRef, "BearerTokenRef must be set")
	assert.NotEmpty(t, record.HMACSecretRef, "HMACSecretRef must be set")
	assert.NotEmpty(t, record.APICredentialRef, "APICredentialRef must be set")
	assert.NotEmpty(t, record.BasicUsernameRef, "BasicUsernameRef must be set")
	assert.NotEmpty(t, record.BasicCredentialRef, "BasicCredentialRef must be set")

	// Verify NO plaintext credential appears in ConfigPayload.
	for _, plaintext := range []string{"secret-bearer", "secret-hmac", "secret-apikey", "secret-user", "secret-pass"} {
		assert.NotContains(t, string(record.ConfigPayload), plaintext,
			"plaintext credential %q must not appear in ConfigPayload", plaintext)
	}

	// Verify the *Ref fields themselves do NOT hold the plaintext values.
	for _, refField := range []string{
		record.BearerTokenRef, record.HMACSecretRef, record.APICredentialRef,
		record.BasicUsernameRef, record.BasicCredentialRef,
	} {
		for _, plaintext := range []string{"secret-bearer", "secret-hmac", "secret-apikey", "secret-user", "secret-pass"} {
			assert.NotEqual(t, plaintext, refField,
				"ref field %q must not equal plaintext credential %q", refField, plaintext)
		}
	}
}

func TestTriggerManagerPersistenceRoundTrip(t *testing.T) {
	// Save a trigger with full credentials, then simulate manager restart
	// by creating a fresh manager pointing at the same stores.
	ts := newInMemoryTriggerStore()
	ss := newTestSecretStore(t)

	ctx := contextWithTenant("tenant-rt")

	save := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}

	original := &Trigger{
		ID:           "t-rt",
		TenantID:     "tenant-rt",
		Name:         "Round Trip",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "wf-rt",
		CreatedAt:    time.Now().Truncate(time.Second),
		UpdatedAt:    time.Now().Truncate(time.Second),
		Webhook: &WebhookConfig{
			Path:   "/rt",
			Method: []string{"POST"},
			Authentication: &WebhookAuth{
				BearerToken: "rt-bearer",
				Secret:      "rt-hmac",
				APIKey:      "rt-apikey",
				BasicAuth: &BasicAuth{
					Username: "rt-user",
					Password: "rt-pass",
				},
			},
		},
	}
	require.NoError(t, save.saveTriggerToStorage(ctx, original))

	// Fresh manager (simulates restart) — same backing stores.
	load := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}
	require.NoError(t, load.loadTriggersFromStorage(ctx))

	got, ok := load.triggers["t-rt"]
	require.True(t, ok, "trigger must be present after load")
	require.NotNil(t, got.Webhook)
	require.NotNil(t, got.Webhook.Authentication)

	auth := got.Webhook.Authentication
	assert.Equal(t, "rt-bearer", auth.BearerToken)
	assert.Equal(t, "rt-hmac", auth.Secret)
	assert.Equal(t, "rt-apikey", auth.APIKey)
	require.NotNil(t, auth.BasicAuth)
	assert.Equal(t, "rt-user", auth.BasicAuth.Username)
	assert.Equal(t, "rt-pass", auth.BasicAuth.Password)
}

func TestTriggerSecretKeyTenantIsolation(t *testing.T) {
	// Two managers sharing one secret store but different tenants.
	// A secret written by tenant A must not be readable via tenant B's key namespace.
	ss := newTestSecretStore(t)
	tsA := newInMemoryTriggerStore()
	tsB := newInMemoryTriggerStore()

	ctxA := contextWithTenant("tenant-A")
	ctxB := contextWithTenant("tenant-B")

	mgrA := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: tsA,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}
	mgrB := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: tsB,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}

	trigA := &Trigger{
		ID:           "t-iso",
		TenantID:     "tenant-A",
		Name:         "Isolation A",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "wf",
		Webhook: &WebhookConfig{
			Path:           "/iso",
			Authentication: &WebhookAuth{BearerToken: "secret-A"},
		},
	}
	require.NoError(t, mgrA.saveTriggerToStorage(ctxA, trigA))

	// The secret is stored under the tenant-A key; tenant-B's key for the same
	// trigger ID and field must not exist.
	keyA := triggerCredentialRef("t-iso", "bearer")
	keyB := triggerCredentialRef("t-iso", "bearer")

	secretA, err := ss.GetSecret(ctxA, "tenant-A/"+keyA)
	require.NoError(t, err, "tenant-A secret must be retrievable")
	assert.Equal(t, "secret-A", secretA.Value)

	_, err = ss.GetSecret(ctxB, "tenant-B/"+keyB)
	assert.ErrorIs(t, err, secretsif.ErrSecretNotFound,
		"tenant-B must not be able to retrieve tenant-A's secret via its own key namespace")

	// Also verify mgrB cannot load the trigger (it uses a separate tsB store).
	require.NoError(t, mgrB.loadTriggersFromStorage(ctxB))
	_, ok := mgrB.triggers["t-iso"]
	assert.False(t, ok, "mgrB must not see tenant-A's trigger")
}

func TestTriggerManagerDegradedLoad(t *testing.T) {
	ts := newInMemoryTriggerStore()
	ss := newTestSecretStore(t)
	ctx := contextWithTenant("tenant-dg")

	// Populate store directly: two valid triggers + one with a deleted bearer ref.
	validBearer1 := "trigger-tenant-dg-t-ok1-bearer"
	validBearer2 := "trigger-tenant-dg-t-ok2-bearer"
	brokenBearer := "trigger-tenant-dg-t-broken-bearer"

	require.NoError(t, ss.StoreSecret(ctx, &secretsif.SecretRequest{Key: validBearer1, Value: "v1", TenantID: "tenant-dg"}))
	require.NoError(t, ss.StoreSecret(ctx, &secretsif.SecretRequest{Key: validBearer2, Value: "v2", TenantID: "tenant-dg"}))
	// Deliberately do NOT store brokenBearer so GetSecret will return ErrSecretNotFound.

	for _, rec := range []*business.TriggerRecord{
		{ID: "t-ok1", TenantID: "tenant-dg", Name: "OK1", Type: string(TriggerTypeWebhook), Status: string(TriggerStatusActive), WorkflowName: "wf", BearerTokenRef: validBearer1, ConfigPayload: []byte(`{"path":"/ok1"}`)},
		{ID: "t-ok2", TenantID: "tenant-dg", Name: "OK2", Type: string(TriggerTypeWebhook), Status: string(TriggerStatusActive), WorkflowName: "wf", BearerTokenRef: validBearer2, ConfigPayload: []byte(`{"path":"/ok2"}`)},
		{ID: "t-broken", TenantID: "tenant-dg", Name: "Broken", Type: string(TriggerTypeWebhook), Status: string(TriggerStatusActive), WorkflowName: "wf", BearerTokenRef: brokenBearer, ConfigPayload: []byte(`{"path":"/broken"}`)},
	} {
		require.NoError(t, ts.StoreTrigger(ctx, rec))
	}

	mgr := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}

	require.NoError(t, mgr.loadTriggersFromStorage(ctx))

	// Two valid triggers must be present; the broken one must be absent.
	assert.Contains(t, mgr.triggers, "t-ok1", "t-ok1 must be loaded")
	assert.Contains(t, mgr.triggers, "t-ok2", "t-ok2 must be loaded")
	assert.NotContains(t, mgr.triggers, "t-broken", "t-broken must be skipped")

	// Absence of "t-broken" proves the degraded-load path (WarnCtx + skip) was taken.
	assert.NotContains(t, mgr.triggers, "t-broken", "broken ref must cause trigger to be skipped")
}

func TestTriggerDeleteCleansSecrets(t *testing.T) {
	ts := newInMemoryTriggerStore()
	ss := newTestSecretStore(t)
	ctx := contextWithTenant("tenant-del")

	mgr := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: ts,
		secretStore:  ss,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}

	trigger := &Trigger{
		ID:           "t-del",
		TenantID:     "tenant-del",
		Name:         "Delete Test",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "wf",
		Webhook: &WebhookConfig{
			Path: "/del",
			Authentication: &WebhookAuth{
				BearerToken: "del-bearer",
				Secret:      "del-hmac",
				APIKey:      "del-apikey",
				BasicAuth:   &BasicAuth{Username: "del-user", Password: "del-pass"},
			},
		},
	}

	require.NoError(t, mgr.saveTriggerToStorage(ctx, trigger))

	// Verify secrets were stored.
	refKeys := []string{
		"trigger-t-del-bearer",
		"trigger-t-del-hmac-secret",
		"trigger-t-del-api-key",
		"trigger-t-del-basic-user",
		"trigger-t-del-basic-pass",
	}
	for _, k := range refKeys {
		_, err := ss.GetSecret(ctx, "tenant-del/"+k)
		require.NoError(t, err, "secret %q must exist before delete", k)
	}

	require.NoError(t, mgr.deleteTriggerFromStorage(ctx, "t-del"))

	// After deletion, all five secret refs must be gone.
	for _, k := range refKeys {
		_, err := ss.GetSecret(ctx, "tenant-del/"+k)
		assert.ErrorIs(t, err, secretsif.ErrSecretNotFound,
			"secret %q must be removed after trigger deletion", k)
	}

	// Partial-delete error: if one DeleteSecret call fails the rest are still attempted.
	// Simulate by pre-deleting one ref and re-calling deleteTriggerFromStorage on a
	// fresh record with all refs populated (the method logs WARN and continues).
	rec := &business.TriggerRecord{
		ID:                 "t-del-partial",
		TenantID:           "tenant-del",
		BearerTokenRef:     "partial-bearer",
		HMACSecretRef:      "partial-hmac",
		APICredentialRef:   "partial-api",
		BasicUsernameRef:   "partial-user",
		BasicCredentialRef: "partial-pass",
	}
	require.NoError(t, ts.StoreTrigger(ctx, rec))
	// Only store some of the secrets (simulates partially-missing refs).
	require.NoError(t, ss.StoreSecret(ctx, &secretsif.SecretRequest{Key: "partial-bearer", Value: "x", TenantID: "tenant-del"}))
	require.NoError(t, ss.StoreSecret(ctx, &secretsif.SecretRequest{Key: "partial-hmac", Value: "x", TenantID: "tenant-del"}))
	// partial-api, partial-user, partial-pass are intentionally absent.

	// deleteTriggerFromStorage must succeed even with missing secret refs (WARN + continue).
	err := mgr.deleteTriggerFromStorage(ctx, "t-del-partial")
	assert.NoError(t, err, "deleteTriggerFromStorage must not fail on missing secret refs")
}

// ---------------------------------------------------------------------------
// Store requirement declaration tests (Issue #3493)
// ---------------------------------------------------------------------------

// decliningTriggerProvider is a purpose-built StorageProvider that returns
// ErrNotSupported for CreateTriggerStore while delegating every other method
// to TestStorageProvider. It is a real provider that cannot supply workflow
// trigger persistence — the condition StoreRequirements exists to catch at startup.
type decliningTriggerProvider struct {
	*TestStorageProvider
}

func (p *decliningTriggerProvider) Name() string { return "test-declining-trigger" }

func (p *decliningTriggerProvider) CreateTriggerStore(_ map[string]interface{}) (business.TriggerStore, error) {
	return nil, business.ErrNotSupported
}

// clusterTriggerStoreConfig returns the database-provider configuration used by the
// cluster-shape subtest, built from the same CFGMS_TEST_DB_* environment variables the
// database provider's own tests use so it targets the CI Postgres service when one is
// present and fails to connect (rather than failing to parse) when one is not.
func clusterTriggerStoreConfig() map[string]interface{} {
	port := "5432"
	if v := os.Getenv("CFGMS_TEST_DB_PORT"); v != "" {
		port = v
	}
	dbName := "cfgms_test"
	if v := os.Getenv("CFGMS_TEST_DB_NAME"); v != "" {
		dbName = v
	}
	dbUser := "cfgms_test"
	if v := os.Getenv("CFGMS_TEST_DB_USER"); v != "" {
		dbUser = v
	}
	dsn := fmt.Sprintf("host=localhost port=%s dbname=%s user=%s password=%s sslmode=disable",
		port, dbName, dbUser, os.Getenv("CFGMS_TEST_DB_PASSWORD"))
	return map[string]interface{}{"dsn": dsn}
}

// TestStoreRequirements_TriggerStoreAvailable_PassesValidation verifies that a
// controller composed with workflow-trigger enabled and TriggerStore available
// starts cleanly — in both the OSS (flatfile+SQLite) and database-provider shapes.
// Both shapes supply TriggerStore (#3402 shipped it on the database provider),
// so both must pass ValidateStorageRequirements with StoreRequirements.
//
// Each subtest builds its own StorageManager from the real provider registry for
// the shape it names: two distinct compositions, not one object validated twice.
func TestStoreRequirements_TriggerStoreAvailable_PassesValidation(t *testing.T) {
	t.Run("OSS shape", func(t *testing.T) {
		// The production OSS composition entry point: real flatfile provider for
		// config/audit/steward, real SQLite provider for business stores.
		sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "triggers.db"))
		require.NoError(t, err, "OSS composition (flatfile + SQLite) must succeed")
		t.Cleanup(func() { _ = sm.Close() })

		require.True(t, sm.HasStore(interfaces.StoreNameTrigger),
			"the OSS shape must supply TriggerStore — without it the assertion below is vacuous")
		require.NoError(t, interfaces.ValidateStorageRequirements(sm, StoreRequirements),
			"OSS controller with TriggerStore available must start cleanly")
	})

	t.Run("database shape", func(t *testing.T) {
		provider, err := interfaces.GetStorageProvider("database")
		require.NoError(t, err, "the database provider backing the cluster shape must be registered")

		ts, createErr := provider.CreateTriggerStore(clusterTriggerStoreConfig())
		// ErrNotSupported is the one outcome that reaches this gate: CreateClusterStorageManager
		// translates it into a nil triggerStore field, and a nil field is the only input that
		// makes ValidateStorageRequirements fail. Any other error aborts composition earlier.
		// This assertion holds with or without a reachable Postgres, so the cluster shape's
		// capability (#3402) is checked on every run, not only in the integration lane.
		require.False(t, errors.Is(createErr, business.ErrNotSupported),
			"the database provider must not decline TriggerStore — a declined store makes every cluster-mode controller fail this startup gate")
		if createErr != nil {
			// No Postgres reachable: a deployment condition, not a capability gap. The
			// live composition below runs wherever the Postgres service exists.
			t.Logf("no reachable Postgres for the live cluster composition (%v); capability assertion above still applied", createErr)
			return
		}
		if c, ok := ts.(interface{ Close() error }); ok {
			_ = c.Close()
		}

		// Postgres is present: compose the real cluster StorageManager — a second,
		// database-provider-backed manager distinct from the OSS one above.
		sm, err := interfaces.CreateClusterStorageManager(
			clusterTriggerStoreConfig()["dsn"].(string),
			"test-hmac-key-for-workflow-trigger-requirement-tests-only",
			nil,
		)
		require.NoError(t, err, "cluster composition against the database provider must succeed")
		t.Cleanup(func() { _ = sm.Close() })

		require.Equal(t, "database", sm.GetProviderName(),
			"the cluster shape must be backed by the database provider, not flatfile or SQLite")
		require.True(t, sm.HasStore(interfaces.StoreNameTrigger),
			"the database shape must supply TriggerStore — without it the assertion below is vacuous")
		require.NoError(t, interfaces.ValidateStorageRequirements(sm, StoreRequirements),
			"database-provider controller with TriggerStore available must start cleanly")
	})
}

// TestStoreRequirements_TriggerStoreDeclined_FailsStartup verifies that a controller
// composed with workflow-trigger enabled but a provider that declines TriggerStore
// fails startup with an error naming the workflow-trigger subsystem. The declining
// condition is produced by a purpose-built test provider (not a mock) so the
// test exercises the same code path as a real composition failure.
func TestStoreRequirements_TriggerStoreDeclined_FailsStartup(t *testing.T) {
	p := &decliningTriggerProvider{TestStorageProvider: NewTestStorageProvider()}
	ts, declineErr := p.CreateTriggerStore(nil)
	require.True(t, errors.Is(declineErr, business.ErrNotSupported),
		"declining provider must return ErrNotSupported for CreateTriggerStore")
	require.Nil(t, ts)

	// Compose a StorageManager as production code does: ErrNotSupported → nil TriggerStore field.
	sm := interfaces.NewStorageManagerFromStores(
		nil, nil, nil, nil, nil, nil, nil, nil, ts, nil,
	)

	err := interfaces.ValidateStorageRequirements(sm, StoreRequirements)
	require.Error(t, err,
		"workflow-trigger's required TriggerStore must block startup when the provider declines it")
	assert.Contains(t, err.Error(), "workflow-trigger",
		"error must name the declaring subsystem")
	assert.Contains(t, err.Error(), string(interfaces.StoreNameTrigger),
		"error must name the missing store")
}

// TestTriggerManagerImpl_DisableEnable_SIEMAndWebhook proves that a disabled SIEM or
// webhook trigger stops launching workflows and fires again once re-enabled.
func TestTriggerManagerImpl_DisableEnable_SIEMAndWebhook(t *testing.T) {
	h := newTriggerHarness(t)
	const tenantID = "tenant-test"
	ctx := contextWithTenant(tenantID)

	siemTrigger := &Trigger{
		ID:           "siem-toggle",
		Name:         "SIEM Toggle",
		Type:         TriggerTypeSIEM,
		Status:       TriggerStatusActive,
		WorkflowName: "siem-workflow",
		SIEM: &SIEMConfig{
			EventTypes: []string{"error"},
			Threshold:  &SIEMThreshold{Count: 1},
			WindowSize: time.Minute,
			Enabled:    true,
		},
	}
	webhookTrigger := &Trigger{
		ID:           "webhook-toggle",
		Name:         "Webhook Toggle",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "webhook-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/toggle",
			Method:  []string{"POST"},
			Enabled: true,
			Authentication: &WebhookAuth{
				Type:   WebhookAuthAPIKey,
				APIKey: "toggle-api-key",
			},
		},
	}
	require.NoError(t, h.manager.CreateTrigger(ctx, siemTrigger))
	require.NoError(t, h.manager.CreateTrigger(ctx, webhookTrigger))

	entry := LogEntry{Timestamp: time.Now(), Level: "error", Message: "boom", Source: "svc", TenantID: tenantID}
	postWebhook := func() int {
		req := httptest.NewRequest(http.MethodPost, "/webhook/toggle", strings.NewReader(`{"a":1}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", "toggle-api-key")
		rec := httptest.NewRecorder()
		h.webhookHandler.handleWebhookRequest(rec, req)
		return rec.Code
	}
	executionsFor := func(workflowName string) int {
		n := 0
		for _, e := range h.workflowTrigger.GetExecutions() {
			if e.WorkflowName == workflowName {
				n++
			}
		}
		return n
	}

	require.NoError(t, h.manager.DisableTrigger(ctx, "siem-toggle"))
	require.NoError(t, h.manager.DisableTrigger(ctx, "webhook-toggle"))

	h.siemProcessor.processLogEntry(ctx, entry)
	// Unregistration drops the route, so the request is refused before the
	// handler's 503 status check (covered directly in webhook_test.go).
	assert.GreaterOrEqual(t, postWebhook(), http.StatusBadRequest, "disabled webhook must refuse requests")
	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, executionsFor("siem-workflow"), "disabled SIEM trigger must not start a workflow")
	assert.Zero(t, executionsFor("webhook-workflow"), "disabled webhook trigger must not start a workflow")

	require.NoError(t, h.manager.EnableTrigger(ctx, "siem-toggle"))
	require.NoError(t, h.manager.EnableTrigger(ctx, "webhook-toggle"))

	h.siemProcessor.processLogEntry(ctx, entry)
	assert.Equal(t, http.StatusAccepted, postWebhook())
	assert.Eventually(t, func() bool {
		return executionsFor("siem-workflow") > 0 && executionsFor("webhook-workflow") > 0
	}, 5*time.Second, 10*time.Millisecond, "re-enabled triggers must start workflows again")
}

// ---------------------------------------------------------------------------
// Trigger owner record (CreatedBy / UpdatedBy / Ownerless)
// ---------------------------------------------------------------------------

func contextWithTenantAndPrincipal(tenantID, principal string) context.Context {
	return context.WithValue(contextWithTenant(tenantID), ctxkeys.UserIDKey, principal)
}

// TestTriggers_RecordOwner guards the owner record: CreatedBy comes from the
// authenticated principal (a body-supplied value is ignored), an update keeps
// CreatedBy and sets UpdatedBy, and both survive a reload from the trigger store.
func TestTriggers_RecordOwner(t *testing.T) {
	h := newTriggerHarness(t)
	h.manager.SetSetupAuthorizer(allowAllAuthorizer{})
	const tenant = "tenant-owner"
	creatorCtx := contextWithTenantAndPrincipal(tenant, "alice")
	updaterCtx := contextWithTenantAndPrincipal(tenant, "bob")

	newBody := func() *Trigger {
		return &Trigger{
			ID:           "owned-1",
			Name:         "Owned",
			Type:         TriggerTypeSchedule,
			Status:       TriggerStatusActive,
			WorkflowName: "wf-owned",
			CreatedBy:    "mallory", // must be ignored
			UpdatedBy:    "mallory",
			Ownerless:    true,
			Schedule:     &ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true},
		}
	}

	require.NoError(t, h.manager.CreateTrigger(creatorCtx, newBody()))

	got, err := h.manager.GetTrigger(creatorCtx, "owned-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.CreatedBy, "CreatedBy must come from the context principal, not the body")
	assert.Equal(t, "alice", got.UpdatedBy)
	assert.False(t, got.Ownerless)

	// Update: the body is a fresh Trigger with no owner and a spoofed CreatedBy.
	update := newBody()
	update.Name = "Owned v2"
	update.CreatedBy = "mallory"
	require.NoError(t, h.manager.UpdateTrigger(updaterCtx, update))

	got, err = h.manager.GetTrigger(creatorCtx, "owned-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.CreatedBy, "an update must preserve CreatedBy")
	assert.Equal(t, "bob", got.UpdatedBy, "an update must record the updating principal")

	// A status change is an update by its caller too.
	require.NoError(t, h.manager.DisableTrigger(contextWithTenantAndPrincipal(tenant, "carol"), "owned-1"))
	got, err = h.manager.GetTrigger(creatorCtx, "owned-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.CreatedBy)
	assert.Equal(t, "carol", got.UpdatedBy)
	require.NoError(t, h.manager.EnableTrigger(updaterCtx, "owned-1"))

	// Reload from the store with a fresh manager, as after a restart.
	reloaded := &TriggerManagerImpl{
		logger:       logging.ForModule("workflow.trigger.manager.test"),
		triggerStore: h.triggerStore,
		secretStore:  h.secretStore,
		triggers:     make(map[string]*Trigger),
		executions:   make(map[string]*TriggerExecution),
	}
	require.NoError(t, reloaded.loadTriggersFromStorage(creatorCtx))
	restored, ok := reloaded.triggers["owned-1"]
	require.True(t, ok, "trigger must be present after reload")
	assert.Equal(t, "alice", restored.CreatedBy, "CreatedBy must survive a reload")
	assert.Equal(t, "bob", restored.UpdatedBy, "UpdatedBy must survive a reload")
	assert.False(t, restored.Ownerless, "the ownerless marker is computed, never stored")
}

// TestTriggers_OwnerlessMarkedOnReadOnly guards that a trigger stored before
// ownership was recorded keeps its place in the manager and is reported as
// ownerless on Get and List, without the marker mutating stored state.
func TestTriggers_OwnerlessMarkedOnReadOnly(t *testing.T) {
	h := newTriggerHarness(t)
	h.manager.SetSetupAuthorizer(allowAllAuthorizer{})
	const tenant = "tenant-legacy"
	// No principal on the context: the trigger has no recorded creator, exactly
	// like one stored by a release that never set CreatedBy.
	ctx := contextWithTenant(tenant)

	require.NoError(t, h.manager.CreateTrigger(ctx, &Trigger{
		ID:           "legacy-1",
		Name:         "Legacy",
		Type:         TriggerTypeSchedule,
		Status:       TriggerStatusActive,
		WorkflowName: "wf-legacy",
		Schedule:     &ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true},
	}))
	require.NoError(t, h.manager.CreateTrigger(contextWithTenantAndPrincipal(tenant, "alice"), &Trigger{
		ID:           "owned-2",
		Name:         "Owned",
		Type:         TriggerTypeSchedule,
		Status:       TriggerStatusActive,
		WorkflowName: "wf-owned",
		Schedule:     &ScheduleConfig{CronExpression: "0 3 * * *", Enabled: true},
	}))

	got, err := h.manager.GetTrigger(ctx, "legacy-1")
	require.NoError(t, err)
	assert.True(t, got.Ownerless)
	assert.Contains(t, h.scheduler.GetScheduledTriggers(), "legacy-1",
		"an ownerless trigger stays registered; the fire-time check refuses its fires")

	listed, err := h.manager.ListTriggers(ctx, nil)
	require.NoError(t, err)
	flags := map[string]bool{}
	for _, tr := range listed {
		flags[tr.ID] = tr.Ownerless
	}
	assert.Equal(t, map[string]bool{"legacy-1": true, "owned-2": false}, flags)

	// The marker lives on the returned copy only.
	h.manager.mutex.RLock()
	stored := h.manager.triggers["legacy-1"]
	h.manager.mutex.RUnlock()
	assert.False(t, stored.Ownerless, "listing must not mutate stored state")

	record, err := h.triggerStore.GetTrigger(ctx, "legacy-1")
	require.NoError(t, err)
	assert.NotContains(t, string(record.ConfigPayload), "ownerless", "the marker must not be persisted")
}
