// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Delivery of a sync_config (Issue #6896).
//
// A send into a connection that is already dead returns nil, so a send proves
// nothing about the steward. The delivery row of a sync_config therefore stays
// pending after a send, the drain hook sends it again on the steward's next connect,
// and the steward's command_completed event settles it. A repeat goes out under its
// own command ID: a steward refuses an ID it has already accepted, also when the
// first run failed, so a repeat under the row's ID could run nothing.

const (
	// repeatIDSeparator is between a row ID and the suffix of a repeat.
	repeatIDSeparator = "~"
	// repeatIDDigits is the length of the suffix, in hex digits.
	repeatIDDigits = 8
)

// RepeatCommandID returns a new command ID for a repeated send of delivery row rowID:
// the row ID, "~" and 8 random hex digits. DeliveryRowID reverses it.
func RepeatCommandID(rowID string) string {
	// The first eight characters of a version 4 UUID are random hex digits.
	return rowID + repeatIDSeparator + uuid.NewString()[:repeatIDDigits]
}

// DeliveryRowID returns the ID of the delivery row a command ID belongs to: a repeat's
// ID without its suffix, and any other ID unchanged.
func DeliveryRowID(commandID string) string {
	i := strings.LastIndex(commandID, repeatIDSeparator)
	if i < 0 {
		return commandID
	}
	suffix := commandID[i+len(repeatIDSeparator):]
	if len(suffix) != repeatIDDigits || strings.Trim(suffix, "0123456789abcdef") != "" {
		return commandID
	}
	return commandID[:i]
}

// isConfigSync reports whether rec delivers a sync_config command.
func isConfigSync(rec *business.CommandRecord) bool {
	return rec.Type == string(controlplaneTypes.CommandSyncConfig)
}

// isOwnConfigSync reports whether rec delivers a sync_config that belongs to no config
// push. Any later sync of the steward delivers what it does, so one command can stand for
// several of them; a push is measured by its own command.
func isOwnConfigSync(rec *business.CommandRecord) bool {
	return isConfigSync(rec) && PushDeliveryID(rec) == ""
}

// DeliveryRow loads the delivery row that commandID, an ID a steward sent back, belongs
// to. Only a sync_config is sent under a repeat's ID, so an ID with a repeat suffix that
// leads to a row of another type names no command the controller sent:
// business.ErrCommandNotFound, as for an ID without a row.
func DeliveryRow(ctx context.Context, store business.CommandStore, commandID string) (*business.CommandRecord, error) {
	rec, err := store.GetCommandRecord(ctx, DeliveryRowID(commandID))
	if err != nil {
		return nil, err
	}
	if rec == nil || (rec.ID != commandID && !isConfigSync(rec)) {
		return nil, business.ErrCommandNotFound
	}
	return rec, nil
}

// setDelivery writes status and detail onto the row of rec, and rec takes the stored
// values. A row that is final already keeps its own, which rec then takes with a nil error.
func setDelivery(ctx context.Context, store business.CommandStore, rec *business.CommandRecord, status business.DeliveryStatus, detail string) error {
	err := store.UpdateDeliveryStatus(ctx, rec.ID, status, detail)
	if errors.Is(err, business.ErrDeliveryStatusTerminal) {
		var settled *business.CommandRecord
		if settled, err = store.GetCommandRecord(ctx, rec.ID); err == nil {
			status, detail = settled.DeliveryStatus, settled.DeliveryDetail
		}
	}
	if err != nil {
		return err
	}
	rec.DeliveryStatus, rec.DeliveryDetail = status, detail
	return nil
}

// MarkSent records that the command of delivery row rec was sent and returns the row's
// resulting delivery status; rec takes the stored status and detail. A sync_config stays
// pending until the steward confirms it, any other type is delivered.
//
// The steward's answer can arrive before this write. A confirmation or a rejection is
// final: the row keeps it, and its real status is returned with a nil error. A failure
// report (business.DeliveryDetailStewardReportedFailure) is not: its detail is
// overwritten, and the row stays pending either way.
func MarkSent(ctx context.Context, store business.CommandStore, rec *business.CommandRecord) (business.DeliveryStatus, error) {
	status, detail := business.DeliveryStatusDelivered, ""
	if isConfigSync(rec) {
		status, detail = business.DeliveryStatusPending, business.DeliveryDetailSentAwaitingSteward
	}
	err := setDelivery(ctx, store, rec, status, detail)
	return rec.DeliveryStatus, err
}

// MarkNotSent records that sending the sync_config of delivery row rec failed with
// sendErr: the row stays pending with a code for the reason. The error itself is not
// stored, because the row is readable through the API; the caller logs it. rec takes the
// stored status and detail, which are the steward's answer when a send that seemed to fail
// was answered already.
func MarkNotSent(ctx context.Context, store business.CommandStore, rec *business.CommandRecord, sendErr error) error {
	detail := business.DeliveryDetailSendFailed
	if NeverSent(sendErr) {
		detail = business.DeliveryDetailStewardNotConnected
	}
	return setDelivery(ctx, store, rec, business.DeliveryStatusPending, detail)
}

// NeverSent reports whether sendErr says that the steward was not connected and the
// command did not leave the controller, which is an expected state and not a fault.
func NeverSent(sendErr error) bool {
	return errors.Is(sendErr, controlplaneInterfaces.ErrStewardNotConnected) &&
		!errors.Is(sendErr, controlplaneInterfaces.ErrDeliveryOutcomeUnknown)
}

// ConfirmConfigSync settles the delivery row of a sync_config from the steward's own
// report. command_completed acknowledges the row, which is final, and with a repeat's
// command the rows that command covers. command_failed leaves a pending row pending with a
// controller-assigned detail, so it is sent again on the steward's next connect; the
// steward's own text is never stored, because the row is readable through the API.
//
// event.StewardID is the authenticated identity of the reporting steward: a report from a
// steward that does not own the row is dropped. Events of other types, unknown rows, rows
// of other command types and rows already settled are ignored. A nil store is a no-op.
func ConfirmConfigSync(ctx context.Context, store business.CommandStore, logger logging.Logger, event *controlplaneTypes.Event) {
	if store == nil || event == nil || event.CommandID == "" {
		return
	}
	status, detail, ok := confirmedDelivery(event.Type)
	if !ok {
		return
	}
	rec := reportedConfigSync(ctx, store, logger, event)
	if rec == nil {
		return
	}
	recordReport(ctx, store, logger, rec, status, detail)
	// The row may have been acknowledged before, through another command: this command
	// ran all the same, after the rows it covers were written.
	if status == business.DeliveryStatusAcknowledged && rec.DeliveryStatus == status && event.CommandID != rec.ID {
		acknowledgeCovered(ctx, store, logger, rec, event.CommandID)
	}
}

// confirmedDelivery maps a steward's command event to the delivery status and detail it
// gives a sync_config row; ok is false for an event that says nothing about it.
func confirmedDelivery(t controlplaneTypes.EventType) (status business.DeliveryStatus, detail string, ok bool) {
	switch t {
	case controlplaneTypes.EventCommandCompleted:
		return business.DeliveryStatusAcknowledged, "", true
	case controlplaneTypes.EventCommandFailed:
		return business.DeliveryStatusPending, business.DeliveryDetailStewardReportedFailure, true
	}
	return "", "", false
}

// reportedConfigSync returns the sync_config row event reports on when it belongs to the
// reporting steward, and nil otherwise.
func reportedConfigSync(ctx context.Context, store business.CommandStore, logger logging.Logger, event *controlplaneTypes.Event) *business.CommandRecord {
	rec, err := DeliveryRow(ctx, store, event.CommandID)
	if err != nil {
		// Most commands have no delivery row.
		if !errors.Is(err, business.ErrCommandNotFound) {
			logger.Warn("Could not read the delivery record of a config sync report",
				"command_id", logging.SanitizeLogValue(event.CommandID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return nil
	}
	if !isConfigSync(rec) {
		return nil
	}
	if rec.StewardID != event.StewardID {
		logger.Warn("Dropping config sync report from a steward that does not own the record",
			"command_id", logging.SanitizeLogValue(event.CommandID),
			"event_steward_id", logging.SanitizeLogValue(event.StewardID),
			"record_steward_id", logging.SanitizeLogValue(rec.StewardID))
		return nil
	}
	return rec
}

// recordReport writes the outcome a steward reported onto its row, unless the row is
// settled or shows it already. A failure changes only a pending row: a row an older
// controller marked delivered is not sent again.
func recordReport(ctx context.Context, store business.CommandStore, logger logging.Logger, rec *business.CommandRecord, status business.DeliveryStatus, detail string) {
	if !awaitsAnswer(rec) || (rec.DeliveryStatus == status && rec.DeliveryDetail == detail) ||
		(status == business.DeliveryStatusPending && rec.DeliveryStatus != status) {
		return
	}
	if err := setDelivery(ctx, store, rec, status, detail); err != nil {
		logger.Warn("Failed to record the steward's config sync report",
			"command_id", logging.SanitizeLogValue(rec.ID),
			"steward_id", logging.SanitizeLogValue(rec.StewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// acknowledgeCovered acknowledges the pending config syncs that commandID, a repeat of
// carrier's row the steward completed, stands for: those of the same steward and tenant
// whose detail names exactly that command. A row created after the send names none, and
// one a newer command covers names that one. Times are not compared: rows can come from
// nodes whose clocks differ.
func acknowledgeCovered(ctx context.Context, store business.CommandStore, logger logging.Logger, carrier *business.CommandRecord, commandID string) {
	warn := func(msg string, err error) {
		logger.Warn(msg,
			"command_id", logging.SanitizeLogValue(commandID),
			"steward_id", logging.SanitizeLogValue(carrier.StewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	pending, err := store.ListPendingDeliveries(ctx, carrier.StewardID, []string{carrier.TenantID})
	if err != nil {
		warn("Could not read the config syncs a confirmed command covers", err)
		return
	}
	for _, rec := range pending {
		if !isOwnConfigSync(rec) || rec.DeliveryDetail != business.DeliveryDetailCoveredByPrefix+commandID {
			continue
		}
		if err := setDelivery(ctx, store, rec, business.DeliveryStatusAcknowledged, ""); err != nil {
			warn("Failed to acknowledge a config sync that a confirmed command covers", err)
		}
	}
}

// awaitsAnswer reports whether a steward's answer may still change rec's delivery status.
func awaitsAnswer(rec *business.CommandRecord) bool {
	return rec.DeliveryStatus == business.DeliveryStatusPending || rec.DeliveryStatus == business.DeliveryStatusDelivered
}
