// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A rotation of a steward's credentials archives the record and revokes the certificates. The
// status of the record alone cannot order the rotations and refreshes of several nodes, so the
// steward's entry on its current certificate does (currentStewardCertificate):
//
//   - It counts the rotations that have started, and counts again when one succeeds. A refresh
//     notes the count before it signs. Its last step names the certificate in the entry only when
//     the count is the same, in one compare-and-swap (releaseRefreshCertificate).
//   - A rotation succeeds with one compare-and-swap. It revokes again first when the entry names
//     another certificate than before the listing, and it leaves the mark that the next refresh needs an
//     approval. Only an approval, or a certificate issued by another way than a refresh, takes the
//     mark away. So the mark holds whatever becomes of the status of the record.
//   - A rotation that fails gives the record its status back only while the count is its own.

// rotatableStatuses are the statuses of a steward whose credentials can be rotated.
var rotatableStatuses = []business.StewardStatus{business.StewardStatusRegistered, business.StewardStatusActive,
	business.StewardStatusLost, business.StewardStatusDormant, business.StewardStatusArchived}

var (
	// errStewardNotRotatable is returned when the status of the steward does not allow a rotation.
	errStewardNotRotatable = errors.New("the status of the steward changed and does not allow a rotation")

	// errRotationOvertaken is returned when another rotation of the steward has started or
	// succeeded since.
	errRotationOvertaken = errors.New("another rotation of the steward has started or succeeded since")

	// errStatusNotGivenBack is returned when a rotation could not begin and the record may be
	// archived.
	errStatusNotGivenBack = errors.New("the status of the steward was not given back")

	// errRotationNotEnded is returned when the certificates are revoked and the end of the rotation
	// could not be stored.
	errRotationNotEnded = errors.New("the end of the rotation could not be stored")

	// errIssuedDuringRotation is returned when the entry names another certificate than it did
	// before the rotation listed the certificates.
	errIssuedDuringRotation = errors.New("the current certificate of the steward changed during the rotation")
)

// stewardRotation is one rotation of a steward's credentials.
type stewardRotation struct {
	server *Server
	record *business.StewardRecord // as it was when this rotation was counted
	number int                     // the count in the entry when this rotation started

	entryReplaced bool // the entry could not be read at the start, so this rotation cannot succeed
}

// beginRotation counts a rotation of the steward of record in the steward's entry and then
// archives the record. It leaves in record the state from just before. When it fails, the record
// is not archived, unless the error says that its status could not be given back. An entry that
// cannot be decrypted or parsed is replaced first. A rotation that begins after that revokes what
// is known and then fails.
func (s *Server) beginRotation(ctx context.Context, record *business.StewardRecord) (*stewardRotation, error) {
	r := &stewardRotation{server: s, record: record}
	err := r.count(ctx)
	if errors.Is(err, secretsif.ErrSecretUndecryptable) {
		r.entryReplaced = true
		if err = r.replaceEntry(ctx); err == nil {
			err = r.count(ctx)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := r.archive(ctx); err != nil {
		if undoErr := r.giveBack(ctx); undoErr != nil {
			err = errors.Join(err, errStatusNotGivenBack, undoErr)
		}
		return nil, err
	}
	return r, nil
}

func (r *stewardRotation) replaceEntry(ctx context.Context) error {
	r.server.logger.Error("rotate credentials: the entry on the steward's current certificate cannot be read; it is replaced",
		"steward_id", logging.SanitizeLogValue(r.record.ID))
	ctx, cancel := context.WithTimeout(ctx, stewardCertificateStoreTimeout)
	defer cancel()
	return r.server.replaceUnreadableEntry(ctx, r.record.ID)
}

// count counts the rotation in the entry, when the status of the steward allows one.
func (r *stewardRotation) count(ctx context.Context) error {
	s, record := r.server, r.record
	return r.update(ctx, func(entry *currentStewardCertificate) error {
		current, err := s.stewardStore.GetSteward(ctx, record.ID)
		if err != nil {
			return err
		}
		*record = *current
		if !slices.Contains(rotatableStatuses, record.Status) {
			return errStewardNotRotatable
		}
		// An archived record with a stored status was archived by a rotation that is still open.
		if record.Status != business.StewardStatusArchived || entry.StatusBefore == "" {
			entry.StatusBefore = record.Status
		}
		entry.Rotation++
		r.number = entry.Rotation
		return nil
	})
}

// archive moves the record to archived from every status that allows a rotation.
func (r *stewardRotation) archive(ctx context.Context) error {
	archived, err := r.server.stewardStore.TransitionStewardStatus(ctx, r.record.ID, business.StewardStatusArchived, rotatableStatuses...)
	if err == nil && !archived {
		err = errStewardNotRotatable
	}
	return err
}

// revoke revokes the certificates of the steward and ends the rotation with success. It revokes
// again when the current certificate changed before the end. On an error the rotation is still open.
func (r *stewardRotation) revoke(ctx context.Context) (StewardRevocation, error) {
	run := r.server.newStewardRevocation(r.record.ID)
	run.unreadable = r.entryReplaced
	for range stewardRevocationPasses {
		revocation, err := run.execute(ctx)
		if err != nil {
			return revocation, err
		}
		err = r.succeed(ctx, run)
		if err == nil {
			return revocation, nil
		}
		if !errors.Is(err, errIssuedDuringRotation) {
			return revocation, errors.Join(errRotationNotEnded, err)
		}
	}
	return run.result, errCurrentStewardCertificateContended
}

// succeed ends the rotation in the entry, unless the entry has changed so that run does not cover
// every certificate.
func (r *stewardRotation) succeed(ctx context.Context, run *stewardRevocationRun) error {
	return r.update(ctx, func(entry *currentStewardCertificate) error {
		if !run.covers(*entry) {
			return errIssuedDuringRotation
		}
		entry.Rotation++
		entry.LastSuccess = entry.Rotation
		entry.StatusBefore = ""
		entry.ApprovalRequired = true
		return nil
	})
}

// stewardEntry reads the entry of stewardID inside stewardCertificateStoreTimeout.
func (s *Server) stewardEntry(ctx context.Context, stewardID string) (currentStewardCertificate, error) {
	if s.secretStore == nil {
		return currentStewardCertificate{}, errors.New("the certificate records are not available")
	}
	ctx, cancel := context.WithTimeout(ctx, stewardCertificateStoreTimeout)
	defer cancel()
	entry, _, err := s.currentStewardCertificate(ctx, stewardID)
	return entry, err
}

// rotationCount returns the count of the rotations of stewardID. It is 0 for an ID that has
// no entry because it cannot have one, and on a server without a secret store.
func (s *Server) rotationCount(ctx context.Context, stewardID string) (int, error) {
	if s.secretStore == nil || !recordableStewardID(stewardID) {
		return 0, nil
	}
	entry, err := s.stewardEntry(ctx, stewardID)
	return entry.Rotation, err
}

// refreshNeedsApproval reports whether the steward's entry has the mark that the next refresh needs
// an approval.
func (s *Server) refreshNeedsApproval(ctx context.Context, stewardID string) (bool, error) {
	if s.secretStore == nil || !recordableStewardID(stewardID) {
		return false, nil
	}
	entry, err := s.stewardEntry(ctx, stewardID)
	return entry.ApprovalRequired, err
}

// giveBack gives the record the status it had before the open rotations, after this one failed. It
// returns errRotationOvertaken when another rotation has started or succeeded since; that one then
// decides the status.
func (r *stewardRotation) giveBack(ctx context.Context) error {
	entry, err := r.server.stewardEntry(ctx, r.record.ID)
	if err != nil {
		return err
	}
	if entry.Rotation != r.number {
		return errRotationOvertaken
	}
	before := entry.StatusBefore
	if before == "" {
		before = r.record.Status // the entry was replaced since
	}
	if _, err := r.server.stewardStore.TransitionStewardStatus(ctx, r.record.ID, before, business.StewardStatusArchived); err != nil {
		return err
	}
	succeeded := false
	err = r.update(ctx, func(entry *currentStewardCertificate) error {
		if entry.Rotation != r.number {
			succeeded = entry.LastSuccess > r.number
			return errRotationOvertaken
		}
		entry.StatusBefore = ""
		return nil
	})
	switch {
	case succeeded:
		// The other rotation archived the record before this one gave the status back.
		if archiveErr := r.archive(ctx); archiveErr != nil {
			return fmt.Errorf("archive the steward again: %w", archiveErr)
		}
	case err != nil && !errors.Is(err, errRotationOvertaken):
		// The status is given back. The next rotation writes the stored one again.
		r.server.logger.Warn("rotate credentials: the entry of the steward still holds its earlier status",
			"steward_id", logging.SanitizeLogValue(r.record.ID), "error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	return err
}

func (r *stewardRotation) update(ctx context.Context, change func(*currentStewardCertificate) error) error {
	ctx, cancel := context.WithTimeout(ctx, stewardCertificateStoreTimeout)
	defer cancel()
	return r.server.updateCurrentStewardCertificate(ctx, r.record.ID, change)
}

// archiveAfterWithheldRefresh archives the steward of record again when its refresh was accepted
// for an archived steward and the certificate is withheld after the record left that status.
func (s *Server) archiveAfterWithheldRefresh(ctx context.Context, record *business.StewardRecord) {
	if record.Status != business.StewardStatusArchived || s.stewardStore == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stewardCertificateStoreTimeout)
	defer cancel()
	archived, err := s.stewardStore.TransitionStewardStatus(ctx, record.ID, business.StewardStatusArchived, rotatableStatuses...)
	if err != nil {
		s.logger.Error("Failed to archive a steward whose refresh was withheld",
			"steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	if archived && s.controllerService != nil {
		if err := s.controllerService.UpdateStewardStatus(record.ID, string(business.StewardStatusArchived)); err != nil {
			s.logger.Debug("In-memory status update skipped after a withheld refresh",
				"steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}
}
