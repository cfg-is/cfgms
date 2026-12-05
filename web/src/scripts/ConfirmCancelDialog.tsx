// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Confirm dialog shared by the script run cancel (RunDetail) and the batch
 * job cancel (BatchJobControls). The caller supplies the wording and the
 * test IDs; the markup is the design system's cfg-overlay / cfg-modal.
 */
import type { ReactNode } from 'react'

interface ConfirmCancelDialogProps {
  titleId: string
  title: string
  dismissLabel: string
  confirmLabel: string
  dismissTestId: string
  confirmTestId: string
  onDismiss: () => void
  onConfirm: () => void
  children: ReactNode
}

export default function ConfirmCancelDialog({
  titleId,
  title,
  dismissLabel,
  confirmLabel,
  dismissTestId,
  confirmTestId,
  onDismiss,
  onConfirm,
  children,
}: ConfirmCancelDialogProps) {
  return (
    <div className="cfg-overlay" role="dialog" aria-modal="true" aria-labelledby={titleId}>
      <div className="cfg-modal">
        <h3 id={titleId}>{title}</h3>
        {children}
        <div className="cfg-modal-actions">
          <button
            type="button"
            className="cfg-btn-secondary"
            onClick={onDismiss}
            data-testid={dismissTestId}
          >
            {dismissLabel}
          </button>
          <button
            type="button"
            className="cfg-btn-danger"
            onClick={onConfirm}
            data-testid={confirmTestId}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
