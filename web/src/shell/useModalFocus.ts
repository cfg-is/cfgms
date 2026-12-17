// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Modal dialog keyboard behaviour, shared by the dialogs that need it: on mount the
 * first enabled control inside the dialog takes focus, Tab and Shift+Tab cycle only
 * through the dialog's enabled controls, Escape calls onEscape, and the element that
 * had focus before the dialog opened gets it back on unmount.
 *
 * onEscape is read when Escape is pressed, so a caller may pass a fresh function on
 * every render (for example one that ignores Escape while a request is in flight).
 */
import { useEffect, useRef, type RefObject } from 'react'

const FOCUSABLE =
  'button:not([disabled]), select:not([disabled]), textarea:not([disabled]), input:not([disabled])'

export function useModalFocus(modalRef: RefObject<HTMLElement | null>, onEscape: () => void): void {
  const onEscapeRef = useRef(onEscape)
  useEffect(() => {
    onEscapeRef.current = onEscape
  })

  useEffect(() => {
    const prevFocus = document.activeElement as HTMLElement | null

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault()
        onEscapeRef.current()
        return
      }
      if (e.key !== 'Tab' || modalRef.current === null) return
      const items = [...modalRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)]
      if (items.length === 0) {
        e.preventDefault()
        return
      }
      const first = items[0]!
      const last = items[items.length - 1]!
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', onKeyDown)
    // Deferred so the browser has painted the dialog's controls.
    const timer = setTimeout(() => {
      modalRef.current?.querySelector<HTMLElement>(FOCUSABLE)?.focus()
    }, 0)
    return () => {
      clearTimeout(timer)
      document.removeEventListener('keydown', onKeyDown)
      prevFocus?.focus()
    }
  }, [modalRef])
}
