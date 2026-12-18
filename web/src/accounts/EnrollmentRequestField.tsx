// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Agent enrollment request input (ADR-021 Amendment 14), shared by the account create
 * form and the re-key dialog: a paste box, a file loader, the browser-side parse and
 * the fingerprint the admin compares with the one on the agent host. The controller
 * verifies the request again; the parse here only lets the admin see what they are
 * about to approve. Every value reaches the DOM as a text node.
 */
import { useEffect, useId, useRef, useState } from 'react'
import {
  MAX_ENROLLMENT_REQUEST_TEXT_LEN,
  isBlankEnrollmentRequest,
  parseEnrollmentRequest,
  type EnrollmentRequestInfo,
} from './enrollmentRequest.ts'

/**
 * Parses the request text in the browser. The result counts only while it describes
 * the text now in the box: a stale parse is never reported.
 */
export function useParsedEnrollmentRequest(
  text: string,
  /** Called once with each request that parsed, for example to fill in the account name. */
  onParsed?: (info: EnrollmentRequestInfo) => void,
): {
  request: EnrollmentRequestInfo | null
  error: string | null
} {
  const [parsed, setParsed] = useState<{
    text: string
    info: EnrollmentRequestInfo | null
    error: string | null
  } | null>(null)

  const onParsedRef = useRef(onParsed)
  useEffect(() => {
    onParsedRef.current = onParsed
  })

  useEffect(() => {
    if (isBlankEnrollmentRequest(text)) return
    let cancelled = false
    parseEnrollmentRequest(text).then(
      (info) => {
        if (cancelled) return
        setParsed({ text, info, error: null })
        onParsedRef.current?.(info)
      },
      (cause: unknown) => {
        if (cancelled) return
        setParsed({
          text,
          info: null,
          error: cause instanceof Error ? cause.message : 'This is not a valid agent enrollment request.',
        })
      },
    )
    return () => {
      cancelled = true
    }
  }, [text])

  const current = parsed !== null && parsed.text === text ? parsed : null
  return { request: current?.info ?? null, error: current?.error ?? null }
}

export function EnrollmentRequestField({
  value,
  onChange,
  request,
  error,
  action,
  children,
}: {
  value: string
  onChange: (next: string) => void
  request: EnrollmentRequestInfo | null
  error: string | null
  /** What the admin is about to do, for the compare line: "creating the account". */
  action: string
  /** Rendered after the fingerprint summary (for example an account-name mismatch, which should be role="alert"). */
  children?: React.ReactNode
}) {
  const [uploadError, setUploadError] = useState<string | null>(null)
  const textId = useId()
  const fileId = useId()

  async function handleFile(file: File | undefined) {
    setUploadError(null)
    if (!file) return
    if (file.size > MAX_ENROLLMENT_REQUEST_TEXT_LEN) {
      setUploadError(`The file is larger than ${MAX_ENROLLMENT_REQUEST_TEXT_LEN} bytes, so it is not an enrollment request.`)
      return
    }
    try {
      onChange(await file.text())
    } catch {
      setUploadError('The file could not be read.')
    }
  }

  return (
    <div className="wf-form-field">
      <label className="wf-form-label" htmlFor={textId}>
        Agent enrollment request
      </label>
      <textarea
        id={textId}
        placeholder="CFGMS-ENROLL-2.…"
        rows={3}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="wide"
        spellCheck={false}
        data-testid="account-enrollment-request-input"
      />
      <label htmlFor={fileId} data-testid="account-enrollment-request-file-hint">
        Or load the request from a file: plain UTF-8 text, at most {MAX_ENROLLMENT_REQUEST_TEXT_LEN} bytes.
      </label>
      <input
        id={fileId}
        type="file"
        onChange={(e) => {
          void handleFile(e.target.files?.[0])
          e.target.value = ''
        }}
        data-testid="account-enrollment-request-file"
      />
      {uploadError && (
        <span className="wf-form-error" role="alert" data-testid="account-enrollment-request-upload-error">
          {uploadError}
        </span>
      )}
      {error && (
        <span className="wf-form-error" role="alert" data-testid="account-enrollment-request-error">
          {error}
        </span>
      )}
      {request && (
        <div data-testid="account-enrollment-request-summary">
          <div>
            Key fingerprint:{' '}
            <b className="mono2" data-testid="account-enrollment-request-fingerprint">
              {request.fingerprint}
            </b>
          </div>
          <div>
            Tenant:{' '}
            <b data-testid="account-enrollment-request-tenant">
              {request.rootScope ? 'root scope' : request.tenantId}
            </b>
          </div>
          <div>Compare this fingerprint and tenant with the ones shown on the agent host before {action}.</div>
        </div>
      )}
      {children}
    </div>
  )
}
