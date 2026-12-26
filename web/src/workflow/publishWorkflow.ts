// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Publish one stored workflow version with a passkey tap (Issue #5857, ADR-036 §4).
 *
 * publish/begin loads the stored version and issues the assertion challenge;
 * navigator.credentials.get signs it; publish/finish verifies the assertion and
 * stores the publication on that exact version. The browser never builds or sees
 * the signed content, and the controller holds no signing key. A cancelled prompt
 * sends nothing: the ceremony throws SignCancelledError before publish/finish.
 *
 * The publication signs the version and content hash of every workflow the version
 * calls (workflow_bindings), and for a called version that calls workflows the hash of
 * its own workflow bindings (bindings_hash). Begin's answer lists them; when there are any, the
 * caller's confirmCalls shows them to the publisher and the passkey prompt opens only
 * after the publisher continues. Finish reports the bindings it stored, which must
 * equal the ones begin listed, bindings_hash included.
 *
 * Begin's answer also names the published workflows this publish stops until each is
 * published again (stopped_callers), or says it could not check
 * (stopped_callers_unavailable). Either is shown by the same confirmCalls before the
 * prompt. It does not refuse the publish.
 */
import {
  ContentMismatchError,
  ControlHttpError,
  NoPasskeyError,
  SignCancelledError,
  postJson,
} from '../fleet/signAction.ts'

/** One workflow a published version calls, bound to the exact version it signed. */
export interface WorkflowBindingInfo {
  name: string
  version: string
  content_hash: string
  /** Hash of the called version's own workflow bindings; absent when it calls none. */
  bindings_hash?: string
}

/** What the UI shows once a version carries a publication. */
export interface PublicationInfo {
  signer_account_id: string
  signed_at: string
  content_hash: string
  /** The called workflow versions the publication binds; [] when it calls none. */
  workflow_bindings: WorkflowBindingInfo[]
}

/** One published workflow version the publish stops until it is published again. */
export interface StoppedCaller {
  name: string
  version: string
  enabled_trigger: boolean
}

/** What the publish stops, in the order to publish again; unavailable: not fully checked. */
export interface StoppedCallers {
  callers: StoppedCaller[]
  unavailable: boolean
}

/**
 * Shows the publisher the called workflow versions the signature also approves and the
 * published workflows the publish stops, before the passkey prompt. Resolves true to
 * continue to the prompt, false to stop.
 */
export type ConfirmCalls = (calls: WorkflowBindingInfo[], stopped: StoppedCallers) => Promise<boolean>

interface BeginResponse {
  assertion: {
    publicKey: {
      challenge: string
      timeout?: number
      rpId?: string
      allowCredentials?: Array<{ type: 'public-key'; id: string; transports?: string[] }>
      userVerification?: UserVerificationRequirement
    }
  }
  name: string
  version: string
  content_hash: string
  workflow_bindings?: unknown
  stopped_callers?: unknown
  stopped_callers_unavailable?: unknown
}

// duplication:justified web/src/fleet/signAction.ts -- signAction.ts keeps its base64url
// helpers module-private and is outside this story's scope; these mirror b64uToBytes and
// bytesToB64u there.
function b64uToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const padded = b64u + '='.repeat((4 - (b64u.length % 4)) % 4)
  const base64 = padded.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
}

function bytesToB64u(buf: ArrayBuffer | ArrayBufferLike): string {
  const bytes = new Uint8Array(buf)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : ''
}

/**
 * Reads a workflow_bindings array: each entry that names a workflow and a version,
 * in the order given. Anything else reads as no bindings.
 */
export function workflowBindingsFrom(value: unknown): WorkflowBindingInfo[] {
  if (!Array.isArray(value)) return []
  const out: WorkflowBindingInfo[] = []
  for (const v of value) {
    if (typeof v !== 'object' || v === null) continue
    const r = v as Record<string, unknown>
    const name = str(r.name)
    const version = str(r.version)
    if (name === '' || version === '') continue
    const binding: WorkflowBindingInfo = { name, version, content_hash: str(r.content_hash) }
    const bindingsHash = str(r.bindings_hash)
    if (bindingsHash !== '') binding.bindings_hash = bindingsHash
    out.push(binding)
  }
  return out
}

/* Reads begin's stopped callers; a controller that sends neither field stops none. */
function stoppedCallersFrom(begin: BeginResponse): StoppedCallers {
  const list: unknown[] = Array.isArray(begin.stopped_callers) ? begin.stopped_callers : []
  const callers = list.flatMap((v) => {
    const r = (typeof v === 'object' && v !== null ? v : {}) as Record<string, unknown>
    const name = str(r.name)
    const version = str(r.version)
    return name === '' || version === '' ? [] : [{ name, version, enabled_trigger: r.enabled_trigger === true }]
  })
  return { callers, unavailable: begin.stopped_callers_unavailable === true }
}

/* Whether the publisher is to see something before the passkey prompt. */
function needsConfirm(calls: WorkflowBindingInfo[], stopped: StoppedCallers): boolean {
  return calls.length > 0 || stopped.callers.length > 0 || stopped.unavailable
}

function bindingKey(b: WorkflowBindingInfo): string {
  return JSON.stringify([b.name, b.version, b.content_hash, b.bindings_hash ?? ''])
}

function sameBindings(a: WorkflowBindingInfo[], b: WorkflowBindingInfo[]): boolean {
  return JSON.stringify(a.map(bindingKey)) === JSON.stringify(b.map(bindingKey))
}

/**
 * Reads the stored publication summary from a workflow's verbatim JSON. Only the
 * signer, time, hash and the called workflow versions are kept; the assertion
 * material is never surfaced. Returns null when the version has no (complete)
 * publication.
 */
export function publicationFrom(value: unknown): PublicationInfo | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const signer = str(r.signer_account_id)
  const signedAt = str(r.signed_at)
  if (signer === '' || signedAt === '') return null
  return {
    signer_account_id: signer,
    signed_at: signedAt,
    content_hash: str(r.content_hash),
    workflow_bindings: workflowBindingsFrom(r.workflow_bindings),
  }
}

/**
 * Runs publish/begin, the passkey prompt and publish/finish for one stored version.
 * Throws SignCancelledError if the prompt is dismissed (nothing is finished),
 * NoPasskeyError when the account has no passkey, ContentMismatchError when the
 * controller's answers do not name the version the operator asked to publish (or,
 * with expectedContentHash, begin reports other content; nothing is prompted), or
 * finish reports other called workflow versions than begin named, and
 * ControlHttpError for any refused request.
 *
 * When begin lists called workflow versions or stopped callers, or says it could not
 * check the latter, confirmCalls is awaited before the prompt; a false answer, or no
 * confirmCalls, throws SignCancelledError and nothing is prompted or finished.
 */
export async function publishWorkflow(
  name: string,
  version: string,
  expectedContentHash?: string,
  confirmCalls?: ConfirmCalls,
): Promise<PublicationInfo> {
  const base = `/api/v1/workflows/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/publish`

  let begin: BeginResponse
  try {
    begin = await postJson<BeginResponse>(`${base}/begin`, {})
  } catch (e) {
    if (e instanceof ControlHttpError && e.code === 'NO_CREDENTIALS') throw new NoPasskeyError()
    throw e
  }
  // Refuse to prompt for anything other than the version the operator asked to publish.
  if (begin.name !== name || begin.version !== version) throw new ContentMismatchError()
  // When the caller read the content it means to publish, refuse to prompt for other content.
  if (expectedContentHash !== undefined && begin.content_hash !== expectedContentHash) {
    throw new ContentMismatchError()
  }

  // The signature also approves each called workflow version begin lists, and the
  // publish stops each caller it names: the publisher sees them before the prompt opens.
  const calls = workflowBindingsFrom(begin.workflow_bindings)
  const stopped = stoppedCallersFrom(begin)
  if (needsConfirm(calls, stopped) && (confirmCalls === undefined || !(await confirmCalls(calls, stopped)))) {
    throw new SignCancelledError()
  }

  const pk = begin.assertion.publicKey
  let cred: Credential | null
  try {
    cred = await navigator.credentials.get({
      publicKey: {
        challenge: b64uToBytes(pk.challenge),
        timeout: pk.timeout,
        rpId: pk.rpId,
        userVerification: pk.userVerification,
        allowCredentials: pk.allowCredentials?.map((c) => ({
          type: 'public-key' as const,
          id: b64uToBytes(c.id),
          transports: c.transports as AuthenticatorTransport[] | undefined,
        })),
      },
    })
  } catch {
    throw new SignCancelledError()
  }
  if (cred === null || cred.type !== 'public-key') throw new SignCancelledError()
  const pkc = cred as PublicKeyCredential
  const resp = pkc.response as AuthenticatorAssertionResponse

  const finish = await postJson<Record<string, unknown>>(`${base}/finish`, {
    id: pkc.id,
    rawId: bytesToB64u(pkc.rawId),
    response: {
      authenticatorData: bytesToB64u(resp.authenticatorData),
      clientDataJSON: bytesToB64u(resp.clientDataJSON),
      signature: bytesToB64u(resp.signature),
      userHandle: resp.userHandle !== null ? bytesToB64u(resp.userHandle) : null,
    },
    type: 'public-key',
    clientExtensionResults: {},
  })
  const info = publicationFrom(finish)
  if (info === null || str(finish.name) !== name || str(finish.version) !== version) {
    throw new ContentMismatchError()
  }
  // The assertion signed the called workflow versions begin named.
  if (!sameBindings(info.workflow_bindings, calls)) {
    throw new ContentMismatchError()
  }
  return info
}
