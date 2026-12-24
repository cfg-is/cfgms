// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Operator-signed steward actions (Story #4629).
 *
 * Every process/service action is signed by the operator's passkey over a
 * canonical envelope. The browser never builds that content: `prepare` returns
 * it, `operator-payload/sign/begin` freezes it into an envelope (nonce, expiry,
 * targets) and issues the assertion challenge, and `sign/finish` verifies the
 * assertion and returns the raw proof. The proof and the begin envelope's
 * nonce / expires_at / targets are sent back unchanged with the action request.
 *
 * A run now of a library script (Epic #6900) takes the same ceremony through
 * signLibraryRun: sign/begin is given the script, version and parameter values, the
 * server builds the content, and the proof goes back as the run's run_signature.
 */
import { apiFetch, unwrapEnvelope } from '../api/client.ts'

export type ActionTargetKind = 'service' | 'process'

/** What the operator chose: the single source of the confirm text and the request. */
export interface ActionSpec {
  targetKind: ActionTargetKind
  /** Service name, or decimal PID for a process. */
  targetName: string
  action: 'start' | 'stop' | 'restart' | 'end' | 'suspend' | 'resume'
  /** Process image name the operator saw; required for process actions. */
  image?: string
}

export function verbFor(spec: ActionSpec): string {
  return `${spec.targetKind}.${spec.action}`
}

export interface SignedProof {
  nonce: string
  expires_at: string
  targets: string[]
  webauthn: {
    authenticator_data: string
    client_data_json: string
    signature: string
    credential_id: string
  }
}

/** An HTTP failure from prepare / sign / action; status 403 renders as denied. */
export class ControlHttpError extends Error {
  status: number
  code?: string
  /** The controller's sentence about the refusal, when it sent one (untrusted text). */
  detail?: string
  constructor(status: number, code?: string, detail?: string) {
    super(`request failed (${status})`)
    this.status = status
    this.code = code
    this.detail = detail
  }
}

/** The operator dismissed the passkey prompt. Nothing was sent. */
export class SignCancelledError extends Error {
  constructor() {
    super('passkey prompt cancelled')
  }
}

/** The account has no registered passkey, so nothing can be signed. */
export class NoPasskeyError extends Error {
  constructor() {
    super('no passkey registered')
  }
}

/** The prepared content disagrees with the action the operator confirmed. */
export class ContentMismatchError extends Error {
  constructor() {
    super('prepared content does not match the confirmed action')
  }
}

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

interface AssertionOptions {
  publicKey: {
    challenge: string
    timeout?: number
    rpId?: string
    allowCredentials?: Array<{ type: 'public-key'; id: string; transports?: string[] }>
    userVerification?: UserVerificationRequirement
  }
}

interface BeginResponse {
  assertion: AssertionOptions
  envelope: { nonce: string; expires_at: string; targets: string[]; content?: string; shell?: string }
}

interface FinishResponse {
  authenticator_data: string
  client_data_json: string
  signature: string
  credential_id: string
}

export async function postJson<T>(path: string, body: unknown): Promise<T> {
  const resp = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!resp.ok) {
    let code: string | undefined
    let detail: string | undefined
    try {
      const err = (await resp.json()) as {
        error?: string | { code?: string; message?: string }
        code?: string
      }
      const nested = typeof err.error === 'object' ? err.error : undefined
      code = nested?.code ?? err.code
      detail = typeof err.error === 'string' ? err.error : nested?.message
    } catch {
      // body is not JSON; the status alone is enough
    }
    throw new ControlHttpError(resp.status, code, detail)
  }
  return unwrapEnvelope<T>(await resp.json())
}

/** Decodes prepare's content and confirms it is exactly the action the operator confirmed. */
function assertContentMatches(content: string, spec: ActionSpec): void {
  let parsed: { verb?: string; target_kind?: string; target_name?: string; parameters?: Record<string, string> }
  try {
    parsed = JSON.parse(atob(content))
  } catch {
    throw new ContentMismatchError()
  }
  const image = parsed.parameters?.image
  if (
    parsed.verb !== verbFor(spec) ||
    parsed.target_kind !== spec.targetKind ||
    parsed.target_name !== spec.targetName ||
    (spec.targetKind === 'process' && image !== spec.image)
  ) {
    throw new ContentMismatchError()
  }
}

/**
 * Runs prepare, then the passkey ceremony, and returns the proof to attach to the
 * action request. Throws SignCancelledError if the passkey prompt is dismissed,
 * NoPasskeyError when the account has no passkey, ControlHttpError otherwise.
 */
export async function signAction(stewardId: string, spec: ActionSpec): Promise<SignedProof> {
  const prepared = await postJson<{ content: string; shell: string }>(
    `/api/v1/stewards/${encodeURIComponent(stewardId)}/actions/prepare`,
    {
      target_kind: spec.targetKind,
      target_name: spec.targetName,
      action: spec.action,
      ...(spec.image !== undefined ? { image: spec.image } : {}),
    },
  )
  assertContentMatches(prepared.content, spec)
  return signPrepared(stewardId, prepared.content, prepared.shell)
}

/**
 * Runs the passkey ceremony (sign/begin, credentials.get, sign/finish) over content
 * that prepare already returned and the caller has verified. Throws
 * SignCancelledError, NoPasskeyError or ControlHttpError like signAction.
 */
export async function signPrepared(
  stewardId: string,
  content: string,
  shell: string,
): Promise<SignedProof> {
  return runCeremony(SIGN_BEGIN, { selector: `id:${stewardId}`, content, shell }, (envelope) => {
    // The envelope is frozen by the controller: refuse to prompt if it names anything
    // other than the steward the operator confirmed.
    if (envelope.targets.length !== 1 || envelope.targets[0] !== stewardId) {
      throw new ContentMismatchError()
    }
  })
}

/** Called between sign/begin and the passkey prompt with the targets the controller froze. */
export type ConfirmEnvelope = (envelope: { targets: string[] }) => boolean | Promise<boolean>

/**
 * Signs operator content (base64) for a fleet selector, for any number of targets.
 * The controller resolves the selector into the frozen target list; `confirm` runs
 * after sign/begin and before the passkey prompt so the operator can see the resolved
 * target count and content they are about to sign. Declining throws
 * SignCancelledError and nothing is signed. Also throws NoPasskeyError and
 * ControlHttpError like signAction.
 */
export async function signContent(
  selector: string,
  content: string,
  shell: string,
  confirm: ConfirmEnvelope,
): Promise<SignedProof> {
  return runCeremony(SIGN_BEGIN, { selector, content, shell }, async (envelope) => {
    if (envelope.targets.length === 0) throw new ContentMismatchError()
    if (!(await confirm({ targets: envelope.targets }))) throw new SignCancelledError()
  })
}

/** The shell of the envelope a person signs for a run of a library script. */
const LIBRARY_RUN_SHELL = 'library-script-run'

/** The run now of a library script version the person asked for. */
export interface LibraryRunSpec {
  scriptId: string
  version: string
  /** The parameter values the person entered, by name. */
  parameters: Record<string, string>
  /** The names of the parameters the script version declares. */
  declaredParameters: string[]
}

/** What the person is about to sign, as the server built it. */
export interface LibraryRunEnvelope {
  targets: string[]
  /** Every signed value: what the person entered plus the script's static defaults. */
  parameters: Record<string, string>
  /** Parameters the controller fills per device; their values are not signed. */
  controllerParameters: string[]
}

/**
 * Decodes the content the server built and confirms it is the run the person asked
 * for: the script, every entered value unchanged, and no other name than ones the
 * script declares (as a signed default or a controller-filled parameter).
 */
function readLibraryRunContent(
  content: string | undefined,
  run: LibraryRunSpec,
): Omit<LibraryRunEnvelope, 'targets'> {
  let parsed: { script_id?: unknown; parameters?: unknown; controller_parameters?: unknown } | null
  try {
    const bytes = Uint8Array.from(atob(content ?? ''), (c) => c.charCodeAt(0))
    parsed = JSON.parse(new TextDecoder().decode(bytes))
  } catch {
    throw new ContentMismatchError()
  }
  const signed = parsed?.parameters
  const controller = parsed?.controller_parameters ?? []
  if (parsed?.script_id !== run.scriptId || typeof signed !== 'object' || signed === null || !Array.isArray(controller)) {
    throw new ContentMismatchError()
  }
  const values = signed as Record<string, unknown>
  const declared = new Set(run.declaredParameters)
  const entered = new Map(Object.entries(run.parameters))
  const signedValues = new Map(Object.entries(values))
  for (const [name, value] of entered) {
    if (signedValues.get(name) !== value) throw new ContentMismatchError()
  }
  for (const [name, value] of signedValues) {
    if (typeof value !== 'string' || (!entered.has(name) && !declared.has(name))) throw new ContentMismatchError()
  }
  for (const name of controller) {
    if (typeof name !== 'string' || entered.has(name) || !declared.has(name)) throw new ContentMismatchError()
  }
  return { parameters: values as Record<string, string>, controllerParameters: controller as string[] }
}

/**
 * Signs one run now of a library script with one passkey tap. sign/begin (with the
 * execute request's own query, `?origin=`) builds the content and resolves the
 * targets; `confirm` runs before the passkey prompt. The returned proof is the run's
 * run_signature. Declining throws SignCancelledError; a content that is not the run
 * asked for throws ContentMismatchError before any prompt. Also throws
 * NoPasskeyError and ControlHttpError like signAction.
 */
export async function signLibraryRun(
  selector: string,
  run: LibraryRunSpec,
  query: string,
  confirm: (envelope: LibraryRunEnvelope) => boolean | Promise<boolean>,
): Promise<SignedProof> {
  const body = {
    selector,
    library_run: { script_id: run.scriptId, version: run.version, parameters: run.parameters },
  }
  return runCeremony(`${SIGN_BEGIN}${query}`, body, async (envelope) => {
    if (envelope.targets.length === 0 || envelope.shell !== LIBRARY_RUN_SHELL) throw new ContentMismatchError()
    const signed = readLibraryRunContent(envelope.content, run)
    if (!(await confirm({ targets: envelope.targets, ...signed }))) throw new SignCancelledError()
  })
}

const SIGN_BEGIN = '/api/v1/operator-payload/sign/begin'

async function runCeremony(
  beginPath: string,
  beginBody: Record<string, unknown>,
  checkEnvelope: (envelope: BeginResponse['envelope']) => void | Promise<void>,
): Promise<SignedProof> {
  let begin: BeginResponse
  try {
    begin = await postJson<BeginResponse>(beginPath, beginBody)
  } catch (e) {
    if (e instanceof ControlHttpError && e.code === 'NO_CREDENTIALS') throw new NoPasskeyError()
    throw e
  }

  await checkEnvelope(begin.envelope)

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

  const finish = await postJson<FinishResponse>('/api/v1/operator-payload/sign/finish', {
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

  return {
    nonce: begin.envelope.nonce,
    expires_at: begin.envelope.expires_at,
    targets: begin.envelope.targets,
    webauthn: {
      authenticator_data: finish.authenticator_data,
      client_data_json: finish.client_data_json,
      signature: finish.signature,
      credential_id: finish.credential_id,
    },
  }
}
