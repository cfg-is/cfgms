// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Publishing one script version into the caller's own tenant library
 * (POST /api/v1/scripts/{id}/versions): the form values, the reading of the three
 * files, the request body and the call. No React.
 *
 * The body is built and frozen once, so the facts a person reviews, the bytes the
 * passkey tap is bound to and the bytes sent are the same. The controller owns
 * validation and the hash: no hash and no tenant are sent. The checks here find a
 * missing value or a wrong file before anything is sent.
 */
import { apiFetch, followsLostReplay } from '../api/client.ts'
import { parseApiError } from '../workflow/workflowErrors.ts'
import type { ScriptMetadata } from './useScripts.ts'

// The fixed texts. 'cfg script publish' uses the same words
// (cmd/cfg/cmd/script_publish.go), so a change here is a change there.
export const PUBLISH_LIBRARY_TEXT = 'This version goes into the script library of your own tenant.'
export const PUBLISH_PERMISSIONS_TEXT =
  'This version gets the script basic set only. API permissions are set per version and are not copied from an earlier version.'
export const PUBLISH_UNSIGNED_TEXT = 'This version has no signature. A steward that is not locked refuses to run it.'
export const PUBLISH_SIGNED_TEXT =
  'The controller checks the signature against the key you gave. It does not check that your stewards trust that key.'

export const PUBLISH_CANCELLED_TEXT =
  'The passkey confirmation was cancelled or failed. Nothing was published by this attempt.'
export const PUBLISH_NO_ANSWER_TEXT =
  'No clear answer arrived, so whether the version was published is unknown. Publish the same version again to settle it.'
export const PUBLISH_AGAIN_TEXT = 'Press Publish to publish the same version again.'
export const PUBLISH_EARLIER_ATTEMPT_TEXT =
  'An earlier attempt may have stored the version. Publish the same version again to settle it.'
export const PUBLISH_OTHER_ACCOUNT_TEXT =
  'You are signed in with another account or tenant now. Reload the page and publish again. Nothing was sent.'

export const PUBLISH_SHELLS = ['bash', 'sh', 'zsh', 'powershell', 'pwsh', 'cmd', 'python', 'python3']
export const PUBLISH_PLATFORMS = ['windows', 'linux', 'darwin']
export const PUBLISH_ALGORITHMS = ['rsa-sha256', 'rsa-sha512', 'ecdsa-sha256', 'ecdsa-sha384']
/** The controller's limit on the content of a version; the other two files get the same one. */
export const PUBLISH_MAX_FILE_BYTES = 1 << 20

/* The ids the by-id routes can address. The id is part of the request path. */
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/

/** A prefilled field: what was listed, and the text it was shown as. */
export interface Listed<T> {
  text: string
  value: T
}

/*
 * A field left as it was shown sends what was listed, because the text cannot
 * always be read back (a tag may hold a comma, an allowed value may be empty);
 * an edited one is read from its text.
 */
function keptOr<T>(listed: Listed<T> | undefined, text: string, read: (text: string) => T): T {
  return listed !== undefined && text === listed.text ? listed.value : read(text)
}

export interface ParameterRow {
  key: number
  name: string
  type: string
  required: boolean
  description: string
  defaultText: string
  listedDefault?: Listed<unknown>
  /** One value per line. */
  allowedValues: string
  listedAllowedValues?: Listed<string[]>
  dnaPath: string
}

export interface PublishForm {
  id: string
  version: string
  name: string
  shell: string
  platforms: string[]
  description: string
  author: string
  category: string
  /** Comma-separated. */
  tags: string
  listedTags?: Listed<string[]>
  /** A Go duration such as 10m; '' is the system default. */
  timeout: string
  idempotent: boolean
  parameters: ParameterRow[]
  file: File | null
  signature: File | null
  publicKey: File | null
  algorithm: string
}

export function emptyParameter(key: number): ParameterRow {
  return {
    key,
    name: '',
    type: 'string',
    required: false,
    description: '',
    defaultText: '',
    allowedValues: '',
    dnaPath: '',
  }
}

export function emptyPublishForm(): PublishForm {
  return {
    id: '',
    version: '',
    name: '',
    shell: '',
    platforms: [],
    description: '',
    author: '',
    category: '',
    tags: '',
    timeout: '',
    idempotent: false,
    parameters: [],
    file: null,
    signature: null,
    publicKey: null,
    algorithm: PUBLISH_ALGORITHMS[0]!,
  }
}

const SECOND = 1_000_000_000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE

/** A listed timeout (nanoseconds) as the Go duration the field takes; '' when the version has none. */
export function formatTimeout(ns: number): string {
  if (ns <= 0) return ''
  if (ns % HOUR === 0) return `${ns / HOUR}h`
  if (ns % MINUTE === 0) return `${ns / MINUTE}m`
  if (ns % SECOND === 0) return `${ns / SECOND}s`
  return `${ns}ns`
}

/** The form of a new version of a listed script. The version and the files start empty. */
export function publishFormFromScript(script: ScriptMetadata): PublishForm {
  return {
    ...emptyPublishForm(),
    id: script.id,
    name: script.name,
    description: script.description,
    author: script.author,
    category: script.category,
    tags: script.tags.join(', '),
    listedTags: { text: script.tags.join(', '), value: script.tags },
    platforms: PUBLISH_PLATFORMS.filter((p) => script.platform.includes(p)),
    shell: PUBLISH_SHELLS.includes(script.shell) ? script.shell : '',
    timeout: formatTimeout(script.timeout),
    idempotent: script.idempotent,
    parameters: script.parameters.map((p, key) => {
      const row: ParameterRow = {
        ...emptyParameter(key),
        name: p.name,
        type: p.type,
        required: p.required,
        description: p.description,
        allowedValues: (p.allowed_values ?? []).join('\n'),
        dnaPath: p.dna_path ?? '',
      }
      if (p.allowed_values !== undefined) {
        row.listedAllowedValues = { text: row.allowedValues, value: p.allowed_values }
      }
      if (p.default !== undefined && p.default !== null) {
        const text = typeof p.default === 'string' ? p.default : JSON.stringify(p.default)
        row.defaultText = text
        row.listedDefault = { text, value: p.default }
      }
      return row
    }),
  }
}

export interface PublishParameter {
  name: string
  type: string
  required: boolean
  description?: string
  default?: unknown
  allowed_values?: string[]
  dna_path?: string
}

export interface PublishInput {
  metadata: {
    id: string
    name: string
    description?: string
    version: string
    author?: string
    tags?: string[]
    category?: string
    platform: string[]
    shell: string
    parameters?: PublishParameter[]
    idempotent?: boolean
    timeout?: string
  }
  content: string
  signature?: { algorithm: string; signature: string; public_key: string }
}

/** A file as it was read: its name and the number of bytes. */
export interface ReadFile {
  name: string
  size: number
}

/** One publish ready to send: what is reviewed, and the exact body that is sent. */
export interface Publication {
  input: PublishInput
  body: string
  file: ReadFile
  signatureFile?: ReadFile
  publicKeyFile?: ReadFile
}

export type PreparedPublish = { publication: Publication } | { problems: string[] }

function buildParameter(row: ParameterRow): PublishParameter {
  const p: PublishParameter = { name: row.name, type: row.type, required: row.required }
  if (row.description !== '') p.description = row.description
  // A typed default is sent as a string exactly as typed: a JSON number would
  // reach the script reformatted (1000000 as 1e+06).
  const value = keptOr<unknown>(row.listedDefault, row.defaultText, (text) => (text === '' ? undefined : text))
  if (value !== undefined) p.default = value
  const allowed = keptOr(row.listedAllowedValues, row.allowedValues, (text) =>
    text.split('\n').filter((v) => v.trim() !== ''),
  )
  if (allowed.length > 0) p.allowed_values = allowed
  if (row.dnaPath !== '') p.dna_path = row.dnaPath
  return p
}

function buildMetadata(form: PublishForm): PublishInput['metadata'] {
  const tags = keptOr(form.listedTags, form.tags, (text) =>
    text
      .split(',')
      .map((t) => t.trim())
      .filter((t) => t !== ''),
  )
  return {
    id: form.id,
    name: form.name === '' ? form.id : form.name,
    version: form.version,
    platform: PUBLISH_PLATFORMS.filter((p) => form.platforms.includes(p)),
    shell: form.shell,
    ...(form.description !== '' && { description: form.description }),
    ...(form.author !== '' && { author: form.author }),
    ...(tags.length > 0 && { tags }),
    ...(form.category !== '' && { category: form.category }),
    ...(form.parameters.length > 0 && { parameters: form.parameters.map(buildParameter) }),
    ...(form.idempotent && { idempotent: true }),
    ...(form.timeout !== '' && { timeout: form.timeout }),
  }
}

/** A file refused before anything is sent; the message is shown to the person. */
class FileProblem extends Error {}

async function readFile(what: string, file: File): Promise<Uint8Array> {
  // The size is checked first, so a large file is never read into memory.
  if (file.size > PUBLISH_MAX_FILE_BYTES) {
    throw new FileProblem(`The ${what} is larger than 1 MiB (${PUBLISH_MAX_FILE_BYTES} bytes).`)
  }
  try {
    return new Uint8Array(await file.arrayBuffer())
  } catch {
    throw new FileProblem(`The ${what} could not be read. Pick it again.`)
  }
}

/* The script file as text, byte for byte: a byte order mark stays, and bytes that are not UTF-8 are refused. */
function scriptContent(bytes: Uint8Array): string {
  if (bytes.length === 0) throw new FileProblem('The script file is empty.')
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    throw new FileProblem('The script file is not valid UTF-8. Save it as UTF-8 and pick it again.')
  }
}

/* The DER element of type `tag` at `at`: where its content starts and ends, or null when there is none. */
function derElement(bytes: Uint8Array, at: number, tag: number): { start: number; end: number } | null {
  const first = bytes.at(at + 1)
  if (bytes.at(at) !== tag || first === undefined) return null
  let start = at + 2
  let length = first
  if (first >= 0x80) {
    // Long form: the low bits say how many bytes hold the length.
    const count = first & 0x7f
    if (count === 0 || count > 3 || start + count > bytes.length) return null
    length = bytes.subarray(start, start + count).reduce((n, b) => n * 256 + b, 0)
    start += count
  }
  const end = start + length
  return end <= bytes.length ? { start, end } : null
}

/* The DER SEQUENCE that is the whole of `bytes`, or null. */
function wholeSequence(bytes: Uint8Array) {
  const sequence = derElement(bytes, 0, 0x30)
  return sequence !== null && sequence.end === bytes.length ? sequence : null
}

/*
 * Whether the bytes have the shape the controller's verifier takes for the
 * algorithm: rsa.VerifyPKCS1v15 a block as long as the modulus (1024 to 8192
 * bits here), which is neither text nor one DER structure, and
 * ecdsa.VerifyASN1 one SEQUENCE of two INTEGERs. A private key in DER has
 * neither, so one picked as the signature does not leave the browser.
 */
function hasSignatureShape(bytes: Uint8Array, algorithm: string): boolean {
  if (algorithm.startsWith('rsa-')) {
    const isText = bytes.every((b) => (b >= 0x20 && b < 0x7f) || (b >= 0x09 && b <= 0x0d))
    return bytes.length >= 128 && bytes.length <= 1024 && !isText && wholeSequence(bytes) === null
  }
  const sequence = wholeSequence(bytes)
  if (sequence === null) return false
  const r = derElement(bytes, sequence.start, 0x02)
  if (r === null) return false
  return derElement(bytes, r.end, 0x02)?.end === sequence.end
}

function encodedSignature(bytes: Uint8Array, algorithm: string): string {
  if (bytes.length === 0) throw new FileProblem('The signature file is empty.')
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  // A key picked in the wrong field is never sent. NULs are dropped for the search,
  // so a UTF-16 file is recognised too.
  if (binary.replaceAll('\0', '').includes('-----BEGIN')) {
    throw new FileProblem(
      'The signature file holds PEM text ("-----BEGIN"), so it is not a signature. A private key is not accepted and nothing was sent.',
    )
  }
  if (!hasSignatureShape(bytes, algorithm)) {
    throw new FileProblem(
      `The signature file does not hold an ${algorithm} signature. Check the file and the algorithm. Nothing was sent.`,
    )
  }
  return btoa(binary)
}

/*
 * The first PEM block of the public key file, encoded again as Go's
 * pem.EncodeToMemory writes it, without headers. Nothing else in the file (a
 * private key after the block, for example) leaves the browser.
 */
export function publicKeyBlock(text: string): string | null {
  const begin = /^-----BEGIN ([^\r\n]*?)-----[ \t\r]*$/m.exec(text)
  const label = begin?.[1]
  if (begin === null || (label !== 'PUBLIC KEY' && label !== 'CERTIFICATE')) return null
  const rest = text.slice(begin.index + begin[0].length)
  const end = rest.indexOf(`-----END ${label}-----`)
  if (end < 0) return null
  const base64 = rest
    .slice(0, end)
    .split('\n')
    .filter((line) => !line.includes(':'))
    .join('')
    .replace(/\s/g, '')
  if (base64 === '' || base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) return null
  const lines = btoa(atob(base64)).match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

function encodedPublicKey(bytes: Uint8Array): string {
  const block = publicKeyBlock(new TextDecoder().decode(bytes))
  if (block === null) {
    throw new FileProblem(
      'The first PEM block of the public key file must be a "PUBLIC KEY" or a "CERTIFICATE". A private key is not accepted and nothing was sent.',
    )
  }
  return block
}

/* The problems of the fields themselves, before any file is read. */
function fieldProblems(form: PublishForm): string[] {
  const problems: string[] = []
  if (form.file === null) problems.push('Choose the script file.')
  if (form.id === '') problems.push('Enter the script id.')
  else if (!ID_PATTERN.test(form.id)) {
    problems.push(
      'The script id must start with a letter or a digit and hold only letters, digits, "-" and "_", at most 64 characters.',
    )
  }
  if (form.version === '') problems.push('Enter the version.')
  if (form.shell === '') problems.push('Choose the shell.')
  if (form.platforms.length === 0) problems.push('Choose at least one platform.')
  form.parameters.forEach((p, i) => {
    if (p.name === '') problems.push(`Parameter ${i + 1} needs a name.`)
    if (p.type === '') problems.push(`Parameter ${i + 1} needs a type.`)
  })
  if ((form.signature === null) !== (form.publicKey === null)) {
    problems.push('Give both the signature file and the public key file, or neither.')
  }
  return problems
}

/** Checks the form, reads its files and freezes the body. Nothing is sent. */
export async function preparePublish(form: PublishForm): Promise<PreparedPublish> {
  const problems = fieldProblems(form)
  async function read(
    what: string,
    file: File | null,
    encode: (bytes: Uint8Array) => string,
  ): Promise<{ text: string; read: ReadFile } | null> {
    if (file === null) return null
    try {
      const bytes = await readFile(what, file)
      return { text: encode(bytes), read: { name: file.name, size: bytes.length } }
    } catch (cause: unknown) {
      if (!(cause instanceof FileProblem)) throw cause
      problems.push(cause.message)
      return null
    }
  }
  const content = await read('script file', form.file, scriptContent)
  const signature = await read('signature file', form.signature, (b) => encodedSignature(b, form.algorithm))
  const publicKey = await read('public key file', form.publicKey, encodedPublicKey)
  if (problems.length > 0 || content === null) return { problems }
  const input: PublishInput = { metadata: buildMetadata(form), content: content.text }
  if (signature !== null && publicKey !== null) {
    input.signature = { algorithm: form.algorithm, signature: signature.text, public_key: publicKey.text }
  }
  return {
    publication: {
      input,
      body: JSON.stringify(input),
      file: content.read,
      signatureFile: signature?.read,
      publicKeyFile: publicKey?.read,
    },
  }
}

export interface PublishResult {
  script_id: string
  version: string
  content_hash: string
  approval_hash: string
  created: boolean
}

export type PublishOutcome =
  | { kind: 'published'; result: PublishResult }
  /** unsettled: the library may hold the version now; the same publish again settles it. */
  | { kind: 'failed'; message: string; unsettled: boolean }

/* The controller's answer, or null unless it is a whole answer for the version sent. */
function parseResult(body: unknown, sent: PublishInput['metadata']): PublishResult | null {
  const data = (body as { data?: unknown } | null)?.data
  if (typeof data !== 'object' || data === null) return null
  const r = data as Record<string, unknown>
  if (r.script_id !== sent.id || r.version !== sent.version) return null
  if (typeof r.content_hash !== 'string' || r.content_hash === '') return null
  if (typeof r.approval_hash !== 'string' || r.approval_hash === '') return null
  if (typeof r.created !== 'boolean') return null
  return {
    script_id: sent.id,
    version: sent.version,
    content_hash: r.content_hash,
    approval_hash: r.approval_hash,
    created: r.created,
  }
}

function failed(message: string, unsettled = false): PublishOutcome {
  return { kind: 'failed', message, unsettled }
}

/* This attempt published nothing; whether an earlier one of the same body did can still be open. */
function refused(message: string, earlierUnsettled: boolean): PublishOutcome {
  if (!earlierUnsettled) return failed(message)
  return failed(`${endSentence(message)} ${PUBLISH_EARLIER_ATTEMPT_TEXT}`, true)
}

function endSentence(text: string): string {
  return /[.!?]$/.test(text) ? text : `${text}.`
}

/**
 * Sends the frozen body; apiFetch and the step-up modal take the passkey tap.
 * earlierUnsettled: the last attempt with this body ended unsettled.
 */
export async function sendPublish(publication: Publication, earlierUnsettled = false): Promise<PublishOutcome> {
  const { input, body } = publication
  let response: Response
  try {
    response = await apiFetch(`/api/v1/scripts/${encodeURIComponent(input.metadata.id)}/versions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    })
  } catch {
    return failed(PUBLISH_NO_ANSWER_TEXT, true)
  }
  if (response.status === 401) return refused(PUBLISH_CANCELLED_TEXT, earlierUnsettled)
  const answer: unknown = await response.json().catch(() => null)
  if (response.ok) {
    const result = parseResult(answer, input.metadata)
    return result === null ? failed(PUBLISH_NO_ANSWER_TEXT, true) : { kind: 'published', result }
  }
  const error = parseApiError(response.status, answer)
  if (error.code === 'PUBLISH_INCOMPLETE' || error.code === 'PUBLISH_OUTCOME_UNKNOWN') {
    const said = error.message === '' ? error.code : error.message
    return failed(`${endSentence(said)} ${PUBLISH_AGAIN_TEXT}`, true)
  }
  if (response.status >= 500 && error.code === '') return failed(PUBLISH_NO_ANSWER_TEXT, true)
  const said = error.message === '' ? `Publish failed — ${response.status}` : error.message
  // The library that answered holds another version than this body, so no attempt with this body stored it there.
  if (error.code === 'VERSION_EXISTS') return failed(said)
  return refused(said, earlierUnsettled || followsLostReplay(response))
}

/*
 * Text a person confirms, with control, format and separator characters and those
 * Unicode lets a font leave out (Default_Ignorable_Code_Point) written as \uXXXX.
 */
export function visible(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, (ch) =>
    Array.from({ length: ch.length }, (_, i) => `\\u${ch.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''),
  )
}

/** A value quoted as JSON, so where it starts and ends and what it holds can be seen. */
export function quoted(value: unknown): string {
  return visible(JSON.stringify(value))
}
