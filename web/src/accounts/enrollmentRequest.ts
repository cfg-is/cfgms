// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Agent enrollment request parsing (ADR-021 Amendment 14).
 *
 * `cfg authenticator request` on an agent host prints a text request,
 * `CFGMS-ENROLL-2.<payload>.<signature>`. The payload is the base64url (no
 * padding) JSON {rp_id, account, tenant_id | root_scope, credential_id, public_key}
 * and the signature is an ECDSA P-256 signature (ASN.1 DER) by that key over
 * `CFGMS-ENROLL-2.<payload>`. The request names the intended tenant: exactly one of
 * a non-empty tenant_id or root_scope true. A version 1 request (`CFGMS-ENROLL-1.`)
 * names no tenant and is refused with its own message.
 * This mirrors ParseEnrollmentRequest in pkg/softauthn/enrollment_request.go. The
 * browser parses the request only to show the administrator the key fingerprint
 * and the account name; the controller verifies the request again and stays the
 * authority.
 *
 * Parity with the Go parser: every request this parser accepts, Go accepts, and
 * every request Go's NewEnrollmentRequest produces, this parser accepts. Where
 * matching Go exactly would mean reproducing a decoder quirk, this parser accepts
 * a strict subset instead, so the browser never shows a fingerprint for a request
 * the controller will refuse. The subset points are:
 *
 *   - JSON field names must be exactly rp_id, account, credential_id and
 *     public_key, plus tenant_id or root_scope (never both, never neither). The
 *     optional ones must be omitted, not empty: tenant_id is a non-empty string and
 *     root_scope is true. Go's encoding/json also matches them case-insensitively (with
 *     its own case folding), even with DisallowUnknownFields.
 *   - Nothing but JSON whitespace may follow the JSON object. Go's Decoder.More
 *     reports false when the next byte is '}' or ']', so Go accepts trailing data
 *     that starts with one of those.
 *   - The payload must be valid UTF-8 (Go replaces invalid bytes with U+FFFD) and
 *     a JSON field must not repeat with null as its last value (Go keeps the
 *     earlier value for a null).
 *   - credential_id and public_key must be pure base64url. Go's decoder also skips
 *     '\r' and '\n' inside them.
 *   - The public key must be the DER that Go's x509.MarshalPKIXPublicKey writes
 *     for an uncompressed P-256 point. Go's x509.ParsePKIXPublicKey also allows
 *     extra elements at the end of its SEQUENCEs. (WebCrypto would accept a
 *     compressed point, which Go refuses, so the exact form is checked here.)
 *
 * The text is untrusted input. No error message echoes it.
 */

export const ENROLLMENT_REQUEST_PREFIX = 'CFGMS-ENROLL-2.'

/** The prefix of the older format, which names no tenant. */
export const ENROLLMENT_REQUEST_PREFIX_V1 = 'CFGMS-ENROLL-1.'

/** MaxEnrollmentRequestLen in pkg/softauthn/enrollment_request.go, in UTF-8 bytes. */
export const MAX_ENROLLMENT_REQUEST_LEN = 4096

/**
 * The bound on the text before whitespace is removed, in UTF-8 bytes: Go refuses a
 * text longer than 2*MaxEnrollmentRequestLen before it strips whitespace.
 */
export const MAX_ENROLLMENT_REQUEST_TEXT_LEN = 2 * MAX_ENROLLMENT_REQUEST_LEN

/** MaxEnrollmentAccountLen in pkg/softauthn/enrollment_request.go. */
const MAX_ACCOUNT_LEN = 64

/** MaxEnrollmentTenantLen in pkg/softauthn/enrollment_request.go. */
const MAX_TENANT_LEN = 128

/** maxCredentialIDLen in pkg/softauthn/authenticator.go. */
const MAX_CREDENTIAL_ID_LEN = 1023

/** P-256 scalar size in bytes. */
const P256_SCALAR_LEN = 32

/**
 * The DER Go's x509.MarshalPKIXPublicKey writes before the 64 coordinate bytes of
 * an uncompressed P-256 point: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 },
 * BIT STRING (0 unused bits) { 0x04 ... } }.
 */
const P256_SPKI_HEADER = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
  0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
])
const P256_SPKI_LEN = P256_SPKI_HEADER.length + 2 * P256_SCALAR_LEN

const REQUIRED_FIELDS = ['account', 'credential_id', 'public_key', 'rp_id'] as const
const SCOPE_FIELDS = ['root_scope', 'tenant_id'] as const

export interface EnrollmentRequestInfo {
  account: string
  /** The tenant the request names; undefined for a root-scope request. */
  tenantId: string | undefined
  /** True when the request names root scope instead of a tenant. */
  rootScope: boolean
  /** Four groups of four base32 characters, e.g. ABCD-EFGH-IJKL-MNOP. */
  fingerprint: string
}

export class EnrollmentRequestError extends Error {
  constructor(message = 'This is not a valid agent enrollment request.') {
    super(message)
    this.name = 'EnrollmentRequestError'
  }
}

/** A request in the older format: valid in its day, but it names no tenant. */
export class EnrollmentRequestVersionError extends EnrollmentRequestError {
  constructor() {
    super(
      'This request was made by an older cfg and names no tenant. Make a new request with a current cfg on the agent host.',
    )
    this.name = 'EnrollmentRequestVersionError'
  }
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function fail(): never {
  throw new EnrollmentRequestError()
}

/**
 * Reports whether the code point is white space by Go's unicode.IsSpace: the
 * Latin-1 set '\t', '\n', '\v', '\f', '\r', ' ', U+0085, U+00A0 and the Unicode
 * White_Space property above Latin-1. JavaScript's \s differs: it includes U+FEFF
 * and lacks U+0085.
 */
function isGoSpace(cp: number): boolean {
  if (cp <= 0xff) {
    return (cp >= 0x09 && cp <= 0x0d) || cp === 0x20 || cp === 0x85 || cp === 0xa0
  }
  return (
    cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) ||
    cp === 0x2028 ||
    cp === 0x2029 ||
    cp === 0x202f ||
    cp === 0x205f ||
    cp === 0x3000
  )
}

/** Removes every character Go's unicode.IsSpace reports as white space. */
export function stripEnrollmentWhitespace(text: string): string {
  let out = ''
  for (const ch of text) {
    if (!isGoSpace(ch.codePointAt(0) ?? 0)) out += ch
  }
  return out
}

/**
 * Reports whether the text holds no request at all: nothing but white space as the
 * controller counts it.
 */
export function isBlankEnrollmentRequest(text: string): boolean {
  return stripEnrollmentWhitespace(text) === ''
}

/** The length Go's len reports for the string: its UTF-8 bytes. */
export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length
}

/** Decodes unpadded base64url as Go's base64.RawURLEncoding does; '=' is refused. */
function b64urlDecode(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) fail()
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)
  let bin: string
  try {
    bin = atob(padded)
  } catch {
    return fail()
  }
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0))
}

function base32NoPad(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const b of bytes) {
    value = (value << 8) | b
    bits += 8
    while (bits >= 5) {
      out += BASE32.charAt((value >>> (bits - 5)) & 31)
      bits -= 5
    }
  }
  if (bits > 0) out += BASE32.charAt((value << (5 - bits)) & 31)
  return out
}

/** First 80 bits of SHA-256 over the PKIX DER key, base32, four groups of four. */
export async function keyFingerprint(pkixDer: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', pkixDer as BufferSource))
  const s = base32NoPad(digest.slice(0, 10))
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`
}

/**
 * Reads one DER element with the given single-byte tag at pos, by the rules of Go's
 * cryptobyte readASN1: low tag numbers only, definite length, a long-form length
 * of 1..4 bytes only when the length is 128 or more and without leading zero bytes.
 * Returns the content bounds.
 */
function readDerElement(der: Uint8Array, pos: number, tag: number): { start: number; end: number } {
  const [tagByte, lenByte] = der.subarray(pos, pos + 2)
  if (tagByte === undefined || lenByte === undefined || tagByte !== tag) fail()
  let start = pos + 2
  let length: number
  if ((lenByte & 0x80) === 0) {
    length = lenByte
  } else {
    const lenLen = lenByte & 0x7f
    if (lenLen === 0 || lenLen > 4 || start + lenLen > der.length) fail()
    const lenBytes = der.subarray(start, start + lenLen)
    if (lenBytes.at(0) === 0) fail() // leading zero byte: one byte too long
    length = lenBytes.reduce((acc, b) => acc * 256 + b, 0)
    if (length < 0x80) fail() // should have used the short form
    start += lenLen
  }
  const end = start + length
  if (end > der.length) fail()
  return { start, end }
}

/**
 * Reads a non-negative DER INTEGER as Go's cryptobyte ReadASN1Integer into []byte
 * does: at least one byte, minimally encoded, high bit of the first byte clear.
 * Returns the magnitude without the 0x00 sign byte.
 */
function readDerUnsignedInteger(der: Uint8Array, start: number, end: number): Uint8Array {
  const int = der.slice(start, end)
  const [b0, b1] = int
  if (b0 === undefined) fail() // an INTEGER has at least one byte
  if (b1 !== undefined && ((b0 === 0x00 && (b1 & 0x80) === 0) || (b0 === 0xff && (b1 & 0x80) !== 0))) fail() // not minimal
  if ((b0 & 0x80) !== 0) fail() // negative
  return b1 !== undefined && b0 === 0 ? int.subarray(1) : int
}

/**
 * Converts an ASN.1 DER ECDSA signature to the raw r||s form WebCrypto verifies. It
 * accepts what Go's ecdsa.VerifyASN1 parses (cryptobyte, strict DER) and refuses
 * the rest: a non-minimal or long-form-when-short length, an indefinite length, a
 * non-minimal or negative INTEGER, and any byte after the SEQUENCE or inside it
 * after s. An integer longer than the scalar is refused; Go refuses it as out of
 * range.
 */
export function derSignatureToRaw(der: Uint8Array, size = P256_SCALAR_LEN): Uint8Array {
  const seq = readDerElement(der, 0, 0x30)
  if (seq.end !== der.length) fail()
  const raw = new Uint8Array(size * 2)
  let pos = seq.start
  for (let part = 0; part < 2; part++) {
    const el = readDerElement(der, pos, 0x02)
    if (el.end > seq.end) fail()
    const int = readDerUnsignedInteger(der, el.start, el.end)
    if (int.length > size) fail()
    raw.set(int, part * size + (size - int.length))
    pos = el.end
  }
  if (pos !== seq.end) fail()
  return raw
}

/** Reports whether der is the PKIX form Go writes for an uncompressed P-256 key. */
function isP256Spki(der: Uint8Array): boolean {
  if (der.length !== P256_SPKI_LEN) return false
  return P256_SPKI_HEADER.every((b, i) => der.at(i) === b)
}

/** enrollmentAccountOK and the tenant rule: 1..max bytes, each printable ASCII other than space. */
function printableTokenOk(account: string, max: number): boolean {
  if (account.length < 1 || account.length > max) return false
  for (let i = 0; i < account.length; i++) {
    const c = account.charCodeAt(i)
    if (c <= 0x20 || c > 0x7e) return false
  }
  return true
}

/**
 * Decodes the payload JSON: the four required string fields and exactly one of
 * tenant_id (a string) or root_scope (true), nothing after.
 */
function decodePayload(bytes: Uint8Array): {
  rpId: string
  account: string
  tenantId: string | undefined
  rootScope: boolean
  credentialId: string
  publicKey: string
} {
  let payload: unknown
  try {
    // ignoreBOM keeps a leading U+FEFF in the text so JSON.parse refuses it, as Go
    // does; JSON.parse refuses any trailing data but JSON whitespace.
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes))
  } catch {
    return fail()
  }
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) fail()
  const p = payload as Record<string, unknown>
  const keys = Object.keys(p)
  if (!REQUIRED_FIELDS.every((k) => keys.includes(k))) fail()
  if (keys.some((k) => !(REQUIRED_FIELDS as readonly string[]).includes(k) && !(SCOPE_FIELDS as readonly string[]).includes(k))) fail()
  const { rp_id: rpId, account, credential_id: credentialId, public_key: publicKey } = p
  if (typeof rpId !== 'string' || typeof account !== 'string') fail()
  if (typeof credentialId !== 'string' || typeof publicKey !== 'string') fail()
  // Exactly one of a tenant or root scope; each is present only when it says something.
  const hasTenant = 'tenant_id' in p
  const hasRoot = 'root_scope' in p
  if (hasTenant === hasRoot) fail()
  let tenantId: string | undefined
  if (hasTenant) {
    if (typeof p.tenant_id !== 'string' || !printableTokenOk(p.tenant_id, MAX_TENANT_LEN)) fail()
    tenantId = p.tenant_id
  } else if (p.root_scope !== true) {
    fail()
  }
  return { rpId, account, tenantId, rootScope: hasRoot, credentialId, publicKey }
}

/**
 * Parses and verifies an enrollment request. White space anywhere is ignored, as in
 * the controller. Throws EnrollmentRequestError for anything malformed or unsigned.
 */
export async function parseEnrollmentRequest(text: string): Promise<EnrollmentRequestInfo> {
  if (utf8Length(text) > MAX_ENROLLMENT_REQUEST_TEXT_LEN) fail()
  const compact = stripEnrollmentWhitespace(text)
  if (utf8Length(compact) > MAX_ENROLLMENT_REQUEST_LEN) fail()
  if (compact.startsWith(ENROLLMENT_REQUEST_PREFIX_V1)) throw new EnrollmentRequestVersionError()
  if (!compact.startsWith(ENROLLMENT_REQUEST_PREFIX)) fail()
  const cut = compact.lastIndexOf('.')
  if (cut < ENROLLMENT_REQUEST_PREFIX.length) fail()
  const signed = compact.slice(0, cut)
  const sig = b64urlDecode(compact.slice(cut + 1))
  if (sig.length === 0) fail()

  const p = decodePayload(b64urlDecode(signed.slice(ENROLLMENT_REQUEST_PREFIX.length)))
  if (p.rpId === '' || !printableTokenOk(p.account, MAX_ACCOUNT_LEN)) fail()
  const credId = b64urlDecode(p.credentialId)
  if (credId.length < 1 || credId.length > MAX_CREDENTIAL_ID_LEN) fail()
  const der = b64urlDecode(p.publicKey)
  if (!isP256Spki(der)) fail()
  const rawSig = derSignatureToRaw(sig)

  let verified = false
  try {
    const key = await crypto.subtle.importKey('spki', der as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    verified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      rawSig as BufferSource,
      new TextEncoder().encode(signed),
    )
  } catch {
    verified = false
  }
  if (!verified) fail()

  return { account: p.account, tenantId: p.tenantId, rootScope: p.rootScope, fingerprint: await keyFingerprint(der) }
}
