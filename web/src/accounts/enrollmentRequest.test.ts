// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { beforeAll, describe, expect, it } from 'vitest'
import {
  EnrollmentRequestError,
  EnrollmentRequestVersionError,
  MAX_ENROLLMENT_REQUEST_LEN,
  MAX_ENROLLMENT_REQUEST_TEXT_LEN,
  derSignatureToRaw,
  isBlankEnrollmentRequest,
  keyFingerprint,
  parseEnrollmentRequest,
} from './enrollmentRequest.ts'
import {
  PREFIX,
  PREFIX_V1,
  VECTOR_TEXT,
  VECTOR_V2_FINGERPRINT,
  VECTOR_V2_ROOT_TEXT,
  VECTOR_V2_TENANT_TEXT,
  b64url,
  buildRequest,
  newTestSigner,
  payloadFields,
  rawSignatureToDer,
  requestOfLength,
  signedRequest,
  type TestSigner,
} from './enrollmentRequest.testdata.ts'

async function expectRefused(text: string) {
  await expect(parseEnrollmentRequest(text)).rejects.toBeInstanceOf(EnrollmentRequestError)
}

describe('parseEnrollmentRequest', () => {
  let signer: TestSigner
  let text: string

  beforeAll(async () => {
    signer = await newTestSigner()
    text = await buildRequest(signer)
  })

  it('parses a version 2 request for a tenant', async () => {
    const info = await parseEnrollmentRequest(text)
    expect(info.fingerprint).toBe(await keyFingerprint(signer.spki))
    expect(info.account).toBe('agent-01')
    expect(info.tenantId).toBe('tenant-a')
    expect(info.rootScope).toBe(false)
  })

  it('parses a version 2 request for root scope', async () => {
    const info = await parseEnrollmentRequest(await buildRequest(signer, { rootScope: true }))
    expect(info.tenantId).toBeUndefined()
    expect(info.rootScope).toBe(true)
  })

  it('ignores whitespace a terminal or chat inserted', async () => {
    const wrapped = text.match(/.{1,60}/g)!.join('\n  ')
    expect((await parseEnrollmentRequest(`\n${wrapped}\n`)).fingerprint).toBe(await keyFingerprint(signer.spki))
  })

  it('rejects a request whose signature does not verify', async () => {
    const tampered = text.slice(0, -4) + (text.endsWith('AAAA') ? 'BBBB' : 'AAAA')
    await expectRefused(tampered)
  })

  it('rejects a request signed by another key', async () => {
    const other = await newTestSigner()
    const [, payloadB64] = text.split('.')
    // The payload names signer's key; other's signature cannot verify against it.
    const signed = `${PREFIX}${payloadB64}`
    await expectRefused(`${signed}.${b64url(await other.sign(signed))}`)
  })

  it('refuses a version 1 request with the older-cfg message, a distinct error, and no echo', async () => {
    for (const v1 of [VECTOR_TEXT, await buildRequest(signer, { tenantId: null }, { prefix: PREFIX_V1 })]) {
      const err = await parseEnrollmentRequest(v1).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(EnrollmentRequestVersionError)
      expect(err).toBeInstanceOf(EnrollmentRequestError)
      expect((err as Error).message).toMatch(/older cfg/)
      expect((err as Error).message).toMatch(/new request with a current cfg on the agent host/)
      expect((err as Error).message).not.toContain(PREFIX_V1)
    }
    const other = await parseEnrollmentRequest('hello').catch((e: unknown) => e)
    expect(other).not.toBeInstanceOf(EnrollmentRequestVersionError)
  })

  it('rejects a request whose payload was altered after signing', async () => {
    const [, payloadB64, sig] = text.split('.')
    const payload = JSON.parse(new TextDecoder().decode(
      Uint8Array.from(atob(payloadB64!.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
    )) as Record<string, string>
    expect(payload.account).toBe('agent-01')
    // Still valid JSON with a well-formed account: only the signature can refuse it.
    const altered = `${PREFIX}${b64url(JSON.stringify({ ...payload, account: 'agent-02' }))}.${sig}`
    await expectRefused(altered)
    // A tenant swapped after signing is refused the same way.
    await expectRefused(`${PREFIX}${b64url(JSON.stringify({ ...payload, tenant_id: 'tenant-b' }))}.${sig}`)
  })

  it.each(['', 'hello', 'CFGMS-ENROLL-2.', 'CFGMS-ENROLL-2.!!!.@@@', 'CFGMS-ENROLL-3.abc.def', 'CFGMS-ENROLL-2.abc.def'])(
    'rejects malformed input %j without echoing it',
    async (input) => {
      const err = await parseEnrollmentRequest(input).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(EnrollmentRequestError)
      if (input) expect((err as Error).message).not.toContain(input)
    },
  )

  it('rejects text over the length bound', async () => {
    await expectRefused(text + 'A'.repeat(5000))
  })
})

describe('parseEnrollmentRequest — parity with Go ParseEnrollmentRequest', () => {
  let signer: TestSigner

  beforeAll(async () => {
    signer = await newTestSigner()
  })

  function json(over: Parameters<typeof payloadFields>[1] = {}): string {
    return JSON.stringify(payloadFields(signer, over))
  }

  it('accepts a request built and signed the way Go builds it (control)', async () => {
    const info = await parseEnrollmentRequest(await signedRequest(signer, json()))
    expect(info.account).toBe('agent-01')
    expect(info.fingerprint).toBe(await keyFingerprint(signer.spki))
  })

  it('rejects an unknown payload field', async () => {
    const fields = { ...payloadFields(signer), extra: 'x' }
    await expectRefused(await signedRequest(signer, JSON.stringify(fields)))
  })

  it.each(['rp_id', 'account', 'tenant_id', 'credential_id', 'public_key'])('rejects a payload missing %s', async (field) => {
    const fields = new Map(Object.entries(payloadFields(signer)))
    fields.delete(field)
    await expectRefused(await signedRequest(signer, JSON.stringify(Object.fromEntries(fields))))
  })

  describe('tenant scope', () => {
    it('accepts a tenant of 1 and of 128 characters and rejects 129', async () => {
      expect((await parseEnrollmentRequest(await buildRequest(signer, { tenantId: 't' }))).tenantId).toBe('t')
      const long = 'a'.repeat(128)
      expect((await parseEnrollmentRequest(await buildRequest(signer, { tenantId: long }))).tenantId).toBe(long)
      await expectRefused(await buildRequest(signer, { tenantId: 'a'.repeat(129) }))
    })

    it.each(['', 'tenant a', 'tenant\tb', 'tenant-\u00E9', 'tenant\u00A0', 'tenant\u007f', 'ten\u0000ant'])(
      'rejects the tenant %j',
      async (tenantId) => {
        await expectRefused(await buildRequest(signer, { tenantId }))
      },
    )

    it('rejects both a tenant and root scope', async () => {
      await expectRefused(await buildRequest(signer, { tenantId: 'tenant-a', rootScope: true }))
    })

    it('rejects neither a tenant nor root scope', async () => {
      await expectRefused(await buildRequest(signer, { tenantId: null }))
    })

    it('rejects root_scope that is not true, and a non-string tenant_id', async () => {
      for (const extra of [{ root_scope: false }, { root_scope: 'true' }, { root_scope: 1 }, { root_scope: null }]) {
        const withoutTenant = Object.entries(payloadFields(signer)).filter(([k]) => k !== 'tenant_id')
        await expectRefused(await signedRequest(signer, JSON.stringify({ ...Object.fromEntries(withoutTenant), ...extra })))
      }
      await expectRefused(await signedRequest(signer, JSON.stringify({ ...payloadFields(signer), tenant_id: 7 })))
      await expectRefused(await signedRequest(signer, JSON.stringify({ ...payloadFields(signer), tenant_id: null })))
    })

    it('rejects an empty tenant_id next to root_scope true (a subset of Go)', async () => {
      await expectRefused(await buildRequest(signer, { tenantId: '', rootScope: true }))
    })
  })

  it('rejects a field name in other case (a documented subset of Go)', async () => {
    const { account, ...rest } = payloadFields(signer)
    await expectRefused(await signedRequest(signer, JSON.stringify({ ...rest, Account: account })))
  })

  it('rejects a non-string field value', async () => {
    await expectRefused(await signedRequest(signer, JSON.stringify({ ...payloadFields(signer), rp_id: 7 })))
    await expectRefused(await signedRequest(signer, JSON.stringify({ ...payloadFields(signer), rp_id: null })))
  })

  it.each([' x', ' {}', '}', ']', 'null'])('rejects trailing data %j after the JSON object', async (tail) => {
    await expectRefused(await signedRequest(signer, json() + tail))
  })

  it('accepts trailing JSON whitespace after the object, as Go does', async () => {
    expect((await parseEnrollmentRequest(await signedRequest(signer, `${json()} \n`))).account).toBe('agent-01')
  })

  it('rejects a payload that starts with a byte order mark', async () => {
    await expectRefused(await signedRequest(signer, `\uFEFF${json()}`))
  })

  it('rejects a credential ID of length 0', async () => {
    await expectRefused(await signedRequest(signer, json({ credentialId: new Uint8Array(0) })))
  })

  it('accepts a credential ID of 1023 bytes and rejects 1024', async () => {
    const ok = await signedRequest(signer, json({ credentialId: new Uint8Array(1023).fill(7) }))
    expect((await parseEnrollmentRequest(ok)).account).toBe('agent-01')
    await expectRefused(await signedRequest(signer, json({ credentialId: new Uint8Array(1024).fill(7) })))
  })

  it('accepts a 64-character account and rejects 65', async () => {
    const ok = await signedRequest(signer, json({ account: 'a'.repeat(64) }))
    expect((await parseEnrollmentRequest(ok)).account).toBe('a'.repeat(64))
    await expectRefused(await signedRequest(signer, json({ account: 'a'.repeat(65) })))
  })

  it.each(['agent 01', 'agent-0\u00E9', 'agent\u00A0', '', 'agent\t01', 'agent\u007f'])(
    'rejects the account %j',
    async (account) => {
      await expectRefused(await signedRequest(signer, json({ account })))
    },
  )

  it('rejects an empty rp id', async () => {
    await expectRefused(await signedRequest(signer, json({ rp_id: '' })))
  })

  it('accepts a request of exactly 4096 bytes and rejects 4097', async () => {
    const exact = await requestOfLength(signer, MAX_ENROLLMENT_REQUEST_LEN)
    expect(exact).toHaveLength(4096)
    expect((await parseEnrollmentRequest(exact)).account).toBe('agent-01')
    const over = await requestOfLength(signer, MAX_ENROLLMENT_REQUEST_LEN + 1)
    expect(over).toHaveLength(4097)
    await expectRefused(over)
  })

  it('bounds the text before whitespace removal at 8192 UTF-8 bytes, not UTF-16 units', async () => {
    const text = await signedRequest(signer, json())
    const room = MAX_ENROLLMENT_REQUEST_TEXT_LEN - text.length
    expect((await parseEnrollmentRequest(text + ' '.repeat(room))).account).toBe('agent-01')
    await expectRefused(text + ' '.repeat(room + 1))
    // U+3000 is Go white space and three UTF-8 bytes: within 8192 UTF-16 units, over 8192 bytes.
    const ideographic = '\u3000'.repeat(Math.floor(room / 3) + 1)
    expect((text + ideographic).length).toBeLessThanOrEqual(MAX_ENROLLMENT_REQUEST_TEXT_LEN)
    await expectRefused(text + ideographic)
  })

  it.each([
    ['U+0085 (next line)', '\u0085'],
    ['U+000B (vertical tab)', '\u000b'],
    ['U+00A0 (no-break space)', '\u00A0'],
    ['U+1680', '\u1680'],
    ['U+2000', '\u2000'],
    ['U+200A', '\u200A'],
    ['U+2028', '\u2028'],
    ['U+2029', '\u2029'],
    ['U+202F', '\u202F'],
    ['U+205F', '\u205F'],
    ['U+3000', '\u3000'],
  ])('removes Go white space %s', async (_name, ch) => {
    const text = await signedRequest(signer, json())
    const spaced = `${ch}${text.slice(0, 20)}${ch}${text.slice(20)}${ch}`
    expect((await parseEnrollmentRequest(spaced)).account).toBe('agent-01')
  })

  it.each([
    ['U+FEFF (byte order mark)', '\uFEFF'],
    ['U+200B (zero width space)', '\u200B'],
    ['U+180E (Mongolian vowel separator)', '\u180E'],
  ])('keeps %s, which Go does not count as white space', async (_name, ch) => {
    const text = await signedRequest(signer, json())
    await expectRefused(`${text.slice(0, 20)}${ch}${text.slice(20)}`)
  })

  it('rejects padded base64 in the payload, the signature and the payload fields', async () => {
    const fields = payloadFields(signer)
    const body = JSON.stringify(fields)
    const padded = b64url(body) + '='.repeat((4 - (b64url(body).length % 4)) % 4 || 2)
    await expectRefused(await signedRequest(signer, body, { payloadB64: padded }))

    const good = await signedRequest(signer, body)
    await expectRefused(`${good}=`)
    await expectRefused(`${good}==`)

    await expectRefused(await signedRequest(signer, JSON.stringify({ ...fields, credential_id: `${fields.credential_id}=` })))
    await expectRefused(await signedRequest(signer, JSON.stringify({ ...fields, public_key: `${fields.public_key}=` })))
  })

  it('rejects extra dots', async () => {
    const payloadB64 = b64url(json())
    await expectRefused(await signedRequest(signer, '', { payloadB64: `${payloadB64}.extra` }))
    await expectRefused(await signedRequest(signer, '', { payloadB64: `.${payloadB64}` }))
    await expectRefused(`${await signedRequest(signer, json())}.`)
  })

  it('rejects a compressed public key, which Go x509 refuses', async () => {
    const spki = signer.spki
    const x = spki.slice(27, 59)
    const yOdd = (spki[90]! & 1) === 1
    const compressed = Uint8Array.from([
      0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
      0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00, yOdd ? 0x03 : 0x02, ...x,
    ])
    const fields = { ...payloadFields(signer), public_key: b64url(compressed) }
    await expectRefused(await signedRequest(signer, JSON.stringify(fields)))
  })

  it('rejects a signature encoded with a non-minimal INTEGER', async () => {
    const body = json()
    const signed = `${PREFIX}${b64url(body)}`
    const der = await signer.sign(signed)
    // Re-encode r with one extra leading zero byte; the value and the key are unchanged.
    const rLen = der[3]!
    const r = der.slice(4, 4 + rLen)
    const rest = der.slice(4 + rLen)
    const lax = Uint8Array.from([0x30, der[1]! + 1, 0x02, rLen + 1, 0x00, ...r, ...rest])
    expect((await parseEnrollmentRequest(`${signed}.${b64url(der)}`)).account).toBe('agent-01')
    await expectRefused(`${signed}.${b64url(lax)}`)
  })
})

describe('isBlankEnrollmentRequest', () => {
  it('counts only Go white space as blank', () => {
    expect(isBlankEnrollmentRequest('')).toBe(true)
    expect(isBlankEnrollmentRequest(' \t\n\u0085\u00A0\u3000')).toBe(true)
    expect(isBlankEnrollmentRequest('\uFEFF')).toBe(false)
  })
})

describe('keyFingerprint', () => {
  it('formats four groups of four base32 characters', async () => {
    expect(await keyFingerprint(new Uint8Array([1, 2, 3]))).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/)
  })
})

describe('derSignatureToRaw', () => {
  it('pads short integers and strips the sign byte', () => {
    const der = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x05])
    const raw = derSignatureToRaw(der)
    expect(raw).toHaveLength(64)
    expect(raw[31]).toBe(0x80)
    expect(raw[63]).toBe(0x05)
    expect(raw[30]).toBe(0)
  })

  it('round-trips a full-size signature', () => {
    const raw = new Uint8Array(64)
    raw[0] = 0xff
    raw[32] = 0x01
    raw[63] = 0x02
    expect(derSignatureToRaw(rawSignatureToDer(raw))).toEqual(raw)
  })

  it('accepts a minimal long-form length of 128 or more', () => {
    // Two 64-byte INTEGERs (size 64) make a 132-byte SEQUENCE: 0x30 0x81 0x84.
    const int = [0x02, 0x40, ...new Array<number>(64).fill(0x11)]
    const body = [...int, ...int]
    expect(body.length).toBe(132)
    const raw = derSignatureToRaw(Uint8Array.from([0x30, 0x81, body.length, ...body]), 64)
    expect(raw).toHaveLength(128)
    expect(raw[0]).toBe(0x11)
    expect(() => derSignatureToRaw(Uint8Array.from([0x30, 0x82, 0x00, body.length, ...body]), 64)).toThrow(
      EnrollmentRequestError,
    )
  })

  it('rejects trailing bytes and bad structure', () => {
    expect(() => derSignatureToRaw(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00]))).toThrow()
    expect(() => derSignatureToRaw(new Uint8Array([0x31, 0x00]))).toThrow()
  })

  it.each([
    ['an INTEGER with an extra leading zero', [0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x05]],
    ['an INTEGER with an extra leading zero before a sign byte', [0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x80, 0x02, 0x01, 0x05]],
    ['an INTEGER with a redundant 0xff sign byte', [0x30, 0x07, 0x02, 0x02, 0xff, 0x80, 0x02, 0x01, 0x05]],
    ['a negative INTEGER (high bit set, no 0x00 pad)', [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x05]],
    ['a negative s', [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0xff]],
    ['an empty INTEGER', [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x05]],
    ['a long-form length under 128', [0x30, 0x81, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['a long-form INTEGER length under 128', [0x30, 0x07, 0x02, 0x81, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['a long-form length with a leading zero byte', [0x30, 0x82, 0x00, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['an indefinite length', [0x30, 0x80, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05, 0x00, 0x00]],
    ['a length of more than four bytes', [0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['a high tag number form', [0x3f, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['a third INTEGER inside the SEQUENCE', [0x30, 0x09, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05]],
    ['a missing s', [0x30, 0x03, 0x02, 0x01, 0x05]],
    ['an INTEGER that runs past the SEQUENCE', [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x02, 0x05, 0x05]],
    ['an INTEGER longer than the scalar', [0x30, 0x26, 0x02, 0x21, 0x01, ...new Array<number>(32).fill(0x11), 0x02, 0x01, 0x05]],
  ])('rejects %s, as Go cryptobyte does', (_name, bytes) => {
    expect(() => derSignatureToRaw(Uint8Array.from(bytes))).toThrow(EnrollmentRequestError)
  })
})

describe('parseEnrollmentRequest on requests Go wrote', () => {
  it('reads a tenant-bound version 2 request', async () => {
    await expect(parseEnrollmentRequest(VECTOR_V2_TENANT_TEXT)).resolves.toEqual({
      account: 'agent-1',
      tenantId: 'acme-corp',
      rootScope: false,
      fingerprint: VECTOR_V2_FINGERPRINT,
    })
  })

  it('reads a root-scope version 2 request', async () => {
    await expect(parseEnrollmentRequest(VECTOR_V2_ROOT_TEXT)).resolves.toEqual({
      account: 'agent-1',
      tenantId: undefined,
      rootScope: true,
      fingerprint: VECTOR_V2_FINGERPRINT,
    })
  })
})
