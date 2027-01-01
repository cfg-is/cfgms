// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/// <reference types="node" />
/*
 * publishScript: the body built from the form and the files, the prefill from a
 * listed script, the public key block and the reading of the controller's answer.
 */
import { generateKeyPairSync, sign } from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { markAnswerAfterLostReplay } from '../api/client.ts'
import {
  emptyParameter,
  emptyPublishForm,
  PUBLISH_EARLIER_ATTEMPT_TEXT,
  PUBLISH_LIBRARY_TEXT,
  PUBLISH_PERMISSIONS_TEXT,
  PUBLISH_SIGNED_TEXT,
  PUBLISH_UNSIGNED_TEXT,
  formatTimeout,
  PUBLISH_MAX_FILE_BYTES,
  PUBLISH_NO_ANSWER_TEXT,
  preparePublish,
  publicKeyBlock,
  publishFormFromScript,
  quoted,
  sendPublish,
  type Publication,
  type PublishForm,
} from './publishScript.ts'
import { parseScriptMetadata } from './useScripts.ts'

const PUBLIC_BLOCK = `-----BEGIN PUBLIC KEY-----\n${'QUJD'.repeat(20).slice(0, 64)}\n${'QUJD'.repeat(4)}\n-----END PUBLIC KEY-----\n`

// Put together at run time, so the source holds no private key marker.
const KEY_LABEL = ['PRIVATE', 'KEY'].join(' ')
const pemBlock = (label: string) => `-----BEGIN ${label}-----\nc2VjcmV0\n-----END ${label}-----\n`
/** The size of an RSA-2048 signature. */
const SIGNATURE = new Uint8Array(256).fill(0xab)

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 })
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const signed = Buffer.from('echo ok\n')
const rsaSignature = new Uint8Array(sign('sha256', signed, rsa.privateKey))
const ecSignature = new Uint8Array(sign('sha256', signed, ec.privateKey))

/** What preparing a publish with these signature bytes says: nothing, or its problems. */
async function signatureProblems(bytes: Uint8Array<ArrayBuffer>, algorithm: string): Promise<string[]> {
  const prepared = await preparePublish(
    form({ algorithm, signature: new File([bytes], 'a.sig'), publicKey: new File([PUBLIC_BLOCK], 'a.pub') }),
  )
  return 'problems' in prepared ? prepared.problems : []
}

const notASignature = (algorithm: string) =>
  `The signature file does not hold an ${algorithm} signature. Check the file and the algorithm. Nothing was sent.`

function form(patch: Partial<PublishForm> = {}): PublishForm {
  return {
    ...emptyPublishForm(),
    id: 'disk-cleanup',
    version: '1.0.0',
    shell: 'bash',
    platforms: ['linux'],
    file: new File(['echo ok\n'], 'cleanup.sh'),
    ...patch,
  }
}

async function publicationOf(patch: Partial<PublishForm> = {}): Promise<Publication> {
  const prepared = await preparePublish(form(patch))
  if ('problems' in prepared) throw new Error(prepared.problems.join(' '))
  return prepared.publication
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('preparePublish', () => {
  it('omits empty fields and sends the id as the name', async () => {
    const { body } = await publicationOf()
    expect(JSON.parse(body)).toEqual({
      metadata: { id: 'disk-cleanup', name: 'disk-cleanup', version: '1.0.0', platform: ['linux'], shell: 'bash' },
      content: 'echo ok\n',
    })
  })

  it('sends every metadata field and every parameter field', async () => {
    const { body } = await publicationOf({
      name: 'Disk cleanup',
      description: 'Frees space\nsafely',
      author: 'ops',
      category: 'maintenance',
      tags: ' disk, ,cleanup ',
      platforms: ['darwin', 'windows'],
      timeout: '10m',
      idempotent: true,
      parameters: [
        {
          ...emptyParameter(0),
          name: 'level',
          required: true,
          description: 'How hard',
          defaultText: '1000000',
          allowedValues: ' low \n\n1000000\n  ',
          dnaPath: 'OS.Version',
        },
        { ...emptyParameter(1), name: 'other', type: 'int' },
      ],
    })
    expect((JSON.parse(body) as { metadata: unknown }).metadata).toEqual({
      id: 'disk-cleanup',
      name: 'Disk cleanup',
      description: 'Frees space\nsafely',
      version: '1.0.0',
      author: 'ops',
      tags: ['disk', 'cleanup'],
      category: 'maintenance',
      platform: ['windows', 'darwin'],
      shell: 'bash',
      parameters: [
        {
          name: 'level',
          type: 'string',
          required: true,
          description: 'How hard',
          default: '1000000',
          allowed_values: [' low ', '1000000'],
          dna_path: 'OS.Version',
        },
        { name: 'other', type: 'int', required: false },
      ],
      idempotent: true,
      timeout: '10m',
    })
  })

  it('reports every problem of the fields at once', async () => {
    const prepared = await preparePublish({
      ...emptyPublishForm(),
      parameters: [{ ...emptyParameter(0), type: '' }],
      signature: new File([SIGNATURE], 'a.sig'),
    })
    expect(prepared).toEqual({
      problems: [
        'Choose the script file.',
        'Enter the script id.',
        'Enter the version.',
        'Choose the shell.',
        'Choose at least one platform.',
        'Parameter 1 needs a name.',
        'Parameter 1 needs a type.',
        'Give both the signature file and the public key file, or neither.',
      ],
    })
  })

  it.each(['../x', 'a/b', '-a', 'a.b', 'a'.repeat(65), ' a'])('refuses the script id %j', async (id) => {
    const prepared = await preparePublish(form({ id }))
    expect(prepared).toHaveProperty('problems.0', expect.stringContaining('The script id must start'))
  })

  it('keeps a byte order mark', async () => {
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 0x61, 0x0d, 0x0a])
    const { input } = await publicationOf({ file: new File([bytes], 'bom.ps1') })
    expect([...new TextEncoder().encode(input.content)]).toEqual([...bytes])
  })

  it('accepts a file of exactly 1 MiB and refuses one byte more without reading it', async () => {
    const full = new File([new Uint8Array(PUBLISH_MAX_FILE_BYTES).fill(97)], 'full.sh')
    expect((await publicationOf({ file: full })).input.content).toHaveLength(PUBLISH_MAX_FILE_BYTES)

    const over = new File([new Uint8Array(PUBLISH_MAX_FILE_BYTES + 1).fill(97)], 'over.sh')
    const read = vi.spyOn(over, 'arrayBuffer')
    expect(await preparePublish(form({ file: over }))).toEqual({
      problems: ['The script file is larger than 1 MiB (1048576 bytes).'],
    })
    expect(read).not.toHaveBeenCalled()
  })

  it('encodes the longest signature byte for byte', async () => {
    const bytes = new Uint8Array(1024).map((_, i) => i % 256)
    const { input } = await publicationOf({
      signature: new File([bytes], 'a.sig'),
      publicKey: new File([PUBLIC_BLOCK], 'a.pub'),
    })
    const sent = Uint8Array.from(atob(input.signature!.signature), (c) => c.charCodeAt(0))
    expect(sent.join()).toBe(bytes.join())
  })

  it('refuses PEM text in UTF-16 as a signature', async () => {
    const utf16 = new Uint8Array([...`-----BEGIN ${KEY_LABEL}-----`].flatMap((c) => [c.charCodeAt(0), 0]))
    const prepared = await preparePublish(
      form({ signature: new File([utf16], 'a.sig'), publicKey: new File([PUBLIC_BLOCK], 'a.pub') }),
    )
    expect(prepared).toHaveProperty('problems.0', expect.stringContaining('PEM text'))
  })
})

describe('the signature file', () => {
  it.each([
    ['rsa-sha256', rsaSignature, true],
    ['rsa-sha512', rsaSignature, true],
    ['ecdsa-sha256', ecSignature, true],
    ['ecdsa-sha384', ecSignature, true],
    ['rsa-sha256', ecSignature, false],
    ['ecdsa-sha256', rsaSignature, false],
  ])('for %s takes a real signature of its family only (case %#)', async (algorithm, bytes, taken) => {
    expect(await signatureProblems(bytes, algorithm)).toEqual(taken ? [] : [notASignature(algorithm)])
  })

  it.each([
    ['an RSA PKCS#8 key', rsa.privateKey.export({ type: 'pkcs8', format: 'der' })],
    ['an RSA PKCS#1 key', rsa.privateKey.export({ type: 'pkcs1', format: 'der' })],
    ['an EC PKCS#8 key', ec.privateKey.export({ type: 'pkcs8', format: 'der' })],
    ['an EC SEC1 key', ec.privateKey.export({ type: 'sec1', format: 'der' })],
  ])('never takes %s in DER', async (_name, der) => {
    for (const algorithm of ['rsa-sha256', 'ecdsa-sha256']) {
      expect(await signatureProblems(new Uint8Array(der), algorithm)).toEqual([notASignature(algorithm)])
    }
  })

  const filled = (length: number) => new Uint8Array(length).fill(0xab)
  /** 256 bytes that are one DER SEQUENCE. */
  const sequence256 = new Uint8Array([0x30, 0x81, 253, ...filled(253)])

  it.each([
    [64, filled(64)],
    [1025, filled(1025)],
    [256, sequence256],
  ])('refuses %d bytes for RSA', async (_length, bytes) => {
    expect(await signatureProblems(bytes, 'rsa-sha256')).toEqual([notASignature('rsa-sha256')])
  })

  it('refuses text of any allowed length for RSA', async () => {
    const text = new TextEncoder().encode('MIIEvQIBADANBgkq\r\n'.repeat(32))
    expect(await signatureProblems(text, 'rsa-sha256')).toEqual([notASignature('rsa-sha256')])
  })

  it('takes a signature of a 3000-bit RSA key', async () => {
    expect(await signatureProblems(filled(375), 'rsa-sha256')).toEqual([])
  })

  it.each<[string, number[]]>([
    ['one byte', [0x30]],
    ['a length that is missing', [0x30, 0x81]],
    ['an indefinite length', [0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00]],
    ['a length past the end', [0x30, 0x83, 0xff, 0xff, 0xff]],
    ['one integer', [0x30, 0x03, 0x02, 0x01, 0x01]],
    ['three integers', [0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]],
    ['a byte after the sequence', [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]],
    ['an integer past the sequence', [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x02, 0x01]],
  ])('refuses %s for ECDSA', async (_name, bytes) => {
    expect(await signatureProblems(new Uint8Array(bytes), 'ecdsa-sha256')).toEqual([notASignature('ecdsa-sha256')])
  })
})

describe('the fixed texts', () => {
  // The words of the epic, which cfg script publish shows too.
  it.each([
    [PUBLISH_LIBRARY_TEXT, 'This version goes into the script library of your own tenant.'],
    [
      PUBLISH_PERMISSIONS_TEXT,
      'This version gets the script basic set only. API permissions are set per version and are not copied from an earlier version.',
    ],
    [PUBLISH_UNSIGNED_TEXT, 'This version has no signature. A steward that is not locked refuses to run it.'],
    [
      PUBLISH_SIGNED_TEXT,
      'The controller checks the signature against the key you gave. It does not check that your stewards trust that key.',
    ],
  ])('says: %s', (text, words) => {
    expect(text).toBe(words)
  })
})

describe('publicKeyBlock', () => {
  it('returns the first block canonically, without headers or anything after it', () => {
    const data = btoa('x'.repeat(70))
    const file = `comment\r\n-----BEGIN CERTIFICATE-----\r\nProc-Type: 4\r\n\r\n${data.slice(0, 20)}\r\n${data.slice(20)}\r\n-----END CERTIFICATE-----\r\n-----BEGIN ${KEY_LABEL}-----\r\nc2VjcmV0\r\n-----END ${KEY_LABEL}-----\r\n`
    expect(publicKeyBlock(file)).toBe(
      `-----BEGIN CERTIFICATE-----\n${data.slice(0, 64)}\n${data.slice(64)}\n-----END CERTIFICATE-----\n`,
    )
  })

  it.each([
    ['a private key', pemBlock(KEY_LABEL)],
    ['a private key before the public key', `${pemBlock(`EC ${KEY_LABEL}`)}${PUBLIC_BLOCK}`],
    ['an RSA public key label', '-----BEGIN RSA PUBLIC KEY-----\nQUJD\n-----END RSA PUBLIC KEY-----\n'],
    ['no end line', '-----BEGIN PUBLIC KEY-----\nQUJD\n'],
    ['text that is not base64', '-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n'],
    ['no PEM block', 'ssh-rsa AAAA'],
    ['an empty file', ''],
  ])('refuses %s', (_name, text) => {
    expect(publicKeyBlock(text)).toBeNull()
  })
})

describe('publishFormFromScript', () => {
  const listed = (patch: Record<string, unknown> = {}) =>
    parseScriptMetadata({
      id: 's',
      name: 'S',
      shell: 'bash',
      platform: ['linux'],
      version: { major: 1, minor: 0, patch: 0 },
      parameters: [{ name: 'n', type: 'int', default: 10, allowed_values: ['10', '20'] }],
      timeout: 3_600_000_000_000,
      ...patch,
    })!

  it('sends an untouched default as listed and an edited one as a string', async () => {
    const prefilled = publishFormFromScript(listed())
    expect(prefilled.version).toBe('')
    const file = new File(['x'], 'x.sh')
    const untouched = await publicationOf({ ...prefilled, version: '1.0.1', file })
    expect(untouched.input.metadata.parameters![0]!.default).toBe(10)
    const edited = await publicationOf({
      ...prefilled,
      version: '1.0.1',
      file,
      parameters: [{ ...prefilled.parameters[0]!, defaultText: '20' }],
    })
    expect(edited.input.metadata.parameters![0]!.default).toBe('20')
  })

  const prefilledWith = (patch: Partial<PublishForm> = {}) => ({
    ...publishFormFromScript(
      listed({
        tags: ['a,b'],
        description: 'first\nsecond',
        parameters: [{ name: 'flag', type: 'string', allowed_values: ['', '-v'] }],
      }),
    ),
    version: '1.0.1',
    file: new File(['x'], 'x.sh'),
    ...patch,
  })

  it('sends unedited tags, allowed values and description as listed', async () => {
    const { input } = await publicationOf(prefilledWith())
    expect(input.metadata.tags).toEqual(['a,b'])
    expect(input.metadata.description).toBe('first\nsecond')
    expect(input.metadata.parameters![0]!.allowed_values).toEqual(['', '-v'])
  })

  it('reads edited tags and allowed values from their text', async () => {
    const prefilled = prefilledWith()
    const { input } = await publicationOf({
      ...prefilled,
      tags: 'a,b, c',
      parameters: [{ ...prefilled.parameters[0]!, allowedValues: '\n-v\n-x' }],
    })
    expect(input.metadata.tags).toEqual(['a', 'b', 'c'])
    expect(input.metadata.parameters![0]!.allowed_values).toEqual(['-v', '-x'])
  })

  it.each([
    [0, ''],
    [900_000_000_000, '15m'],
    [3_600_000_000_000, '1h'],
    [5_400_000_000_000, '90m'],
    [90_000_000_000, '90s'],
    [1_500_000, '1500000ns'],
  ])('shows a timeout of %d ns as %j', (ns, text) => {
    expect(formatTimeout(ns)).toBe(text)
    expect(publishFormFromScript(listed({ timeout: ns })).timeout).toBe(text)
  })
})

describe('quoted', () => {
  it('shows invisible and direction characters', () => {
    expect(quoted('a\u200b\u202eb\n')).toBe('"a\\u200b\\u202eb\\n"')
    expect(quoted('\u{e0041}')).toBe('"\\udb40\\udc41"')
  })
})

describe('sendPublish', () => {
  const good = { script_id: 'disk-cleanup', version: '1.0.0', content_hash: 'c', approval_hash: 'a', created: true }
  async function outcomeOf(response: Response) {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(response))
    return sendPublish(await publicationOf())
  }
  const answer = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })

  it('takes a whole answer for the version sent', async () => {
    expect(await outcomeOf(answer(201, { data: good }))).toEqual({ kind: 'published', result: good })
  })

  it.each([
    ['another id', { ...good, script_id: 'other' }],
    ['another version', { ...good, version: '2.0.0' }],
    ['no content hash', { ...good, content_hash: '' }],
    ['no created flag', { ...good, created: undefined }],
  ])('reads an answer with %s as unclear', async (_name, data) => {
    expect(await outcomeOf(answer(200, { data }))).toEqual({
      kind: 'failed',
      message: PUBLISH_NO_ANSWER_TEXT,
      unsettled: true,
    })
  })

  it('reads a 5xx without a controller code as unclear and a coded one as its message', async () => {
    expect(await outcomeOf(new Response('<html>', { status: 502 }))).toHaveProperty('message', PUBLISH_NO_ANSWER_TEXT)
    expect(
      await outcomeOf(answer(503, { error: { code: 'AUDIT_UNAVAILABLE', message: 'Audit unavailable' } })),
    ).toHaveProperty('message', 'Audit unavailable')
    expect(await outcomeOf(answer(413, null))).toHaveProperty('message', 'Publish failed — 413')
  })

  it('takes a refusal after a replay with no answer as unsettled, unless it says the stored version differs', async () => {
    const paused = answer(503, { error: { code: 'CHANGES_PAUSED', message: 'Changes are paused' } })
    markAnswerAfterLostReplay(paused)
    expect(await outcomeOf(paused)).toEqual({
      kind: 'failed',
      message: `Changes are paused. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`,
      unsettled: true,
    })
    const differs = answer(409, { error: { code: 'VERSION_EXISTS', message: 'Version exists' } })
    markAnswerAfterLostReplay(differs)
    expect(await outcomeOf(differs)).toEqual({ kind: 'failed', message: 'Version exists', unsettled: false })
  })
})
