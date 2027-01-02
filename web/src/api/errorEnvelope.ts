// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

export const CERTIFICATES_NOT_FOUND_CODE = 'STEWARD_CERTIFICATES_NOT_FOUND'

/** The JSON object in a response body, or {} when there is none. */
export async function readBody(resp: Response): Promise<Record<string, unknown>> {
  try {
    const body: unknown = await resp.json()
    return typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {}
  } catch {
    return {}
  }
}

/** The code and message of a standard ErrorResponse (`{ error: { code, message } }`), each '' when absent. */
export function envelopeError(body: Record<string, unknown>): { code: string; message: string } {
  const e = body.error
  if (typeof e === 'object' && e !== null) {
    const r = e as Record<string, unknown>
    return {
      code: typeof r.code === 'string' ? r.code : '',
      message: typeof r.message === 'string' ? r.message : '',
    }
  }
  return { code: '', message: '' }
}

/** envelopeError of a response body; reads the body, so call it once per response. */
export async function readEnvelopeError(resp: Response): Promise<{ code: string; message: string }> {
  return envelopeError(await readBody(resp))
}
