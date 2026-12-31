// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Test access to the launcher API contract (Epic #6896): launcherApiContract.json
 * is the request each launcher hook must send and the response it parses. The
 * controller test features/controller/api/web_launcher_contract_test.go replays
 * the same file through the real router, so a stand-in response here is one the
 * controller really sends.
 */
import contract from './launcherApiContract.json'

export type ContractVars = Readonly<Record<string, string>>

export interface ContractCall {
  method: string
  /** The path with its placeholders URL-encoded. */
  url: string
  /** The JSON request body, or undefined when the request sends none (or a file). */
  body: unknown
  /** The uploaded file content, for publish requests. */
  file: string | undefined
  /** The Content-Type header a request with a body sends. */
  contentType: string | undefined
  presencePermission: string | undefined
  status: number
  response: unknown
}

interface RawEntry {
  name: string
  method: string
  path: string
  body?: unknown
  file?: string
  content_type?: string
  presence_permission?: string
  status: number
  response?: unknown
}

const ENTRIES: readonly RawEntry[] = contract.entries

const PLACEHOLDER = /\{([a-z0-9_]+)\}/g

function fill(text: string, vars: ContractVars, encode: (v: string) => string): string {
  const values = new Map(Object.entries(vars))
  return text.replace(PLACEHOLDER, (whole, key: string) => {
    const value = values.get(key)
    return value === undefined ? whole : encode(value)
  })
}

function fillJSON(value: unknown, vars: ContractVars): unknown {
  if (value === undefined) return undefined
  return JSON.parse(fill(JSON.stringify(value), vars, (v) => JSON.stringify(v).slice(1, -1))) as unknown
}

function entryNamed(name: string): RawEntry {
  const entry = ENTRIES.find((e) => e.name === name)
  if (entry === undefined) throw new Error(`no launcher contract entry named ${name}`)
  return entry
}

/**
 * The named contract entry with vars filled in. Request placeholders must all be
 * filled; response placeholders a test leaves out stay as text.
 */
export function contractCall(name: string, vars: ContractVars = {}): ContractCall {
  const entry = entryNamed(name)
  const url = fill(entry.path, vars, encodeURIComponent)
  const body = fillJSON(entry.body, vars)
  const unfilled = `${url} ${JSON.stringify(body ?? null)}`.match(PLACEHOLDER)
  if (unfilled !== null) throw new Error(`contract entry ${name}: fill ${unfilled.join(', ')}`)
  return {
    method: entry.method,
    url,
    body,
    file: entry.file,
    contentType: entry.content_type,
    presencePermission: entry.presence_permission,
    status: entry.status,
    response: fillJSON(entry.response, vars),
  }
}

/**
 * The entry's response as a fetch Response, the stand-in for the controller.
 * Only the response placeholders are filled, so vars may leave the request's out.
 */
export function contractResponse(name: string, vars: ContractVars = {}): Response {
  const entry = entryNamed(name)
  return new Response(JSON.stringify(fillJSON(entry.response, vars) ?? {}), {
    status: entry.status,
    headers: { 'Content-Type': 'application/json' },
  })
}
