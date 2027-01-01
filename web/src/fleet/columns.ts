// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Device-DNA column registry for the fleet view (Story #2497).
 *
 * Column → attribute mapping is pinned here and documented in web/README.md.
 * Steward-supplied values are UNTRUSTED (threat model: stewards run on hosts
 * that may be compromised) — every value crosses into the DOM as a text node
 * only; nothing in this module or its consumers renders steward data as
 * markup (security A9.1).
 *
 * Column selection persists in localStorage under the literal key
 * 'cfgms.fleet.columns' — a UI display preference, not auth data; the key is
 * registered in the storage allowlist (Login.test.tsx STORAGE_ALLOWLIST) and
 * written inline at each call site per that scan's literal-key rule. Values
 * read back are untrusted input and are shape-validated before use.
 */

import type { HealthReason, NeverConnected } from './health.ts'

export interface StewardDNA {
  hostname?: string
  os?: string
  architecture?: string
  attributes?: Record<string, string>
}

/* GET /api/v1/stewards page-item payload (features/controller/api/types.go). */
export interface Steward {
  id: string
  status?: string
  last_seen?: string
  version?: string
  launcher_version?: string
  launcher_sha256?: string
  launcher_change_state?: string
  launcher_change_version?: string
  launcher_declared_version?: string
  launcher_placement_state?: string
  launcher_placement_error?: string
  dna?: StewardDNA | null
  /** The controller cannot read the stored DNA, so dna holds no fact. */
  dna_unreadable?: boolean
  hidden?: boolean
  tags?: string[]
  health_reasons?: HealthReason[]
  never_connected?: NeverConnected
}

export interface StewardPage {
  stewards: Steward[]
  total: number
  limit: number
  offset: number
}

export type ColumnKey =
  | 'name'
  | 'company'
  | 'user'
  | 'ip'
  | 'os'
  | 'agent'
  | 'launcher'
  | 'launcher_change'
  | 'launcher_target'
  | 'serial'
  | 'model'
  | 'mac'
  | 'ring'
  | 'tags'
  | 'health'
  | 'seen'

/* Cell typography per the design system: mono carries machine data. */
export type CellKind = 'name' | 'muted' | 'mono' | 'tags' | 'health' | 'seen'

export interface ColumnDef {
  key: ColumnKey
  /** Table header text. */
  label: string
  /** Column-picker checkbox text (mockup wording). */
  pickerLabel: string
  defaultVisible: boolean
  /** Name anchors every row and cannot be hidden. */
  locked?: boolean
  kind: CellKind
  /** Raw display/filter value; '' renders as an em-dash placeholder. */
  value: (s: Steward) => string
}

function attr(s: Steward, key: string): string {
  const attributes = s.dna?.attributes
  if (attributes === undefined) return ''
  // Entry scan instead of computed member access: attribute maps are
  // steward-supplied (untrusted), so no dynamic-key indexing into them.
  return Object.entries(attributes).find(([k]) => k === key)?.[1] ?? ''
}

/**
 * Display text for a steward's launcher: the version, or an unknown marker
 * naming the sha256 prefix when only the launcher hash is reported. Shared by
 * the fleet column and the DNA drawer so both render the same text.
 */
export function launcherDisplay(version: string, sha256: string): string {
  if (version) return version
  return sha256 ? `unknown (sha256 ${sha256.slice(0, 12)})` : ''
}

/**
 * Display text for a steward's most recent launcher change: the state and its
 * target version, for example "rolled back (v1.4.0)", or '' when the steward
 * reported none. Shared by the fleet column and the DNA drawer.
 */
export function launcherChangeDisplay(state: string, version: string): string {
  if (!state) return ''
  const label = state.replace(/_/g, ' ')
  return version ? `${label} (${version})` : label
}

/* Launcher change column value. State and version come from one source, never
 * mixed per field: the API fields when the API reports a state, otherwise the
 * DNA attributes. */
function launcherChangeValue(s: Steward): string {
  if (s.launcher_change_state) {
    return launcherChangeDisplay(s.launcher_change_state, s.launcher_change_version ?? '')
  }
  return launcherChangeDisplay(
    attr(s, 'steward.launcher.change_state'),
    attr(s, 'steward.launcher.change_version'),
  )
}

/**
 * Display text for the launcher declared to a steward: the declared version,
 * with the placement failure and its reason when placing it failed, or ''
 * when there is nothing to report. The reason is steward-supplied (untrusted)
 * and must be rendered as plain text. Shared by the fleet column and the DNA
 * drawer.
 */
export function launcherTargetDisplay(declared: string, state: string, error: string): string {
  if (state !== 'failed') return declared
  if (declared) {
    return error ? `${declared} (placement failed: ${error})` : `${declared} (placement failed)`
  }
  return error ? `placement failed: ${error}` : 'placement failed'
}

/* Launcher target column value. Version, state and error come from one source,
 * never mixed per field: the API fields when the API reports a placement state,
 * otherwise the DNA attributes. */
function launcherTargetValue(s: Steward): string {
  if (s.launcher_placement_state) {
    return launcherTargetDisplay(
      s.launcher_declared_version ?? '',
      s.launcher_placement_state,
      s.launcher_placement_error ?? '',
    )
  }
  return launcherTargetDisplay(
    attr(s, 'steward.launcher.declared_version'),
    attr(s, 'steward.launcher.placement_state'),
    attr(s, 'steward.launcher.placement_error'),
  )
}

/* Launcher column value. Precedence for both the version and the sha256 is
 * the API field first, then the DNA attribute. */
function launcherValue(s: Steward): string {
  return launcherDisplay(
    s.launcher_version || attr(s, 'steward.launcher.version'),
    s.launcher_sha256 || attr(s, 'steward.launcher.sha256'),
  )
}

/*
 * Header order matches the mockup table. `health` and `seen` derive from
 * status/last_seen via health.ts; their value() here is the filter haystack
 * contribution only.
 */
export const COLUMNS: readonly ColumnDef[] = [
  {
    key: 'name',
    label: 'Name',
    pickerLabel: 'Name',
    defaultVisible: true,
    locked: true,
    kind: 'name',
    value: (s) => (s.dna_unreadable ? `${s.id} (DNA unreadable)` : s.dna?.hostname || s.id),
  },
  {
    key: 'company',
    label: 'Company',
    pickerLabel: 'Company',
    defaultVisible: true,
    kind: 'muted',
    // Tenant path attribute; the controller does not emit it yet, so this
    // renders the em-dash placeholder until it does (see web/README.md).
    value: (s) => attr(s, 'tenant'),
  },
  {
    key: 'user',
    label: 'Last user',
    pickerLabel: 'Last logged-in user',
    defaultVisible: true,
    kind: 'mono',
    value: (s) => attr(s, 'current_user'),
  },
  {
    key: 'ip',
    label: 'IP',
    pickerLabel: 'IP address',
    defaultVisible: true,
    kind: 'mono',
    value: (s) => attr(s, 'primary_ip'),
  },
  {
    key: 'os',
    label: 'OS',
    pickerLabel: 'OS / platform',
    defaultVisible: false,
    kind: 'muted',
    value: (s) => s.dna?.os || attr(s, 'os_pretty_name'),
  },
  {
    key: 'agent',
    label: 'Agent',
    pickerLabel: 'Agent version',
    defaultVisible: false,
    kind: 'mono',
    value: (s) => s.version || attr(s, 'steward.version'),
  },
  {
    key: 'launcher',
    label: 'Launcher',
    pickerLabel: 'Launcher version',
    defaultVisible: false,
    kind: 'mono',
    value: launcherValue,
  },
  {
    key: 'launcher_change',
    label: 'Launcher change',
    pickerLabel: 'Launcher change',
    defaultVisible: false,
    kind: 'mono',
    value: launcherChangeValue,
  },
  {
    key: 'launcher_target',
    label: 'Launcher target',
    pickerLabel: 'Launcher target',
    defaultVisible: false,
    kind: 'mono',
    value: launcherTargetValue,
  },
  {
    key: 'serial',
    label: 'Serial',
    pickerLabel: 'Serial',
    defaultVisible: false,
    kind: 'mono',
    value: (s) => attr(s, 'system_serial_number') || attr(s, 'motherboard_serial'),
  },
  {
    key: 'model',
    label: 'Model',
    pickerLabel: 'Model',
    defaultVisible: false,
    kind: 'muted',
    value: (s) => attr(s, 'system_model') || attr(s, 'hardware_model'),
  },
  {
    key: 'mac',
    label: 'MAC',
    pickerLabel: 'MAC address',
    defaultVisible: false,
    kind: 'mono',
    value: (s) => attr(s, 'primary_mac'),
  },
  {
    key: 'ring',
    label: 'Ring',
    pickerLabel: 'Ring',
    defaultVisible: false,
    kind: 'mono',
    value: (s) => attr(s, 'deployment_ring'),
  },
  {
    key: 'tags',
    label: 'Tags',
    pickerLabel: 'Tags',
    defaultVisible: false,
    kind: 'tags',
    value: (s) => (s.tags ?? []).join(', '),
  },
  {
    key: 'health',
    label: 'Health',
    pickerLabel: 'Health',
    defaultVisible: true,
    kind: 'health',
    value: (s) => s.status ?? '',
  },
  {
    key: 'seen',
    label: 'Last check-in',
    pickerLabel: 'Last check-in',
    defaultVisible: true,
    kind: 'seen',
    value: (s) => s.last_seen ?? '',
  },
] as const

/** Resolve the display name for a steward: hostname from DNA, falling back to the steward ID. */
export function stewardDisplayName(steward: Pick<Steward, 'id' | 'dna'>): string {
  return steward.dna?.hostname || steward.id
}

export const DEFAULT_VISIBLE: readonly ColumnKey[] = COLUMNS.filter(
  (c) => c.defaultVisible,
).map((c) => c.key)

const VALID_KEYS = new Set<string>(COLUMNS.map((c) => c.key))

/*
 * Load the persisted column selection. Returns null (caller falls back to
 * defaults) when nothing is stored or the stored value fails validation —
 * localStorage contents are untrusted input, never assumed well-formed.
 */
export function loadColumnPrefs(): ColumnKey[] | null {
  const raw = localStorage.getItem('cfgms.fleet.columns')
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return null
  }
  if (!Array.isArray(parsed)) return null
  const keys = parsed.filter(
    (k): k is ColumnKey => typeof k === 'string' && VALID_KEYS.has(k),
  )
  if (keys.length === 0) return null
  return [...new Set<ColumnKey>(['name', ...keys])]
}

export function saveColumnPrefs(keys: readonly ColumnKey[]): void {
  localStorage.setItem('cfgms.fleet.columns', JSON.stringify(keys))
}
