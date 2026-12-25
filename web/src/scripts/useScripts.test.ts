// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * useScripts test suite (Issue #2988).
 *
 * Key invariants tested:
 *   - parseScriptMetadata coerces all fields correctly
 *   - parseRunRecord coerces all fields correctly
 *   - parseJobRecord coerces all fields correctly
 *   - parseBatchJob coerces all fields correctly
 *   - useScriptList fetches and parses the script library
 *   - useRunList fetches and parses the run list
 *   - useRunStatus polls GET /api/v1/runs/{id} until a terminal state [REQUIRED]
 *   - useJobList fetches and parses batch jobs
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor, act } from '@testing-library/react'
import {
  formatScriptVersion,
  parseScriptMetadata,
  parseScriptList,
  parseRunRecord,
  parseRunList,
  parseJobRecord,
  parseJobList,
  parseBatchJob,
  parseBatchJobList,
  useBatchJob,
  BATCH_JOB_ACTIVE,
  useScriptList,
  useRunList,
  useRunStatus,
  useRunJobs,
  useJobList,
  setPrivilege,
  getVersionPermissions,
  setVersionPermissions,
  parseVersionPermissions,
  cancelRun,
  RUN_POLL_INTERVAL,
  RUN_TERMINAL,
  awaitScriptRunId,
  getScriptRunWorkflow,
  parseScriptRunWorkflow,
  startScriptRun,
} from './useScripts.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  // Always restore real timers so fake-timer tests don't leak into subsequent ones
  vi.useRealTimers()
})

// ── Fixtures ──────────────────────────────────────────────────────────────────

function makeScript(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'script-1',
    name: 'Test Script',
    description: 'A test script',
    version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: '' },
    author: 'test-author',
    tags: ['tag1'],
    category: 'maintenance',
    platform: ['linux'],
    shell: 'bash',
    parameters: [],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    idempotent: true,
    run_pick: false,
    ...overrides,
  }
}

function makeRunRecord(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    run_id: 'run-1',
    tenant_id: 'root',
    created_by: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    status: 'running',
    script_ref: 'script-1',
    shell: 'bash',
    job_count: 3,
    completed_jobs: 1,
    failed_jobs: 0,
    ...overrides,
  }
}

function makeJobRecord(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    job_id: 'job-1',
    run_id: 'run-1',
    device_id: 'steward-1',
    execution_id: 'exec-1',
    status: 'completed',
    created_at: '2026-01-01T00:00:00Z',
    completed_at: '2026-01-01T00:01:00Z',
    output: 'ok',
    stderr: '',
    exit_code: 0,
    ...overrides,
  }
}

function makeBatchJob(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    ID: 'bjob-1',
    TenantID: 'root',
    Selector: 'name:web*',
    Status: 'completed',
    Targets: ['s-1', 's-2'],
    CreatedAt: '2026-01-01T00:00:00Z',
    UpdatedAt: '2026-01-01T00:01:00Z',
    InitiatedBy: 'admin',
    Steps: [
      {
        Index: 0,
        StewardIDs: ['s-1', 's-2'],
        Status: 'completed',
        StartedAt: '2026-01-01T00:00:10Z',
        CompletedAt: '2026-01-01T00:00:50Z',
        FailedIDs: [],
      },
    ],
    ...overrides,
  }
}

function makeSuccessResponse(data: unknown, status = 200) {
  return new Response(
    JSON.stringify({ data, timestamp: '2026-01-01T00:00:00Z' }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

// ── parseScriptMetadata ───────────────────────────────────────────────────────

describe('parseScriptMetadata — the run-pick view', () => {
  it('reads run_pick and leaves the administrator fields empty when they are absent', () => {
    const s = parseScriptMetadata({
      run_pick: true,
      id: 'script-1',
      name: 'Patch System',
      description: 'Apply OS patches',
      shell: 'bash',
      version: { major: 1, minor: 0, patch: 0 },
      parameters: [{ name: 'env', type: 'string', required: true, allowed_values: ['prod', 'dev'], description: 'Where' }],
    })
    expect(s).not.toBeNull()
    expect(s?.run_pick).toBe(true)
    expect(s?.author).toBe('')
    expect(s?.tags).toEqual([])
    expect(s?.platform).toEqual([])
    expect(s?.parameters).toEqual([
      expect.objectContaining({ name: 'env', type: 'string', required: true, allowed_values: ['prod', 'dev'], description: 'Where' }),
    ])
  })

  it('is not a run-pick view without run_pick', () => {
    expect(parseScriptMetadata(makeScript())?.run_pick).toBe(false)
  })
})

describe('parseScriptMetadata', () => {
  it('parses a valid script', () => {
    const s = parseScriptMetadata(makeScript())
    expect(s).not.toBeNull()
    expect(s!.id).toBe('script-1')
    expect(s!.name).toBe('Test Script')
    expect(s!.description).toBe('A test script')
    expect(s!.version?.major).toBe(1)
    expect(s!.shell).toBe('bash')
    expect(s!.idempotent).toBe(true)
  })

  it('returns null for non-object input', () => {
    expect(parseScriptMetadata(null)).toBeNull()
    expect(parseScriptMetadata('string')).toBeNull()
    expect(parseScriptMetadata(42)).toBeNull()
  })

  it('returns null when id is missing', () => {
    expect(parseScriptMetadata({ name: 'no-id' })).toBeNull()
  })

  it('coerces non-string fields to defaults', () => {
    const s = parseScriptMetadata({ id: 'x', name: 42, description: null, shell: false })
    expect(s!.name).toBe('')
    expect(s!.description).toBe('')
    expect(s!.shell).toBe('')
  })

  it('handles missing version gracefully', () => {
    const s = parseScriptMetadata({ id: 'x' })
    expect(s!.version).toBeNull()
  })

  it('handles missing parameters gracefully', () => {
    const s = parseScriptMetadata({ id: 'x' })
    expect(s!.parameters).toEqual([])
  })

  it('parses parameters with required and optional fields', () => {
    const s = parseScriptMetadata(
      makeScript({
        parameters: [
          { name: 'timeout', description: 'Timeout seconds', type: 'int', required: true },
          { name: 'env', type: 'string', required: false },
          { description: 'no-name-param' }, // should be skipped
        ],
      }),
    )
    expect(s!.parameters).toHaveLength(2)
    expect(s!.parameters[0]!.name).toBe('timeout')
    expect(s!.parameters[0]!.required).toBe(true)
    expect(s!.parameters[1]!.name).toBe('env')
    expect(s!.parameters[1]!.required).toBe(false)
  })
})

// ── parseScriptList ───────────────────────────────────────────────────────────

describe('parseScriptList', () => {
  it('parses a valid array of scripts', () => {
    const result = parseScriptList([makeScript(), makeScript({ id: 'script-2', name: 'Script 2' })])
    expect(result).toHaveLength(2)
    expect(result[0]!.id).toBe('script-1')
    expect(result[1]!.id).toBe('script-2')
  })

  it('returns empty array for empty input', () => {
    expect(parseScriptList([])).toEqual([])
  })

  it('throws on non-array input', () => {
    expect(() => parseScriptList(null)).toThrow('unexpected response shape')
    expect(() => parseScriptList({ scripts: [] })).toThrow('unexpected response shape')
  })

  it('skips items without an id', () => {
    const result = parseScriptList([makeScript(), { name: 'no-id' }])
    expect(result).toHaveLength(1)
  })
})

// ── parseRunRecord ────────────────────────────────────────────────────────────

describe('parseRunRecord', () => {
  it('parses a valid run record', () => {
    const r = parseRunRecord(makeRunRecord())
    expect(r).not.toBeNull()
    expect(r!.run_id).toBe('run-1')
    expect(r!.status).toBe('running')
    expect(r!.job_count).toBe(3)
    expect(r!.completed_jobs).toBe(1)
    expect(r!.failed_jobs).toBe(0)
  })

  it('returns null for non-object input', () => {
    expect(parseRunRecord(null)).toBeNull()
    expect(parseRunRecord('string')).toBeNull()
  })

  it('returns null when run_id is missing', () => {
    expect(parseRunRecord({ status: 'running' })).toBeNull()
  })

  it('reads the workflow execution that started the run, and empty strings on other runs', () => {
    const r = parseRunRecord({ run_id: 'r-1', workflow_execution_id: 'exec_1', workflow_name: 'script-run-s' })
    expect(r!.workflow_execution_id).toBe('exec_1')
    expect(r!.workflow_name).toBe('script-run-s')
    expect(parseRunRecord({ run_id: 'r-2' })!.workflow_execution_id).toBe('')
  })

  it('reads the signature kind and signer of a signed run, and empty strings on other runs', () => {
    const r = parseRunRecord({ run_id: 'r-1', signature_kind: 'passkey', signed_by: 'alice', signed_by_name: 'alice-name' })
    expect(r!.signed_by_name).toBe('alice-name')
    expect(r!.signature_kind).toBe('passkey')
    expect(r!.signed_by).toBe('alice')
    const unsigned = parseRunRecord({ run_id: 'r-2' })!
    expect(unsigned.signature_kind).toBe('')
    expect(unsigned.signed_by).toBe('')
    expect(unsigned.signed_by_name).toBe('')
  })

  it('coerces non-number fields to zero', () => {
    const r = parseRunRecord({ run_id: 'r-1', job_count: 'not-a-num', completed_jobs: null })
    expect(r!.job_count).toBe(0)
    expect(r!.completed_jobs).toBe(0)
  })
})

// ── parseRunList ──────────────────────────────────────────────────────────────

describe('parseRunList', () => {
  it('parses a valid array of runs', () => {
    const result = parseRunList([makeRunRecord(), makeRunRecord({ run_id: 'run-2' })])
    expect(result).toHaveLength(2)
    expect(result[0]!.run_id).toBe('run-1')
    expect(result[1]!.run_id).toBe('run-2')
  })

  it('throws on non-array input', () => {
    expect(() => parseRunList(null)).toThrow('unexpected response shape')
  })

  it('skips items without run_id', () => {
    const result = parseRunList([makeRunRecord(), { status: 'running' }])
    expect(result).toHaveLength(1)
  })
})

// ── parseJobRecord ────────────────────────────────────────────────────────────

describe('parseJobRecord', () => {
  it('parses a valid job record', () => {
    const j = parseJobRecord(makeJobRecord())
    expect(j).not.toBeNull()
    expect(j!.job_id).toBe('job-1')
    expect(j!.device_id).toBe('steward-1')
    expect(j!.status).toBe('completed')
    expect(j!.exit_code).toBe(0)
  })

  it('returns null for non-object or missing job_id', () => {
    expect(parseJobRecord(null)).toBeNull()
    expect(parseJobRecord({ device_id: 'x' })).toBeNull()
  })

  it('coerces non-string stderr to empty string', () => {
    const j = parseJobRecord({ job_id: 'j-1', stderr: 42 })
    expect(j!.stderr).toBe('')
  })

  it('has no exit code for a job without a result', () => {
    for (const status of ['pending', 'running', 'dispatched', 'cancelled', 'expired', 'no_result']) {
      const j = parseJobRecord(makeJobRecord({ status, exit_code: undefined }))
      expect(j!.status).toBe(status)
      expect(j!.exit_code).toBeNull()
    }
    expect(parseJobRecord(makeJobRecord({ status: 'expired', exit_code: 0 }))!.exit_code).toBeNull()
  })

  it('has no exit code for a record whose status is missing or unknown', () => {
    expect(parseJobRecord({ job_id: 'j-1', exit_code: 3 })!.exit_code).toBeNull()
    expect(parseJobRecord(makeJobRecord({ status: 'queued', exit_code: 3 }))!.exit_code).toBeNull()
  })

  it('reads the exit code of a job with a result', () => {
    const withoutExitCode: Record<string, unknown> = makeJobRecord({ status: 'completed' })
    delete withoutExitCode.exit_code
    expect('exit_code' in withoutExitCode).toBe(false)
    expect(parseJobRecord(withoutExitCode)!.exit_code).toBe(0)
    expect(parseJobRecord(makeJobRecord({ status: 'failed', exit_code: 7 }))!.exit_code).toBe(7)
    // A failed script that reported no exit code (it timed out), and a refused job.
    expect(parseJobRecord(makeJobRecord({ status: 'failed', exit_code: undefined }))!.exit_code).toBeNull()
    expect(parseJobRecord(makeJobRecord({ status: 'failed', exit_code: 1, result_code: 'refused' }))!.exit_code).toBeNull()
  })

  it('keeps result_detail', () => {
    const detailed = parseJobRecord(
      makeJobRecord({ status: 'expired', result_detail: 'expired, not run' }),
    )
    expect(detailed!.result_detail).toBe('expired, not run')
    expect(parseJobRecord(makeJobRecord())!.result_detail).toBe('')
    expect(parseJobRecord(makeJobRecord({ result_detail: 42 }))!.result_detail).toBe('')
  })
})

// ── parseJobList ──────────────────────────────────────────────────────────────

describe('parseJobList', () => {
  it('parses a valid array of jobs', () => {
    const result = parseJobList([makeJobRecord(), makeJobRecord({ job_id: 'job-2' })])
    expect(result).toHaveLength(2)
  })

  it('throws on non-array input', () => {
    expect(() => parseJobList(null)).toThrow('unexpected response shape')
  })
})

// ── parseBatchJob ─────────────────────────────────────────────────────────────

describe('parseBatchJob', () => {
  it('parses a valid batch job', () => {
    const j = parseBatchJob(makeBatchJob())
    expect(j).not.toBeNull()
    expect(j!.id).toBe('bjob-1')
    expect(j!.selector).toBe('name:web*')
    expect(j!.targets).toEqual(['s-1', 's-2'])
    expect(j!.status).toBe('completed')
  })

  it('returns null for non-object or missing id', () => {
    expect(parseBatchJob(null)).toBeNull()
    expect(parseBatchJob({ Selector: 'all' })).toBeNull()
  })

  it('reads PauseReason and ControlActions in the Go field names', () => {
    const j = parseBatchJob(
      makeBatchJob({
        Status: 'paused',
        PauseReason: 'operator',
        ControlActions: [
          { Action: 'pause', Actor: 'admin', At: '2026-01-01T00:02:00Z' },
          { Action: 'resume', Actor: 'ops-2', At: '2026-01-01T00:03:00Z' },
        ],
      }),
    )
    expect(j!.pause_reason).toBe('operator')
    expect(j!.control_actions).toEqual([
      { action: 'pause', actor: 'admin', at: '2026-01-01T00:02:00Z' },
      { action: 'resume', actor: 'ops-2', at: '2026-01-01T00:03:00Z' },
    ])
  })

  it('gives an empty reason and list for null or missing ControlActions', () => {
    const withNull = parseBatchJob(makeBatchJob({ PauseReason: '', ControlActions: null }))
    expect(withNull!.pause_reason).toBe('')
    expect(withNull!.control_actions).toEqual([])
    const missing = parseBatchJob(makeBatchJob())
    expect(missing!.pause_reason).toBe('')
    expect(missing!.control_actions).toEqual([])
  })

  it('drops a control action entry without an Action string', () => {
    const j = parseBatchJob(
      makeBatchJob({
        ControlActions: [
          null,
          'cancel',
          { Actor: 'admin', At: '2026-01-01T00:02:00Z' },
          { Action: 7, Actor: 'admin' },
          { Action: 'cancel', Actor: 'admin', At: '2026-01-01T00:04:00Z' },
        ],
      }),
    )
    expect(j!.control_actions).toEqual([
      { action: 'cancel', actor: 'admin', at: '2026-01-01T00:04:00Z' },
    ])
  })

  it('coerces non-array targets to empty array', () => {
    const j = parseBatchJob({ ID: 'j-1', Targets: 'not-an-array' })
    expect(j!.targets).toEqual([])
  })

  it("parses batch jobs in the controller's wire shape", () => {
    const wire = {
      ID: 'bjob-wire',
      TenantID: 'root',
      Selector: 'name:web*',
      Status: 'running',
      Targets: ['s-1', 's-2'],
      CreatedAt: '2026-01-01T00:00:00Z',
      InitiatedBy: 'admin',
      Steps: [
        {
          Index: 3,
          StewardIDs: ['s-1', 's-2'],
          Status: 'running',
          StartedAt: null,
          FailedIDs: ['s-2'],
        },
      ],
    }
    const list = parseBatchJobList([wire])
    expect(list).toHaveLength(1)
    const j = list[0]!
    expect(j.id).toBe(wire.ID)
    expect(j.selector).toBe(wire.Selector)
    expect(j.status).toBe(wire.Status)
    expect(j.targets).toEqual(wire.Targets)
    expect(j.steps[0]!.index).toBe(3)
    expect(j.steps[0]!.steward_ids).toEqual(['s-1', 's-2'])
    expect(j.steps[0]!.failed_ids).toEqual(['s-2'])
    expect(j.steps[0]!.started_at).toBe('')
  })

  it('drops a record that has only lowercase keys', () => {
    expect(parseBatchJob(JSON.parse('{"id":"bjob-1","status":"running"}'))).toBeNull()
  })

  it('coerces null Steps and Targets to empty arrays', () => {
    const j = parseBatchJob({ ID: 'j-1', Steps: null, Targets: null })
    expect(j!.steps).toEqual([])
    expect(j!.targets).toEqual([])
  })

  it('parses the rollback job ID of a step', () => {
    const j = parseBatchJob({ ID: 'j-1', Steps: [{ Index: 0, RollbackJobID: 'rb-123' }] })
    expect(j!.steps[0]!.rollback_job_id).toBe('rb-123')
  })

  it('defaults the rollback job ID to empty when the key is absent', () => {
    const j = parseBatchJob({ ID: 'j-1', Steps: [{ Index: 0 }] })
    expect(j!.steps[0]!.rollback_job_id).toBe('')
  })

  it('coerces a non-string rollback job ID to empty', () => {
    const j = parseBatchJob({
      ID: 'j-1',
      Steps: [
        { Index: 0, RollbackJobID: 7 },
        { Index: 1, RollbackJobID: null },
        { Index: 2, RollbackJobID: { id: 'rb-1' } },
      ],
    })
    expect(j!.steps.map((s) => s.rollback_job_id)).toEqual(['', '', ''])
  })

  it('coerces null step slices and times, drops non-string members and non-object steps', () => {
    const j = parseBatchJob({
      ID: 'j-1',
      Targets: ['a', 1, null],
      Steps: [
        'nope',
        null,
        { Index: 'x', StewardIDs: null, FailedIDs: null, StartedAt: null, CompletedAt: null },
        { Index: 2, StewardIDs: ['s-1', 7, {}], FailedIDs: [false, 's-1'] },
      ],
    })
    expect(j!.targets).toEqual(['a'])
    expect(j!.steps).toHaveLength(2)
    expect(j!.steps[0]).toEqual({
      index: 0,
      steward_ids: [],
      status: '',
      started_at: '',
      completed_at: '',
      failed_ids: [],
      rollback_job_id: '',
    })
    expect(j!.steps[1]!.steward_ids).toEqual(['s-1'])
    expect(j!.steps[1]!.failed_ids).toEqual(['s-1'])
  })
})

// ── parseBatchJobList ─────────────────────────────────────────────────────────

describe('parseBatchJobList', () => {
  it('parses a valid array', () => {
    const result = parseBatchJobList([makeBatchJob(), makeBatchJob({ ID: 'bjob-2' })])
    expect(result).toHaveLength(2)
  })

  it('throws on non-array input', () => {
    expect(() => parseBatchJobList(null)).toThrow('unexpected response shape')
  })
})

// ── useScriptList ─────────────────────────────────────────────────────────────

describe('useScriptList', () => {
  it('starts in loading state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useScriptList())
    expect(result.current.loading).toBe(true)
    expect(result.current.scripts).toEqual([])
    expect(result.current.error).toBeNull()
  })

  it('returns parsed scripts on success', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([makeScript()]))
    const { result } = renderHook(() => useScriptList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.scripts).toHaveLength(1)
    expect(result.current.scripts[0]!.id).toBe('script-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([], 503))
    const { result } = renderHook(() => useScriptList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('503')
    expect(result.current.scripts).toEqual([])
  })

  it('refetches when retry is called', async () => {
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([], 500))
    const { result } = renderHook(() => useScriptList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).not.toBeNull()

    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeScript()]))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.scripts).toHaveLength(1)
    expect(result.current.error).toBeNull()
  })
})

// ── useRunList ────────────────────────────────────────────────────────────────

describe('useRunList', () => {
  it('starts in loading state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useRunList())
    expect(result.current.loading).toBe(true)
    expect(result.current.runs).toEqual([])
  })

  it('returns parsed runs on success', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([makeRunRecord()]))
    const { result } = renderHook(() => useRunList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.runs).toHaveLength(1)
    expect(result.current.runs[0]!.run_id).toBe('run-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([], 500))
    const { result } = renderHook(() => useRunList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('500')
  })

  it('refetches when retry is called', async () => {
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([], 500))
    const { result } = renderHook(() => useRunList())
    await waitFor(() => expect(result.current.loading).toBe(false))

    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeRunRecord()]))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.runs).toHaveLength(1)
    expect(result.current.error).toBeNull()
  })
})

// ── useRunStatus — polling to terminal state [REQUIRED] ───────────────────────

// A request whose answer the test gives itself, later than the poll interval.
function heldResponse() {
  let answer: (response: Response) => void = () => {}
  const promise = new Promise<Response>((resolve) => {
    answer = resolve
  })
  return { promise, answer: (response: Response) => answer(response) }
}

describe('useRunStatus', () => {
  it('returns null run and not-loading when runId is null', () => {
    const { result } = renderHook(() => useRunStatus(null))
    expect(result.current.run).toBeNull()
    expect(result.current.loading).toBe(false)
    expect(result.current.error).toBeNull()
  })

  it('starts loading when runId is provided', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useRunStatus('run-1'))
    expect(result.current.loading).toBe(true)
  })

  it('returns parsed run on success', async () => {
    fetchMock.mockResolvedValue(
      makeSuccessResponse(makeRunRecord({ status: 'completed' })),
    )
    const { result } = renderHook(() => useRunStatus('run-1'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.run?.run_id).toBe('run-1')
    expect(result.current.run?.status).toBe('completed')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse({}, 404))
    const { result } = renderHook(() => useRunStatus('run-bad'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('404')
  })

  it('polls to a terminal state then stops [REQUIRED]', async () => {
    // shouldAdvanceTime lets waitFor's internal setTimeout tick with real time
    // while vi.advanceTimersByTimeAsync() still controls the poll interval explicitly
    vi.useFakeTimers({ shouldAdvanceTime: true })

    // First fetch: run is still in progress
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )

    const { result } = renderHook(() => useRunStatus('run-poll'))

    await waitFor(() => expect(result.current.run?.status).toBe('running'))
    expect(fetchMock).toHaveBeenCalledTimes(1)

    // Second fetch: terminal state
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'completed' })),
    )

    // Fire the poll interval timer and flush resulting Promises
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })

    await waitFor(() => expect(result.current.run?.status).toBe('completed'))
    expect(fetchMock).toHaveBeenCalledTimes(2)

    // After terminal state, no more fetches should be made even if time advances
    const callCountAfterTerminal = fetchMock.mock.calls.length
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(callCountAfterTerminal)
  })

  it('polls until "failed" terminal state', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-fail', status: 'pending' })),
    )
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-fail', status: 'failed' })),
    )

    const { result } = renderHook(() => useRunStatus('run-fail'))

    await waitFor(() => expect(result.current.run?.status).toBe('pending'))

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.run?.status).toBe('failed'))
    expect(RUN_TERMINAL.has('failed')).toBe(true)
  })

  it('keeps the last run while the next poll is in flight', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    const { result } = renderHook(() => useRunStatus('run-poll'))
    await waitFor(() => expect(result.current.run?.status).toBe('running'))

    let answer: (response: Response) => void = () => {}
    fetchMock.mockReturnValueOnce(
      new Promise<Response>((resolve) => {
        answer = resolve
      }),
    )
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(result.current.run?.status).toBe('running')
    expect(result.current.loading).toBe(false)

    await act(async () => {
      answer(makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'completed' })))
    })
    await waitFor(() => expect(result.current.run?.status).toBe('completed'))
  })

  it('keeps the last run and reports the error when a poll fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    const { result } = renderHook(() => useRunStatus('run-poll'))
    await waitFor(() => expect(result.current.run?.status).toBe('running'))

    fetchMock.mockResolvedValueOnce(makeSuccessResponse({}, 502))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.error).toContain('502'))
    expect(result.current.run?.status).toBe('running')

    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'completed' })),
    )
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.run?.status).toBe('completed'))
    expect(result.current.error).toBeNull()
  })

  it('uses an answer that is slower than the poll interval', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    const { result } = renderHook(() => useRunStatus('run-poll'))
    await waitFor(() => expect(result.current.run?.status).toBe('running'))

    const second = heldResponse()
    fetchMock.mockReturnValueOnce(second.promise)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 2 + 500)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    await act(async () => {
      second.answer(
        makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'completed' })),
      )
      await vi.advanceTimersByTimeAsync(0)
    })
    await waitFor(() => expect(result.current.run?.status).toBe('completed'))

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('starts no new request while one is in flight', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    const { result } = renderHook(() => useRunStatus('run-poll'))
    await waitFor(() => expect(result.current.run?.status).toBe('running'))

    const second = heldResponse()
    fetchMock.mockReturnValueOnce(second.promise)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    await act(async () => {
      second.answer(
        makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
      )
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL - 1000)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000)
    })
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  it('asks again after a body that is not a run', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse({ status: 'completed' }))
    const { result } = renderHook(() => useRunStatus('run-poll'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(result.current.run).toBeNull()
    expect(result.current.loading).toBe(true)

    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'completed' })),
    )
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.run?.status).toBe('completed'))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('stops polling when unmounted with a poll pending', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
    )
    const { result, unmount } = renderHook(() => useRunStatus('run-poll'))
    await waitFor(() => expect(result.current.run?.status).toBe('running'))
    unmount()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('does not poll after an answer that arrives after unmount', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const first = heldResponse()
    fetchMock.mockReturnValueOnce(first.promise)
    const { unmount } = renderHook(() => useRunStatus('run-poll'))
    expect(fetchMock).toHaveBeenCalledTimes(1)
    unmount()
    await act(async () => {
      first.answer(
        makeSuccessResponse(makeRunRecord({ run_id: 'run-poll', status: 'running' })),
      )
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('shows nothing of the previous run after the run ID changes', async () => {
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse(makeRunRecord({ run_id: 'run-a', status: 'completed' })),
    )
    const { result, rerender } = renderHook(({ id }) => useRunStatus(id), {
      initialProps: { id: 'run-a' },
    })
    await waitFor(() => expect(result.current.run?.run_id).toBe('run-a'))

    fetchMock.mockReturnValueOnce(new Promise(() => {}))
    rerender({ id: 'run-b' })
    expect(result.current.run).toBeNull()
    expect(result.current.loading).toBe(true)
  })

  it('all terminal states are in RUN_TERMINAL', () => {
    expect(RUN_TERMINAL.has('completed')).toBe(true)
    expect(RUN_TERMINAL.has('failed')).toBe(true)
    expect(RUN_TERMINAL.has('cancelled')).toBe(true)
    expect(RUN_TERMINAL.has('running')).toBe(false)
    expect(RUN_TERMINAL.has('pending')).toBe(false)
  })
})

// ── useRunJobs ────────────────────────────────────────────────────────────────

describe('useRunJobs', () => {
  it('returns empty and not-loading when runId is null', () => {
    const { result } = renderHook(() => useRunJobs(null, false))
    expect(result.current.jobs).toEqual([])
    expect(result.current.loading).toBe(false)
  })

  it('starts loading when runId is provided', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useRunJobs('run-1', false))
    expect(result.current.loading).toBe(true)
  })

  it('returns parsed jobs on success', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([makeJobRecord()]))
    const { result } = renderHook(() => useRunJobs('run-1', false))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.jobs).toHaveLength(1)
    expect(result.current.jobs[0]!.job_id).toBe('job-1')
    expect(result.current.error).toBeNull()
  })

  it('keeps the last jobs while the next poll is in flight', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeJobRecord()]))
    const { result } = renderHook(() => useRunJobs('run-1', false))
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))

    let answer: (response: Response) => void = () => {}
    fetchMock.mockReturnValueOnce(
      new Promise<Response>((resolve) => {
        answer = resolve
      }),
    )
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(result.current.jobs).toHaveLength(1)
    expect(result.current.loading).toBe(false)

    await act(async () => {
      answer(
        makeSuccessResponse([makeJobRecord(), makeJobRecord({ job_id: 'job-2', device_id: 's-2' })]),
      )
    })
    await waitFor(() => expect(result.current.jobs).toHaveLength(2))
  })

  it('keeps the last jobs and reports the error when a poll fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeJobRecord()]))
    const { result } = renderHook(() => useRunJobs('run-1', false))
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))

    fetchMock.mockResolvedValueOnce(makeSuccessResponse({}, 502))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.error).toContain('502'))
    expect(result.current.jobs).toHaveLength(1)
  })

  it('fetches the jobs once more when the run turns terminal', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse([makeJobRecord({ status: 'running', output: '' })]),
    )
    const { result, rerender } = renderHook(({ terminal }) => useRunJobs('run-1', terminal), {
      initialProps: { terminal: false },
    })
    await waitFor(() => expect(result.current.jobs[0]?.status).toBe('running'))
    expect(fetchMock).toHaveBeenCalledTimes(1)

    fetchMock.mockResolvedValueOnce(
      makeSuccessResponse([makeJobRecord({ status: 'completed', output: 'done' })]),
    )
    rerender({ terminal: true })
    await waitFor(() => expect(result.current.jobs[0]?.status).toBe('completed'))
    expect(result.current.jobs[0]?.output).toBe('done')
    expect(fetchMock).toHaveBeenCalledTimes(2)

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('uses an answer that is slower than the poll interval', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const first = heldResponse()
    fetchMock.mockReturnValueOnce(first.promise)
    const { result } = renderHook(() => useRunJobs('run-1', false))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 2 + 500)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(result.current.loading).toBe(true)

    await act(async () => {
      first.answer(makeSuccessResponse([makeJobRecord()]))
      await vi.advanceTimersByTimeAsync(0)
    })
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))
    expect(result.current.jobs[0]!.job_id).toBe('job-1')
  })

  it('asks again after a failed poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse({}, 502))
    const { result } = renderHook(() => useRunJobs('run-1', false))
    await waitFor(() => expect(result.current.error).toContain('502'))

    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeJobRecord()]))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))
    expect(result.current.error).toBeNull()
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('does not ask again after a failed request for a finished run', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse({}, 502))
    const { result } = renderHook(() => useRunJobs('run-1', true))
    await waitFor(() => expect(result.current.error).toContain('502'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('asks again at once when the run turns terminal while a request is in flight', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const stale = heldResponse()
    fetchMock.mockReturnValueOnce(stale.promise)
    const { result, rerender } = renderHook(({ terminal }) => useRunJobs('run-1', terminal), {
      initialProps: { terminal: false },
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)

    const last = heldResponse()
    fetchMock.mockReturnValueOnce(last.promise)
    rerender({ terminal: true })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    await act(async () => {
      stale.answer(makeSuccessResponse([makeJobRecord({ status: 'running', output: '' })]))
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(result.current.jobs).toEqual([])
    expect(result.current.loading).toBe(true)

    await act(async () => {
      last.answer(makeSuccessResponse([makeJobRecord({ status: 'completed', output: 'done' })]))
      await vi.advanceTimersByTimeAsync(0)
    })
    await waitFor(() => expect(result.current.jobs[0]?.status).toBe('completed'))

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('stops polling when unmounted with a poll pending', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeJobRecord()]))
    const { result, unmount } = renderHook(() => useRunJobs('run-1', false))
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))
    unmount()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('shows no jobs of the previous run after the run ID changes', async () => {
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeJobRecord()]))
    const { result, rerender } = renderHook(({ id }) => useRunJobs(id, true), {
      initialProps: { id: 'run-a' },
    })
    await waitFor(() => expect(result.current.jobs).toHaveLength(1))

    fetchMock.mockReturnValueOnce(new Promise(() => {}))
    rerender({ id: 'run-b' })
    expect(result.current.jobs).toEqual([])
    expect(result.current.loading).toBe(true)
  })

  it('does not start polling when isRunTerminal is true', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockResolvedValue(makeSuccessResponse([makeJobRecord()]))

    const { result } = renderHook(() => useRunJobs('run-1', true))
    await waitFor(() => expect(result.current.loading).toBe(false))

    const callCountAfterInitial = fetchMock.mock.calls.length
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    // Only the initial fetch should have fired
    expect(fetchMock).toHaveBeenCalledTimes(callCountAfterInitial)
  })
})

// ── useJobList ────────────────────────────────────────────────────────────────

describe('useJobList', () => {
  it('starts in loading state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useJobList())
    expect(result.current.loading).toBe(true)
    expect(result.current.jobs).toEqual([])
  })

  it('returns parsed batch jobs on success', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([makeBatchJob()]))
    const { result } = renderHook(() => useJobList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.jobs).toHaveLength(1)
    expect(result.current.jobs[0]!.id).toBe('bjob-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse([], 503))
    const { result } = renderHook(() => useJobList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('503')
  })

  it('refetches when retry is called', async () => {
    fetchMock.mockResolvedValueOnce(makeSuccessResponse([], 500))
    const { result } = renderHook(() => useJobList())
    await waitFor(() => expect(result.current.loading).toBe(false))

    fetchMock.mockResolvedValueOnce(makeSuccessResponse([makeBatchJob()]))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.jobs).toHaveLength(1)
    expect(result.current.error).toBeNull()
  })
})

// ── useBatchJob ───────────────────────────────────────────────────────────────

describe('useBatchJob', () => {
  function routed(statuses: string[]) {
    let n = 0
    fetchMock.mockImplementation(() => {
      const status = statuses[Math.min(n, statuses.length - 1)]!
      n++
      return Promise.resolve(makeSuccessResponse(makeBatchJob({ Status: status })))
    })
  }

  it('makes no request for a null job ID', () => {
    const { result } = renderHook(() => useBatchJob(null))
    expect(result.current.job).toBeNull()
    expect(result.current.loading).toBe(false)
    expect(result.current.error).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('returns the parsed job and requests the encoded job path', async () => {
    routed(['completed'])
    const { result } = renderHook(() => useBatchJob('job/1'))
    expect(result.current.loading).toBe(true)
    await waitFor(() => expect(result.current.job?.id).toBe('bjob-1'))
    expect(result.current.loading).toBe(false)
    expect(result.current.error).toBeNull()
    expect(String(fetchMock.mock.calls[0]![0])).toMatch(/\/api\/v1\/jobs\/job%2F1$/)
  })

  it('surfaces a non-ok status', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({}, 404)))
    const { result } = renderHook(() => useBatchJob('bjob-9'))
    await waitFor(() => expect(result.current.error).toBe('GET /api/v1/jobs/bjob-9 — 404'))
    expect(result.current.job).toBeNull()
    expect(result.current.loading).toBe(false)
  })

  it('reports an unexpected response shape', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({ Status: 'running' })))
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.error).toBe('unexpected response shape'))
  })

  it('polls again while running and keeps the job during the poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    routed(['running'])
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.job?.status).toBe('running'))
    expect(fetchMock).toHaveBeenCalledTimes(1)

    fetchMock.mockImplementation(() => new Promise(() => {}))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(result.current.job).not.toBeNull()
    expect(result.current.loading).toBe(false)
  })

  it('stops polling once a completed answer arrives', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    routed(['pending', 'completed'])
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.job?.status).toBe('pending'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.job?.status).toBe('completed'))
    const calls = fetchMock.mock.calls.length
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(calls)
  })

  it('does not poll for a paused job', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    routed(['paused'])
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.job?.status).toBe('paused'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(BATCH_JOB_ACTIVE.has('paused')).toBe(false)
  })

  it('keeps the last job and sets error when a poll fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    routed(['running'])
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.job?.status).toBe('running'))

    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({}, 500)))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.error).toBe('GET /api/v1/jobs/bjob-1 — 500'))
    expect(result.current.job?.status).toBe('running')

    routed(['running'])
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.error).toBeNull())
  })

  it('uses an answer that is slower than the poll interval', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    let answer: (response: Response) => void = () => {}
    fetchMock.mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          answer = resolve
        }),
    )
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 2)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(result.current.loading).toBe(true)

    await act(async () => {
      answer(makeSuccessResponse(makeBatchJob({ Status: 'running' })))
      await vi.advanceTimersByTimeAsync(0)
    })
    await waitFor(() => expect(result.current.job?.status).toBe('running'))
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('keeps trying after a failed first request', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({}, 503)))
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.error).toBe('GET /api/v1/jobs/bjob-1 — 503'))
    expect(result.current.job).toBeNull()

    routed(['completed'])
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.job?.status).toBe('completed'))
    expect(result.current.error).toBeNull()
  })

  it('does not ask again after a 404', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({}, 404)))
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.error).toBe('GET /api/v1/jobs/bjob-1 — 404'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('does not ask again after a body that is not a job', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.resolve(makeSuccessResponse({ Status: 'running' })))
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.error).toBe('unexpected response shape'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('asks again after a network failure', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.reject(new TypeError('Failed to fetch')))
    const { result } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.error).toBe('Failed to fetch'))

    routed(['completed'])
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    await waitFor(() => expect(result.current.job?.status).toBe('completed'))
  })

  it('stops polling when unmounted with a poll pending', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    routed(['running'])
    const { result, unmount } = renderHook(() => useBatchJob('bjob-1'))
    await waitFor(() => expect(result.current.job?.status).toBe('running'))
    unmount()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('does not poll after an answer that arrives after unmount', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    let answer: (response: Response) => void = () => {}
    fetchMock.mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          answer = resolve
        }),
    )
    const { unmount } = renderHook(() => useBatchJob('bjob-1'))
    unmount()
    await act(async () => {
      answer(makeSuccessResponse(makeBatchJob({ Status: 'running' })))
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL * 3)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('ignores a late answer for the previous job ID', async () => {
    const answers: Array<(response: Response) => void> = []
    fetchMock.mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          answers.push(resolve)
        }),
    )
    const { result, rerender } = renderHook(({ id }) => useBatchJob(id), {
      initialProps: { id: 'bjob-1' },
    })
    rerender({ id: 'bjob-2' })
    expect(answers).toHaveLength(2)
    await act(async () => {
      answers[0]!(makeSuccessResponse(makeBatchJob({ ID: 'bjob-1' })))
      await Promise.resolve()
    })
    expect(result.current.job).toBeNull()
    expect(result.current.loading).toBe(true)

    await act(async () => {
      answers[1]!(makeSuccessResponse(makeBatchJob({ ID: 'bjob-2' })))
    })
    await waitFor(() => expect(result.current.job?.id).toBe('bjob-2'))
  })

  it('does not return the old job for a new job ID', async () => {
    routed(['completed'])
    const { result, rerender } = renderHook(({ id }) => useBatchJob(id), {
      initialProps: { id: 'bjob-1' },
    })
    await waitFor(() => expect(result.current.job?.id).toBe('bjob-1'))
    fetchMock.mockImplementation(() => new Promise(() => {}))
    rerender({ id: 'bjob-2' })
    expect(result.current.job).toBeNull()
    expect(result.current.loading).toBe(true)
  })
})

// ── setPrivilege (Issue #5447) ───────────────────────────────────────────────

describe('useScripts setPrivilege', () => {
  it('sends the exact body', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse({ script_id: 'script-1' }))
    await setPrivilege('script-1', {
      param_platform_bindings: { target: 'linux' },
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]!
    expect(String(url)).toBe('/api/v1/scripts/script-1/privilege')
    expect(init?.method).toBe('PUT')
    expect(JSON.parse(String(init?.body))).toEqual({
      param_platform_bindings: { target: 'linux' },
    })
    expect(Object.keys(JSON.parse(String(init?.body)))).not.toContain('required_api_scope')
  })

  it('url-encodes the script id', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse({}))
    await setPrivilege('a/b', { param_platform_bindings: {} })
    expect(String(fetchMock.mock.calls[0]![0])).toBe('/api/v1/scripts/a%2Fb/privilege')
  })

  it('throws the server message verbatim on a non-ok response', async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: 'INVALID_REQUEST', message: 'bad platform "amiga"' } }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    await expect(
      setPrivilege('script-1', { param_platform_bindings: { p: 'amiga' } }),
    ).rejects.toThrow('bad platform "amiga"')
  })
})

// ── per-version permissions (Issue #6900) ────────────────────────────────────

function makePerms(overrides: Record<string, unknown> = {}) {
  return {
    script_id: 'script-1',
    version: '1.2.3',
    state: 'edited',
    items: ['steward:read-dna'],
    basic_set: [],
    effective: ['steward:read-dna'],
    set_by: 'alice',
    set_at: '2026-01-01T00:00:00Z',
    revision: 4,
    approval_hash: 'hash-1',
    ...overrides,
  }
}

function errorResponse(status: number, code: string, message: string) {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('parseVersionPermissions', () => {
  it('parses a valid record', () => {
    expect(parseVersionPermissions(makePerms())).toMatchObject({ revision: 4, set_by: 'alice' })
  })

  it('omits set_by and set_at when absent', () => {
    const rec = parseVersionPermissions(makePerms({ set_by: undefined, set_at: undefined }))
    expect(rec).not.toBeNull()
    expect(rec).not.toHaveProperty('set_by')
  })

  it.each([
    ['null', null],
    ['bad state', makePerms({ state: 'weird' })],
    ['non-array items', makePerms({ items: 'a' })],
    ['non-string item', makePerms({ items: [1] })],
    ['missing basic_set', makePerms({ basic_set: undefined })],
    ['negative revision', makePerms({ revision: -1 })],
    ['string revision', makePerms({ revision: '4' })],
    ['missing approval_hash', makePerms({ approval_hash: undefined })],
    ['non-string set_by', makePerms({ set_by: 5 })],
  ])('rejects %s', (_name, value) => {
    expect(parseVersionPermissions(value)).toBeNull()
  })
})

describe('useScripts version permissions', () => {
  it('GETs the encoded path and parses the record', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse(makePerms()))
    const rec = await getVersionPermissions('a/b', '1.0.0-rc.1')
    expect(String(fetchMock.mock.calls[0]![0])).toBe(
      '/api/v1/scripts/a%2Fb/versions/1.0.0-rc.1/permissions',
    )
    expect(rec.state).toBe('edited')
  })

  it('rejects a malformed success body', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse({ state: 'edited' }))
    await expect(getVersionPermissions('script-1', '1.2.3')).rejects.toThrow('unexpected response shape')
  })

  it('PUTs items, approval_hash and revision', async () => {
    fetchMock.mockResolvedValue(makeSuccessResponse(makePerms({ items: [] })))
    await setVersionPermissions('script-1', '1.2.3', { items: [], approval_hash: 'hash-1', revision: 4 })
    const [url, init] = fetchMock.mock.calls[0]!
    expect(String(url)).toBe('/api/v1/scripts/script-1/versions/1.2.3/permissions')
    expect(init?.method).toBe('PUT')
    expect(JSON.parse(String(init?.body))).toEqual({ items: [], approval_hash: 'hash-1', revision: 4 })
  })

  it('throws the server message with the status on 409', async () => {
    fetchMock.mockResolvedValue(errorResponse(409, 'PERMISSIONS_CHANGED', 'someone else edited it'))
    await expect(
      setVersionPermissions('script-1', '1.2.3', { items: [], approval_hash: 'h', revision: 1 }),
    ).rejects.toMatchObject({ message: 'someone else edited it', status: 409 })
  })
})

// ── cancelRun ────────────────────────────────────────────────────────────────

describe('useScripts cancelRun', () => {
  it('cancelRun sends DELETE', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(makeSuccessResponse({ cancelled: true })),
    )
    await expect(cancelRun('run-1')).resolves.toBeUndefined()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]!
    expect(String(url)).toBe('/api/v1/runs/run-1')
    expect(init?.method).toBe('DELETE')

    await cancelRun('run/1 x')
    expect(String(fetchMock.mock.calls[1]![0])).toBe('/api/v1/runs/run%2F1%20x')

    fetchMock.mockImplementation(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            error: { code: 'ALREADY_TERMINAL', message: 'Run is already in a terminal state' },
          }),
          { status: 409, headers: { 'Content-Type': 'application/json' } },
        ),
      ),
    )
    const rejection = cancelRun('run-1')
    await expect(rejection).rejects.toBeInstanceOf(Error)
    await expect(rejection).rejects.toHaveProperty('message', 'Run is already in a terminal state')
  })

  it('falls back to the status code when the error body is not JSON', async () => {
    fetchMock.mockResolvedValue(new Response('upstream exploded', { status: 500 }))
    await expect(cancelRun('run-1')).rejects.toThrow('Cancel failed — 500')
  })

  it('accepts the string form of the error field', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: 'boom' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    await expect(cancelRun('run-1')).rejects.toThrow('boom')
  })
})

describe('formatScriptVersion', () => {
  it('returns null when there is no version', () => {
    expect(formatScriptVersion(null)).toBeNull()
  })
  it('includes prerelease and omits build metadata', () => {
    expect(
      formatScriptVersion({ major: 1, minor: 2, patch: 3, prerelease: 'rc.1', build_meta: 'b7' }),
    ).toBe('1.2.3-rc.1')
    expect(
      formatScriptVersion({ major: 1, minor: 0, patch: 0, prerelease: '', build_meta: 'x' }),
    ).toBe('1.0.0')
  })
})

// ── Run now through the one-step workflow (Epic #6900) ────────────────────────

const RW = { state: 'published', workflow_id: 'script-run-s 1', workflow_version: '1.0.0', content_hash: 'h' }

describe('parseScriptRunWorkflow', () => {
  it('parses each state', () => {
    for (const state of ['published', 'unpublished']) {
      expect(parseScriptRunWorkflow({ ...RW, state })?.state).toBe(state)
    }
  })

  it('refuses an unknown state or a malformed field', () => {
    expect(parseScriptRunWorkflow({ ...RW, state: 'ready' })).toBeNull()
    expect(parseScriptRunWorkflow({ ...RW, state: 'stale' })).toBeNull()
    expect(parseScriptRunWorkflow({ ...RW, content_hash: 1 })).toBeNull()
    expect(parseScriptRunWorkflow(null)).toBeNull()
  })
})

describe('getScriptRunWorkflow', () => {
  it('reads the escaped path and checks the answer names the workflow version asked for', async () => {
    fetchMock.mockResolvedValueOnce(makeSuccessResponse(RW))
    await expect(getScriptRunWorkflow('s 1', '1.0.0')).resolves.toEqual(RW)
    expect(String(fetchMock.mock.calls[0]![0])).toBe('/api/v1/scripts/s%201/versions/1.0.0/run-workflow')

    fetchMock.mockResolvedValueOnce(makeSuccessResponse({ ...RW, workflow_id: 'script-run-other' }))
    await expect(getScriptRunWorkflow('s 1', '1.0.0')).rejects.toThrow('another workflow version')
  })
})

describe('startScriptRun', () => {
  it('posts the exact version, the content hash read, the targets and param_<name> inputs and returns the execution', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ execution_id: 'exec_9' }), { status: 202, headers: { 'Content-Type': 'application/json' } }),
    )
    const proof = {
      nonce: 'n1',
      expires_at: '2026-10-21T10:03:00Z',
      targets: ['steward-1'],
      webauthn: { authenticator_data: 'a', client_data_json: 'c', signature: 's', credential_id: 'i' },
    }
    const id = await startScriptRun({ ...RW, state: 'published' } as never, 'tag:prod', { env: 'prod' }, proof)
    expect(id).toBe('exec_9')
    const [path, init] = fetchMock.mock.calls[0]!
    expect(path).toBe('/api/v1/workflows/script-run-s%201/execute')
    expect(JSON.parse(String(init!.body))).toEqual({
      variables: {},
      version: '1.0.0',
      content_hash: 'h',
      inputs: { param_env: 'prod', targets: 'tag:prod' },
      run_signature: proof,
    })
  })
})

describe('awaitScriptRunId', () => {
  const exec = (body: Record<string, unknown>) =>
    new Response(JSON.stringify({ id: 'exec_9', ...body }), { status: 200, headers: { 'Content-Type': 'application/json' } })

  it('returns the run the execution names', async () => {
    fetchMock.mockResolvedValueOnce(exec({ status: 'running', variables: {} }))
    fetchMock.mockResolvedValueOnce(exec({ status: 'running', variables: { run_id: 'run-9' } }))
    await expect(awaitScriptRunId('script-run-s', 'exec_9', '', 1, 1000)).resolves.toBe('run-9')
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(String(fetchMock.mock.calls[0]![0])).toBe('/api/v1/workflows/script-run-s/executions/exec_9')
  })

  it('reads the execution in the run tenant named', async () => {
    fetchMock.mockResolvedValueOnce(exec({ status: 'running', variables: { run_id: 'run-9' } }))
    await expect(awaitScriptRunId('script-run-s', 'exec_9', 'client 1', 1, 1000)).resolves.toBe('run-9')
    expect(String(fetchMock.mock.calls[0]![0])).toBe('/api/v1/workflows/script-run-s/executions/exec_9?tenant=client%201')
  })

  it('an execution that ends without a run is an error naming why', async () => {
    fetchMock.mockResolvedValueOnce(exec({ status: 'failed', error: 'stale script', variables: {} }))
    await expect(awaitScriptRunId('script-run-s', 'exec_9', '', 1, 1000)).rejects.toThrow('The run did not start: stale script')
  })

  it('is bounded', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(exec({ status: 'running', variables: {} })))
    await expect(awaitScriptRunId('script-run-s', 'exec_9', '', 1, 5)).rejects.toThrow('has not started its run')
  })
})
