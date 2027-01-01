// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The input step of the publish form: the script's metadata, its parameters and
 * the three files. The values live in PublishPanel, so they survive the review
 * step. Every value renders as a JSX text node or an input value.
 */
import { useId, type ReactNode } from 'react'
import PublishParameters from './PublishParameters.tsx'
import {
  PUBLISH_ALGORITHMS,
  PUBLISH_PLATFORMS,
  PUBLISH_SHELLS,
  type PublishForm,
} from './publishScript.ts'

export type PublishChange = (patch: Partial<PublishForm>) => void

export function Field({
  label,
  hint,
  children,
}: {
  label: string
  hint?: string
  children: (props: { id: string; 'aria-describedby'?: string }) => ReactNode
}) {
  const id = useId()
  const hintId = `${id}-hint`
  return (
    <div className="cfg-push-field">
      <label className="cfg-push-label" htmlFor={id}>
        {label}
      </label>
      {children({ id, 'aria-describedby': hint === undefined ? undefined : hintId })}
      {hint !== undefined && (
        <span className="mut" id={hintId}>
          {hint}
        </span>
      )}
    </div>
  )
}

export function TextField({
  label,
  value,
  hint,
  className,
  onValue,
}: {
  label: string
  value: string
  hint?: string
  className?: 'wide'
  onValue: (value: string) => void
}) {
  return (
    <Field label={label} hint={hint}>
      {(props) => (
        <input
          {...props}
          className={className === undefined ? 'mono2' : `mono2 ${className}`}
          value={value}
          onChange={(e) => onValue(e.target.value)}
        />
      )}
    </Field>
  )
}

function FileField({
  label,
  hint,
  file,
  removeLabel,
  onPick,
}: {
  label: string
  hint?: string
  file: File | null
  /** Offers to drop the choice. */
  removeLabel?: string
  onPick: (file: File | null) => void
}) {
  return (
    <Field label={label} hint={hint}>
      {(props) => (
        <div className="cfg-push-row">
          <input
            {...props}
            type="file"
            onChange={(e) => {
              const picked = e.target.files?.[0]
              // Cleared, so that picking the same file again (after an edit) is a change.
              e.target.value = ''
              if (picked !== undefined) onPick(picked)
            }}
          />
          {file !== null && (
            <span className="mono2 publish-chosen">
              Chosen: {file.name} ({file.size} bytes)
            </span>
          )}
          {file !== null && removeLabel !== undefined && (
            <button type="button" className="cfg-btn-secondary" onClick={() => onPick(null)}>
              {removeLabel}
            </button>
          )}
        </div>
      )}
    </Field>
  )
}

export default function PublishFields({
  form,
  listedVersion,
  onChange,
}: {
  form: PublishForm
  /** The listed version of the script this is a new version of; null for a new script. */
  listedVersion: string | null
  onChange: PublishChange
}) {
  function togglePlatform(platform: string, on: boolean) {
    const rest = form.platforms.filter((p) => p !== platform)
    onChange({ platforms: on ? [...rest, platform] : rest })
  }

  return (
    <>
      <div className="cfg-push-row">
        <TextField label="Script id" value={form.id} onValue={(id) => onChange({ id })} />
        <TextField
          label="Version"
          value={form.version}
          hint={listedVersion === null ? undefined : `The listed version is ${listedVersion}.`}
          onValue={(version) => onChange({ version })}
        />
        <TextField label="Name" value={form.name} hint="Empty: the id is the name." onValue={(name) => onChange({ name })} />
        <Field label="Shell">
          {(props) => (
            <select {...props} value={form.shell} onChange={(e) => onChange({ shell: e.target.value })}>
              <option value="">Choose a shell</option>
              {PUBLISH_SHELLS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}
        </Field>
      </div>
      <fieldset className="cfg-push-row publish-platforms">
        <legend className="cfg-push-label">Platforms</legend>
        {PUBLISH_PLATFORMS.map((p) => (
          <label className="publish-check" key={p}>
            <input type="checkbox" checked={form.platforms.includes(p)} onChange={(e) => togglePlatform(p, e.target.checked)} />
            {p}
          </label>
        ))}
      </fieldset>
      <Field label="Description">
        {(props) => (
          <textarea
            {...props}
            className="wide"
            rows={2}
            value={form.description}
            onChange={(e) => onChange({ description: e.target.value })}
          />
        )}
      </Field>
      <div className="cfg-push-row">
        <TextField label="Author" value={form.author} onValue={(author) => onChange({ author })} />
        <TextField label="Category" value={form.category} onValue={(category) => onChange({ category })} />
        <TextField label="Tags" value={form.tags} hint="Comma-separated." onValue={(tags) => onChange({ tags })} />
        <TextField
          label="Timeout"
          value={form.timeout}
          hint="For example 10m. Empty: the system default."
          onValue={(timeout) => onChange({ timeout })}
        />
      </div>
      <label className="publish-check">
        <input type="checkbox" checked={form.idempotent} onChange={(e) => onChange({ idempotent: e.target.checked })} />
        Idempotent (safe to run more than once)
      </label>
      <PublishParameters rows={form.parameters} onChange={(parameters) => onChange({ parameters })} />
      <FileField label="Script file" hint="UTF-8, at most 1 MiB." file={form.file} onPick={(file) => onChange({ file })} />
      <FileField
        label="Signature file (.sig)"
        hint="Optional. A detached signature, for example a .sig file from cfg script sign. Authenticode does not count."
        file={form.signature}
        removeLabel="Remove signature file"
        onPick={(signature) => onChange({ signature })}
      />
      <FileField
        label="Public key file (PEM)"
        hint="The public key or certificate that verifies the signature. Never a private key."
        file={form.publicKey}
        removeLabel="Remove public key file"
        onPick={(publicKey) => onChange({ publicKey })}
      />
      <Field label="Signature algorithm">
        {(props) => (
          <select {...props} value={form.algorithm} onChange={(e) => onChange({ algorithm: e.target.value })}>
            {PUBLISH_ALGORITHMS.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        )}
      </Field>
    </>
  )
}
