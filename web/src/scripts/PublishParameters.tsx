// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The parameter rows of the publish form, with every field the publish route
 * accepts.
 */
import { Field, TextField } from './PublishFields.tsx'
import { emptyParameter, type ParameterRow } from './publishScript.ts'

type TextKey = 'name' | 'type' | 'defaultText' | 'dnaPath'

const TEXT_FIELDS: { key: TextKey; label: string; wide?: boolean }[] = [
  { key: 'name', label: 'name' },
  { key: 'type', label: 'type' },
  { key: 'defaultText', label: 'default' },
  { key: 'dnaPath', label: 'DNA path', wide: true },
]

export default function PublishParameters({
  rows,
  onChange,
}: {
  rows: ParameterRow[]
  onChange: (rows: ParameterRow[]) => void
}) {
  function update(key: number, patch: Partial<ParameterRow>) {
    onChange(rows.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  }

  return (
    <div className="cfg-push-form">
      <span className="cfg-push-label">Parameters</span>
      {rows.map((row, i) => (
        <div className="cfg-push-row publish-parameter" key={row.key}>
          {TEXT_FIELDS.map((f) => (
            <TextField
              key={f.key}
              className={f.wide ? 'wide' : undefined}
              label={`Parameter ${i + 1} ${f.label}`}
              value={row[f.key]}
              onValue={(value) => update(row.key, { [f.key]: value })}
            />
          ))}
          <Field label={`Parameter ${i + 1} description`}>
            {(props) => (
              <textarea
                {...props}
                className="wide"
                rows={2}
                value={row.description}
                onChange={(e) => update(row.key, { description: e.target.value })}
              />
            )}
          </Field>
          <Field label={`Parameter ${i + 1} allowed values`} hint="One per line.">
            {(props) => (
              <textarea
                {...props}
                className="wide mono2"
                rows={3}
                value={row.allowedValues}
                onChange={(e) => update(row.key, { allowedValues: e.target.value })}
              />
            )}
          </Field>
          <label className="publish-check">
            <input
              type="checkbox"
              aria-label={`Parameter ${i + 1} required`}
              checked={row.required}
              onChange={(e) => update(row.key, { required: e.target.checked })}
            />
            required
          </label>
          <button
            type="button"
            className="cfg-btn-secondary"
            aria-label={`Remove parameter ${i + 1}`}
            onClick={() => onChange(rows.filter((r) => r.key !== row.key))}
          >
            Remove
          </button>
        </div>
      ))}
      <div className="cfg-push-actions">
        <button
          type="button"
          className="cfg-btn-secondary"
          onClick={() => onChange([...rows, emptyParameter(rows.reduce((max, r) => Math.max(max, r.key + 1), 0))])}
        >
          Add parameter
        </button>
      </div>
    </div>
  )
}
