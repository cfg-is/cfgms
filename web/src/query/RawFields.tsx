// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The fields of a raw query on the /query page (Issue #6542): the SQL and the
 * tables it may name. Table and column names render as JSX text only.
 */
import { useState, type ReactNode } from 'react'
import type { RawTable } from './useFleetQuery.ts'

/** The tables a raw query may name, narrowed by a text in a table or column name. */
function RawTables({ tables }: { tables: RawTable[] }) {
  const [text, setText] = useState('')
  const wanted = text.trim().toLowerCase()
  const shown = tables.filter((t) => [t.name, ...t.columns].some((name) => name.toLowerCase().includes(wanted)))

  return (
    <div className="fq-field">
      <label className="fq-lbl" htmlFor="fq-table-filter">
        Tables
      </label>
      <input
        id="fq-table-filter"
        type="search"
        placeholder="Filter by table or column name"
        value={text}
        onChange={(e) => setText(e.target.value)}
        // Enter in this field does not ask the question of the form.
        onKeyDown={(e) => {
          if (e.key === 'Enter') e.preventDefault()
        }}
      />
      {shown.length === 0 ? (
        <span className="fq-hint">No table matches.</span>
      ) : (
        // Focusable, so the list scrolls from the keyboard.
        <ul className="fq-tables" aria-label="Raw query tables" tabIndex={0}>
          {shown.map((t) => (
            <li key={t.name}>
              <b>{t.name}</b>
              <span className="fq-hint">{t.platforms.join(', ')}</span>
              <span>{t.columns.join(', ')}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** The SQL of a raw query over the list of tables. children are shown beside the SQL. */
export default function RawFields({ sql, onChange, onAsk, tables, children }: {
  sql: string
  onChange: (sql: string) => void
  onAsk: () => void
  tables: RawTable[]
  children: ReactNode
}) {
  return (
    <>
      <div className="fq-field">
        <label className="fq-lbl" htmlFor="fq-sql">
          SQL
        </label>
        <textarea
          id="fq-sql"
          rows={4}
          spellCheck={false}
          aria-describedby="fq-sql-hint"
          value={sql}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
              e.preventDefault()
              onAsk()
            }
          }}
        />
        <span className="fq-hint" id="fq-sql-hint">
          One SELECT over the tables below, asked of the connected devices. Ctrl+Enter or Cmd+Enter asks.
        </span>
        {children}
      </div>
      <RawTables tables={tables} />
    </>
  )
}
