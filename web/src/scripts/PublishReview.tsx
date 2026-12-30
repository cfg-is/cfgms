// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The review step of the publish form: what the passkey tap confirms, read from
 * the frozen body, the files as they were read and the caller's tenant, and the fixed texts the result step shows again. Every value
 * is untrusted text and renders as a JSX text node.
 */
import {
  PUBLISH_LIBRARY_TEXT,
  PUBLISH_PERMISSIONS_TEXT,
  PUBLISH_SIGNED_TEXT,
  PUBLISH_UNSIGNED_TEXT,
  quoted,
  visible,
  type Publication,
  type PublishParameter,
  type ReadFile,
} from './publishScript.ts'

export function OwnTenant({ label }: { label: string }) {
  return (
    <div data-testid="publish-tenant">
      <span className="cfg-push-label">Your tenant</span> <span className="mono2">{visible(label)}</span>
    </div>
  )
}

export function PublishTexts({ signed }: { signed: boolean }) {
  return (
    <>
      <p>{PUBLISH_LIBRARY_TEXT}</p>
      <p>{PUBLISH_PERMISSIONS_TEXT}</p>
      <p>
        Set them after the publish, with the “API permissions of this version” button of the result, or in the
        permissions panel that opens with the script in the list. That needs script:admin.
      </p>
      <p>{signed ? PUBLISH_SIGNED_TEXT : PUBLISH_UNSIGNED_TEXT}</p>
    </>
  )
}

function describeParameter(p: PublishParameter): string {
  const parts = [`type ${quoted(p.type)}`, p.required ? 'required' : 'optional']
  if (p.default !== undefined) parts.push(`default ${quoted(p.default)}`)
  if (p.allowed_values !== undefined) parts.push(`allowed values ${p.allowed_values.map(quoted).join(', ')}`)
  if (p.dna_path !== undefined) parts.push(`from DNA ${quoted(p.dna_path)}`)
  if (p.description !== undefined) parts.push(`description ${quoted(p.description)}`)
  return `${quoted(p.name)} (${parts.join('; ')})`
}

function describeFile(file: ReadFile | undefined): string | undefined {
  return file === undefined ? undefined : `${file.name} (${file.size} bytes)`
}

function Fact({ label, value }: { label: string; value: string | undefined }) {
  if (value === undefined) return null
  return (
    <>
      <dt className="cfg-push-label">{label}</dt>
      {/* A line break shows as one; visible() writes out the rest. */}
      <dd className="mono2">{value.split('\n').map(visible).join('\n')}</dd>
    </>
  )
}

export default function PublishReview({
  publication,
  tenantLabel,
}: {
  publication: Publication
  tenantLabel: string
}) {
  const { metadata: m, signature } = publication.input
  return (
    <div data-testid="publish-review">
      <dl className="publish-facts">
        <Fact label="File" value={describeFile(publication.file)} />
        <Fact label="Script id" value={m.id} />
        <Fact label="Version" value={m.version} />
        <Fact label="Name" value={m.name} />
        <Fact label="Shell" value={m.shell} />
        <Fact label="Platforms" value={m.platform.join(', ')} />
        <dt className="cfg-push-label">Parameters</dt>
        <dd className="mono2">
          {m.parameters === undefined ? (
            'none'
          ) : (
            <ul>
              {m.parameters.map((p, i) => (
                <li key={i}>{describeParameter(p)}</li>
              ))}
            </ul>
          )}
        </dd>
        <Fact label="Timeout" value={m.timeout ?? 'system default'} />
        <Fact label="Idempotent" value={m.idempotent ? 'yes' : 'no'} />
        <Fact label="Description" value={m.description} />
        <Fact label="Author" value={m.author} />
        <Fact label="Category" value={m.category} />
        <Fact label="Tags" value={m.tags?.map(quoted).join(', ')} />
        <Fact label="Signed" value={signature === undefined ? 'no' : `yes, ${signature.algorithm}`} />
        <Fact label="Signature file" value={describeFile(publication.signatureFile)} />
        <Fact label="Public key file" value={describeFile(publication.publicKeyFile)} />
      </dl>
      <OwnTenant label={tenantLabel} />
      <PublishTexts signed={signature !== undefined} />
    </div>
  )
}
