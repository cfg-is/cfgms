# Steward Identity Clone Runbook

Use this when the controller has detected one steward identity on two machines
(ADR-034): an image was cloned, a disk was copied, or credentials were stolen. The
controller refuses the second machine automatically; nothing is resolved until an
operator decides. No code path moves or replaces an identity on its own.

## 1. Detect

```
cfg steward clones list
```

Each row is a steward ID with the peer address of the machine that already held the
identity (EXISTING PEER), the other peer (OTHER PEER), when it was first and last
detected, and each queued copy (QUEUED COPY is its pending ID, HOSTNAME its hostname).
The copy registers itself with a new device key and `clone_of` set to the original ID, so
it appears in `cfg registration pending` as well. `--format json` also lists the names
(never values) of the provenance fields that differed.

## 2. Decide which machine is the original

`cfg steward status <steward-id>` shows `key_protection_level` (`file`, `tpm` or
`secure-enclave`; `unknown` for a record that predates the field) and `key_algorithm`.
`file` means the device key is a file, so a copy of the machine that holds that file can
sign as the steward; `tpm` and `secure-enclave` keys cannot be copied off the hardware.
`--json` returns the same fields.

Compare the peer addresses and the queued hostname with what you expect the steward to
be. Check the machine itself where you can. Then choose:

| Situation | Action | State left behind |
|-----------|--------|-------------------|
| Both machines are legitimate (planned or accepted clone) | **Split**: `cfg registration approve <pending-id>` | The copy becomes its own steward with a new ID; the original is untouched. |
| The copy is unwanted and the original is safe | **Remove the copy**: `cfg registration deny <pending-id>` | The queued entry is denied; the original is untouched. |
| The copy is unwanted and the original's credentials may be stolen | Deny the copy, then **rotate**: `cfg steward rotate-credentials <steward-id>` | All certificates for the ID are revoked and the record is `archived`. |
| The machine that kept the identity is the wrong one | **Move**: `cfg steward move-identity <steward-id> --to <pending-id>` | The record is rebound to the queued machine, which claims under the original ID. |

### Rotate and revoke

`rotate-credentials` revokes every client certificate that is known for the steward ID, on
every node of a cluster, whichever node answers the command. The certificate stored on the
approved machine is refused at the next connection, and a stream that is already open is
closed at its next re-check. The command prints which serials it revoked, which ones were
revoked before, and the state of the certificate the steward uses now. It sets the
record to `archived`, so the next refresh is queued for approval whatever the refresh
policy says. Only a steward that is locked meanwhile can get a new certificate without that approval,
and it stays locked. The approved machine runs the normal
re-admission handshake with its device key; finish with `cfg steward refresh approve <pending-id>`
after you have checked that machine. A copy that does not hold the device key cannot
complete the handshake.

**The current certificate is not known (`STEWARD_CERTIFICATES_NOT_FOUND`).** The controller
does not know which certificate the steward uses now, so it does not report success. The
record keeps its status, and the certificates that the controller does know are revoked.
A controller learns it when it issues a certificate to the steward and when the steward
connects.

1. Let the steward come back once (`cfg steward status <steward-id>` shows when it was last seen).
   When the certificate it uses was among the revoked ones, it is refused and asks for a new one
   with its device key. Approve that request with `cfg steward refresh approve` when the refresh
   policy of the tenant queues it. Under the policy `reject` the refresh is denied: set the
   policy to `require_approval` first, or register the device again with a new token.
2. Repeat `cfg steward rotate-credentials <steward-id>`.
3. If the device will not come back, use `cfg steward decommission <steward-id>` instead.

A move that reports this has moved the identity. When the previous machine connects again, its
certificate is recorded; run `rotate-credentials` then. That also ends the certificate of the
machine that has the identity, which asks for a new one. A ban that reports this is in force,
and nothing has to be repeated. A link of a locked copy that reports this has not changed the
record of the copy. When it is the copy whose current certificate is not known, the copy's known
certificates are revoked. When the old identity can never connect again, the link cannot be completed: ban the copy
and register the device as a new steward.

**Limit for file-backed keys.** If the device key is stored in a file
(`key_protection_level: file`), a copy that has the key can also file a refresh
request. Approve only after verifying the machine that asked. Hardware-backed keys
(`tpm`, `secure-enclave`) remove that case, because the key cannot be copied.

### Move

`move-identity` is for the case where the queued copy is the real machine. It requires
a pending registration in the same tenant whose `clone_of` is the steward ID. It:

1. rebinds the steward record to the queued machine's device identity and clears the
   provenance baseline, so that machine re-baselines at its first admission (a device
   already held by another live steward in the tenant is refused, changing nothing);
2. points the queued entry at the original steward ID;
3. revokes every certificate that is known for that ID;
4. approves the queued entry.

The queued machine then claims its registration and receives a certificate whose
common name is the original steward ID. The previous machine's certificate is revoked
and it is refused.

If the revocation (step 3) fails and the approval (step 4) succeeds, the identity is moved and
the command reports the failure. Run `cfg steward rotate-credentials <steward-id>` to finish
revoking. When the command reports `STEWARD_CERTIFICATES_NOT_FOUND`, wait first until the previous
machine has connected again. The rotation also archives the record, so approve its refresh afterwards.

If step 2 or the approval fails, the controller binds the record to the previous machine
again, and the identity is not moved unless that fails too. A failed step 2 revokes nothing.
After a failed approval, certificates that were revoked stay revoked: the previous machine
is refused and asks for a new one with its device key. Approve that request with
`cfg steward refresh approve` when the refresh policy of the tenant queues it; for the policy
`reject`, see [Rotate and revoke](#rotate-and-revoke). The message says whether the identity
was moved back, whether the revocation ran and succeeded, and what could not be undone.

Then look at the queued copy with `cfg steward clones list`:

- It is listed: repeat the move. Do not repeat it when the message says that the queued
  entry still names this steward, because the controller would take the repeat as a link,
  and the queued machine could not claim the entry. Remove the entry instead, as below.
- The message says that the queued entry still names this steward: remove the entry at once
  with `cfg registration deny <pending-id>` and register that machine again. Another request
  can have approved the entry. It is then not listed, a repeated move is refused, and the
  deny still works until the machine claims the entry.
- It is not listed, or the deny is refused because the entry was modified: another request
  has decided on the entry, and the queued machine may have received a certificate for this
  steward ID. Run `cfg steward rotate-credentials <steward-id>`, which revokes it.

## Permissions

`cfg steward clones list` needs `steward:read`. `rotate-credentials` and
`move-identity` need `steward:rotate-credentials` and `steward:move-identity`, both
at AssuranceStrong. Each writes a high-severity security audit event
(`steward_credentials_rotated`, `steward_identity_moved`) with the revoked serials, those
revoked before, and the current certificate.
