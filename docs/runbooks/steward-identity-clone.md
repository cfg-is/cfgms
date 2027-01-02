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
| The copy is unwanted and the original's credentials may be stolen | Deny the copy, then **rotate**: `cfg steward rotate-credentials <steward-id>` | The certificates that are known for the ID are revoked and the record is `archived`. |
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
   with its device key. Wait about an hour for that request in `cfg steward refresh list`. Look
   for a request with the status `pending` that is less than seven days old. Requests that have
   ended stay in the list: with another status, or as `pending` when they are older.

   To see which steward a request belongs to, open the page **Refresh requests** of the web UI. It
   shows the same requests by pending ID, with the hostname of the steward when it is known. It
   does not show the status, so read that from the command. On the command line, the list shows
   the start of the device ID and no hostname, and `cfg steward status` shows no device ID.
   Compare the source IP address and the creation time (UTC) of the request with what you know of
   the machine.

   Verify the machine that sent the request, then approve it with `cfg steward refresh approve`.
   The request can be in the list under every refresh policy of the tenant, so look there before
   you change the policy.

   Change the policy only when the list shows no such request, the steward has not connected, and
   `cfg steward refresh policy get --tenant <tenant>` shows the mode `reject`, which denies a refresh:
   - Note the mode and the maximum dormancy that the command shows.
   - Run `cfg steward refresh policy set --mode require_approval --tenant <tenant>`. This holds for
     every steward of the tenant: the refreshes of the others wait for a decision too.
   - Wait for the request about an hour more. A steward whose refresh was denied asks again after
     about an hour.
   - When the request is in the list, set the policy back to the noted mode, and give
     `--max-dormancy-days` again when a limit was set, because the command removes a limit that it
     is not given. The request stays in the list. Approve it before it is seven days old: after
     that the steward drops it and asks again.
2. Repeat `cfg steward rotate-credentials <steward-id>`.
3. If the device will not come back, or is to start again as a new steward, use
   `cfg steward decommission <steward-id>` instead. How to enroll the device again is in
   [Decommissioned stewards](../deployment/steward-refresh-management.md#decommissioned-stewards).

A move that reports this has moved the identity. When the previous machine connects again, its
certificate is recorded; run `rotate-credentials` then. That also ends the certificate of the
machine that has the identity, which asks for a new one. A ban that reports this is in force,
and nothing has to be repeated. A link of a locked copy that reports this has not changed the
record of the copy. When it is the copy whose current certificate is not known, the copy's known
certificates are revoked. When the old identity can never connect again, the link cannot be
completed: ban the copy. The device needs a new device key to register as a new steward: run
`cfgms-steward prepare-image` on it, then start the service with a valid registration token.

**`rotate-credentials` reports that certificates of the steward can still be valid.** Run it again.
One reason is a record on the steward's certificates that the controller cannot read. The controller
then revokes the certificates that it knows and replaces the record, so that the next run can
succeed. When the command fails in this way again, the node that answers could not finish; its error
log names the cause ([Records of steward certificates](../architecture/controller-operating-model.md#records-of-steward-certificates)).

When the next run reports `STEWARD_CERTIFICATES_NOT_FOUND`, follow the steps above. The refresh can
then wait for your approval in `cfg steward refresh list` also when the policy is `auto_accept` or
`reject`.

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
common name is the original steward ID. When the revocation succeeded, the previous
machine's certificate is revoked and it is refused.

If the revocation (step 3) fails and the approval (step 4) succeeds, the identity is moved and
the command reports the failure. Run `cfg steward rotate-credentials <steward-id>` to finish
revoking. When the command reports `STEWARD_CERTIFICATES_NOT_FOUND`, wait first until the previous
machine has connected again. The rotation also archives the record. Verify the machine that sent
the next refresh request before you approve it.

If step 2 or the approval fails, the controller binds the record to the previous machine
again, and the identity is not moved unless that fails too. The message says what could not
be undone. A failed step 2 revokes nothing. After a failed approval, certificates that were
revoked stay revoked.

Look for `<pending-id>` in `cfg registration pending`. When it is listed with a steward ID
of its own, and the queued machine should still get `<steward-id>`, repeat the move. In
every other case do not repeat the move, and bring the steward ID back to one machine:

1. Run `cfg registration deny <pending-id>`. Go on when it succeeds, or when the answer says
   that the entry was modified concurrently: the entry is then denied, claimed or expired
   already. After any other failure, solve the cause and run it again, because the queued
   machine could still claim an approved entry after the rotation.
2. Run `cfg steward rotate-credentials <steward-id>`. Go on only after a rotation that
   succeeded: then every certificate that is known for this steward ID is revoked, whichever
   machine holds it. When it reports `STEWARD_CERTIFICATES_NOT_FOUND`, follow
   [Rotate and revoke](#rotate-and-revoke), and check the machine as in step 3 before you
   approve any request there. A locked steward refuses the rotation: do the steps for a
   locked steward in step 3. After any other failure, certificates can still be valid: act
   on the message and run the rotation again. The rotation does not reach a certificate that
   the queued machine claimed under a steward ID of its own. That machine is then a separate
   steward, and steps 4 and 5 do not apply to it.
3. A machine that holds the device key the record is bound to can now ask for a new
   certificate. `cfg steward refresh list` shows the request as `pending` and less than seven
   days old, and it waits for your decision, unless the steward is locked meanwhile: a locked
   steward renews by the refresh policy of the tenant. With `key_protection_level: file` a copy
   that has the key can ask too (see the limit for file-backed keys in
   [Rotate and revoke](#rotate-and-revoke)). Verify the machine that sent the request. Run
   `cfg steward refresh approve` only when it is the one that should have the steward ID.
   Otherwise run `cfg steward refresh reject`.

   When the move reported that the record could not be bound to its previous device again,
   the record can be bound to the device key of the queued machine. Then that machine asks,
   although it has no certificate yet: after the deny, and while its registration token is
   valid, its steward registers again, the controller answers `409`, and the steward files a
   refresh request with its device key.

   Wait about an hour for the request of the machine that should have the steward ID. A
   locked steward does not always show one: the policy `reject` refuses it, under
   `auto_accept` a machine can get a certificate without your decision, and a machine that
   knows that it is locked sends none. Open the page of the steward in the web UI: only for a
   locked steward it shows the buttons **Restore**, **Repair and restore** and **Ban**. On the
   command line, the `Status` line of `cfg steward status <steward-id>` then has the status
   from which Restore starts in the table of
   [Restore, Repair and Ban](../architecture/controller-operating-model.md#restore-repair-and-ban).
   When the steward is locked, end the lock and rotate again:
   - Leave the steward service of the locked machine running, because the machine learns over
     its connection that the lock has ended. Stop the service only on a machine that you do
     not trust.
   - Have an operator restore the steward. When the restore is refused because a fault is
     still reported, the same section says what to do. After a ban no machine can get the
     steward ID: go on with step 5.
   - Wait until `cfg steward status` lists no health reason about the lock. When the last-seen
     time does not change for two minutes, no machine is connected: go on without waiting.
   - Do step 2 again. Each request then waits for your decision, whatever the policy says.

   A machine that was locked when its certificate was revoked does not learn that the lock has
   ended. Remove the agent from it with `cfgms-steward uninstall --purge --all`, which also
   removes its device key, and install it with a new registration token. On Windows, run the
   command from a copy of `cfgms-steward.exe` outside `C:\Program Files\CFGMS`; see
   [Remove the agent from a device by hand](../administration/steward-management.md#remove-the-agent-from-a-device-by-hand).
   The machine then registers as a new device.

   When the queued machine should have the steward ID and its request does not appear,
   [make it register again](#make-the-queued-machine-register-again).
4. When you approved a request in step 3, that machine has the steward ID. When the machine
   that should have it did not ask, because the record is bound to the other device key, it
   can get the steward ID only through a new move:
   - **The queued machine should have it.**
     [Make it register again](#make-the-queued-machine-register-again). When it is queued as a
     copy of this steward, move the identity to its new entry.
   - **The previous machine should have it.** When it is queued as a copy of this steward,
     move the identity to its entry.
   - A machine that is not queued as a copy of this steward can only become a steward of its
     own.
   - A locked steward refuses this move. After an operator has restored it, the move is
     possible.

   Only when no machine can get the steward ID in one of these ways, or none should have it,
   run `cfg steward decommission <steward-id>`. That is final for the steward record. Then do
   step 5 for each machine that you want to manage and that is not registered, or queued for
   an approval, as a steward of its own.
5. To manage the other machine as a steward of its own, give it a new device key: run
   `cfgms-steward prepare-image` on it, which removes its stored identity and its device key,
   and start the service with a valid registration token. When the registration waits for an
   approval, run `cfg registration approve <pending-id>`. The steps on the device are in
   [Decommissioned stewards](../deployment/steward-refresh-management.md#decommissioned-stewards).

#### Make the queued machine register again

The machine needs a new registration token of the same tenant. A token queues the same device
key only once, also when the entry is denied or has expired. On the queued machine:

1. Stop the steward service.
2. Delete `steward-pending.json`, when it is there, in the
   [certificate store directory](../deployment/steward-image-preparation.md#what-it-removes),
   and no other file. With this file the steward goes on asking for the result of its old
   entry, for up to 24 hours (the setting `registration_poll_timeout`).
3. Reinstall the steward with the new token: `cfgms-steward install --regtoken-file PATH` and
   the other options of the first installation. Use the `cfgms-steward` of an
   [install bundle](../deployment/fleet/walkthrough.md#build-the-install-bundle), with the
   launcher in the same directory. The version must be the installed one or a newer one: an
   older one is refused. Do not uninstall the steward first. The installation keeps the
   device key and starts the service.

Do not run `prepare-image` on it: that removes the device key and the record that the machine
is a copy.

## Permissions

`cfg steward clones list` needs `steward:read`. `rotate-credentials` and
`move-identity` need `steward:rotate-credentials` and `steward:move-identity`, both
at AssuranceStrong. Each writes a high-severity security audit event
(`steward_credentials_rotated`, `steward_identity_moved`) with the revoked serials, those
revoked before, and the current certificate.
