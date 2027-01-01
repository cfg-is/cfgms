# Rolling Cluster Upgrade Runbook

Replace controller binaries one node at a time while healthy peers serve the
fleet. Availability depends on shared stores, remaining capacity and correctly
configured endpoint routing; this procedure does not promise a fixed reconnect time.

## Prerequisites

- A validated [controller cluster](../deployment/controller-cluster/walkthrough.md)
  with enough healthy peers to serve while one node is unavailable.
- A load balancer/VIP that routes HTTPS and QUIC traffic appropriately and
  removes a node when its `/api/v1/health` response is not healthy.
- An authorized operator session for cluster administration. See the
  [operator guide](../deployment/cfg-operator-guide.md).
- The current node IDs, direct node addresses, CA trust and service configuration.
  Use the authenticated `GET /api/v1/ha/nodes` API to inspect the node registry;
  there is no `cfg controller cluster status` command.

## 1. Drain one node

```bash
cfg controller cluster drain <node-id> \
  --url https://controller.example.com
```

Confirm the draining node directly returns `503` from the public liveness gate:

```bash
curl --cacert /path/to/controller-ca.crt \
  --output /dev/null --write-out '%{http_code}\n' \
  https://node.example.com:9080/api/v1/health
```

Check the load balancer has stopped routing new connections to that node.
Existing connections can still be disrupted by stopping the process. Observe
session/connection telemetry where available; `cfg controller status` is a health
summary, not a per-node active-session counter. Do not wait on an invented counter
or assume sessions naturally drain to zero within a fixed heartbeat interval.

## 2. Upgrade and restart the drained service

Follow the [single-controller upgrade procedure](controller-upgrade.md), including
its credential-backed systemd branch, readiness probe and rollback instructions.
Keep the node's identity, shared-store credentials and config unchanged.

For a service without systemd credential directives, the CLI example is:

```bash
sudo cfg controller upgrade restart \
  --binary /opt/cfgms/cfgms-controller-new \
  --config /etc/cfgms/controller.cfg \
  --canonical-api-addr 127.0.0.1:9080 \
  --candidate-metrics-addr 127.0.0.1:9101
```

The canonical sealed-credential service must use the manual service-manager
procedure in that runbook. Do not use experimental `upgrade run` as a workaround.

## 3. Validate the node before proceeding

```bash
curl --fail --cacert /path/to/controller-ca.crt \
  https://node.example.com:9080/api/v1/ready
curl --fail --cacert /path/to/controller-ca.crt \
  https://node.example.com:9080/api/v1/health
```

Readiness verifies durable-storage access; liveness also reflects the drain gate.
Check both, the node registry, service logs and the load balancer. Verify a steward
can reconnect and complete an operation through the public endpoint. Stop the
rollout and recover this node if either gate remains unhealthy.

A configured `CFGMS_NODE_ID` is stable across binary replacement. Do not generate
a new ID or decommission the live node merely because its process restarted.
If a replacement intentionally uses a different identity, retire the old drained
node through `cfg controller cluster decommission <old-node-id>` only after the
replacement is serving. Decommission is a membership operation, not an ordinary
restart step.

## 4. Repeat

Proceed to the next node only after the upgraded node is healthy and available
through the routing layer. Keep an independently verified previous binary and
recoverable storage backup until the full upgrade has been accepted.

## Mixed-version rollout (N and N-1)

During a rolling upgrade, two revisions share one PostgreSQL database: the revision
being rolled out (N) and the previous revision on `develop` (N-1). The schema is
changed so both run at once. The rule and how it is enforced are in
[Schema evolution (N / N-1)](../architecture/storage-architecture.md#schema-evolution-n--n-1).
This applies to the PostgreSQL provider only.

### Read each node's schema range

Every node reports the database schema version it requires and the oldest it tolerates
through the shared node registry. Read both for all nodes with one authenticated
`GET /api/v1/ha/cluster` request (see the [operator guide](../deployment/cfg-operator-guide.md)
for authentication):

```bash
curl --fail --cacert /path/to/controller-ca.crt <authentication options> \
  <controller-url>/api/v1/ha/cluster
```

The caller needs the `ha:read-cluster` permission. Each node object carries:

- `schema_required`: the schema version that node's build creates and expects.
- `schema_min_tolerated`: the oldest recorded schema version that node starts against.

A mixed cluster shows two different `schema_required` values. `0` means unknown (the
node predates the fields or the registry does not track a range), not "no requirement".
A node's entry goes stale about 90 seconds after its last registry update.

### A refused start

A node refuses to start when the database is outside the range its build tolerates. The
service log carries an error that begins `database schema version is outside the range
this controller tolerates`, followed by one of two reasons:

- `recorded schema version is <a> but this controller tolerates <b> through <c>`: the
  database is older than this build accepts. Upgrade the controllers that last wrote the
  database, or restore a database at a tolerated schema version.
- `the database requires controllers at schema version <n> or later but this controller
  is at <m>`: a contract step has already removed schema this build needs. Upgrade this
  controller to the current revision, or restore a database at a tolerated schema
  version.

A refused node does not serve and does not record itself as having passed the gate. The
rest of the cluster is not affected. Inspect `journalctl -u cfgms-controller`, fix the
cause above, then restart the node. Do not edit the version record by hand.

### Roll back one version

Rolling one node back from N to N-1 needs no schema rollback. Replace the binary with the
previous revision using the same drain, replace and validate steps as above. N-1 is
accepted because the contract floor is the marker of the latest contract step: a node
at or above the marker keeps running, and only a node below it is refused. The database
record of the highest applied version (`version`) is never lowered, and N-1 tolerates it.

The contract covers rollback by one schema version only. After an upgrade that skipped
schema version 2, the database floor rises to 2 soon after the last older node is gone,
and a binary at schema version 1 is refused from then on. After one that skipped schema
version 4, the floor rises to 4 in the same way, and a binary below it is refused. If a rolled-back node is refused with
the second error above, the database floor is above that binary's schema version; restore
the backup taken before the upgrade together with the matching binary.

### A contract step waits for older nodes

Removing or narrowing schema (a contract step) is applied on a node start, and only when
no live node still needs the old shape. It is blocked while either of these is true:

- a live node registered with a `schema_required` below the step's marker, including a
  row with `schema_required` of `0` from a node that predates the column;
- a node passed the start-up gate within the last 90 seconds and has not registered yet.

A blocked step is not a failure. The node logs `database contract step not applied yet;
it applies on a later node start once older nodes are gone`, names the blocking nodes,
and starts normally. Apart from the steps at schema versions 3 and 5 (below), nothing retries a
step on a timer: it is applied on a later node start, after the older nodes' registry rows have gone stale. The restarting node's own
row from before the restart also blocks the step for up to the 90 second staleness
window. A contract step therefore takes effect one rollout after the expansion it
follows. Finish the rollout so no N-1 node remains, wait out the staleness window, then
restart one node to apply it.

The step at schema version 3 needs no restart. It guards the encrypted format of the
execution queue and of the command text in the run store. It is blocked when the rollout
skipped schema version 2, until the older nodes are gone for longer than the staleness
window. The stores try it again every 5 minutes. Until it applies, the log has
`Execution queue: a controller that cannot read encrypted entries is still running` and
`Run store: a controller that cannot read encrypted command texts is still running` (see
[Execution Queue Entries at Rest](../architecture/controller-operating-model.md#execution-queue-entries-at-rest)).

The step at schema version 5 needs no restart either. It guards the encrypted format of
trigger configurations. It is blocked when the rollout skipped schema version 4, until
the older nodes are gone for longer than the staleness window. The trigger store tries it
again every 5 minutes. Until it applies, the log has once per start
`Trigger store: a controller that cannot read encrypted trigger configurations is still running`
(see
[Trigger Configuration at Rest](../architecture/controller-operating-model.md#trigger-configuration-at-rest)).

### Trigger revocations during the rollout

A node of the previous revision does not know that a trigger's set-up was revoked with
its owner's access: an enable or update made through it clears the revocation. Finish
the rollout before relying on a revocation, and run the standalone revoke
(`POST /api/v1/accounts/{username}/revoke-set-up`, or
`POST /api/v1/deleted-accounts/{id}/revoke-set-up` for a deleted account) again for any
account revoked during it. A node of the previous revision also neither stores nor reads the set-up revocation
record that revokes a person's workflow publications: a run it starts still verifies a
revoked person's publications, and a revoke made through it revokes their triggers only.
It still refuses a publication whose signer is disabled or lacks `workflow:publish`. See [Workflows: when the owner's access changes](../administration/workflows.md#when-the-owners-access-changes).

### Steward tags during the rollout

The nodes of a cluster share the steward tags in PostgreSQL. A node of a revision before that
keeps the tags in the SQLite file at its own `storage.sqlite_path`. Each upgraded node adds the
tags of its file to the shared ones when it starts, so keep that file until the node has started
on the new revision.

- Until a node has started on the new revision, the other nodes do not have the tags that were set
  through it, and it does not have theirs. When you drain it, its stewards connect to other nodes, and
  a role config that selects by such a tag is not in the configuration those nodes deliver or show in
  `GET /api/v1/stewards/{id}/config`. (For a steward that is not attached to it, a node that is not
  upgraded yet can answer that read with `500` instead.) It is in the configuration again when the
  drained node has started on the new revision and the steward next gets its configuration from an
  upgraded node. So upgrade the drained node at once, finish the rollout, and only then change tags
  or role configs that select by tag.
- After each start, look in the service log for `Steward tags of this node differ from the shared
  ones`. The entry has the steward ID and both lists. The stored list is the union of them, so a tag
  that was removed on another node can be back: remove it with
  `DELETE /api/v1/stewards/{id}/tags` and the body `{"tags": ["<tag>"]}` when the rollout is finished. Tags that were set before a steward was moved to another tenant
  are carried over too. The log entry `Carrying over the steward tags of this node` has the same
  fields for each steward that had no entry in PostgreSQL or had the same tags there.
- A node whose file cannot be read does not start. The error contains `tag store: cannot` and the name
  of the file, the cause, and the steward ID when one row was being carried over. When the row in the
  file is the cause, correct or delete that row of the table `steward_tags` while the node is stopped,
  then start the node: it carries over every row that is not carried over yet. When the cause is
  PostgreSQL, repair that and leave the file as it is. Only when the file is not a readable database,
  move it away together with its `-wal` and `-shm` files, start the node, and set the tags again
  through the API.
- After a rollback to that revision a node uses the tags in its file: those it had when it was
  upgraded. Tags set since are in PostgreSQL and are used again after the next upgrade.

### Workflow publications that bind called workflows

A publication made on an upgraded node signs the version and content hash of every
workflow the published version calls (`workflow_bindings`; for a called version that
calls workflows, also the hash of its own workflow bindings, `bindings_hash`). A node of the previous
revision rebuilds the signed envelope without those bindings, so such a publication does
not verify on it, and a run it starts for that version is refused. A calling version
published through a node of the previous revision carries no bindings, and the upgraded
nodes refuse a run of it until it is published again. Versions that call no
workflow are not affected. Finish the rollout, then publish again any calling version
published during it. A person's run suspended at an approval gate before the upgrade (its
checkpoint holds no workflow bindings) resumes with its calls not bound: its calls after
the gate resolve at the latest version of each called workflow, checked as in a person's
run of an unpublished version, and a called version that carries a publication runs as
that published version. See [Publishing a workflow version](../administration/workflows.md#cfg-workflow-publish).

To find every calling version to publish again before a run or a trigger fails, run
`cfg workflow list` (or open the web workflow list) in each tenant: the NOTE column shows,
for each listed version whose publication does not verify now, what to publish and the
reason code (for example `publish again after: report-a (calls_not_bound)`).
`cfg workflow trigger list` and the web trigger panel show the same in ATTENTION for each
enabled trigger whose pinned version is affected. The workflow list shows only the latest
version of each name, and the trigger list only the pins of enabled triggers: an older
version, or the pin of an inactive trigger, is not shown there, and no cfg command lists a
workflow's versions; such a version is found when a run or an enabled trigger of it is
refused, which says the same. Publish bottom up: first each called
workflow the note names (a called workflow that itself calls workflows and was published
before the upgrade has a note of its own), then the calling version. Publishing a version
again does not change its content hash, so a trigger pinned to it keeps its pin. A refused
run says the same: see [Why a published version is refused](../administration/workflows.md#why-a-published-version-is-refused).

### Which controls are automatic

The version gate and the contract guard run on every node start. The static checks of
the schema statements run with the database provider's test suite. The two-revision
compatibility run happens at merge-queue time, not on every pull request push. Backfill
design is checked by review only. The architecture document lists each control.

The [cluster service decision](../architecture/decisions/031-controller-cluster-service-model.md)
owns the any-node/shared-store model. The [upgrade lifecycle reference](upgrade-lifecycle.md)
explains which history and status surfaces apply.
