# HA Integration Tests

Source-adjacent setup and scope for the controller/steward HA suites. These tests
are scenarios, not a production capacity/failover certificate. Some fixtures and
test names originate in older cluster designs; the current production contract
is [ADR-031](../../../docs/architecture/decisions/031-controller-cluster-service-model.md).

## Select a scenario

- `cluster_formation_test.go`, `leader_election_test.go`, `node_restart_test.go`:
  formation, election and restart behavior under the selected fixture.
- `failover_test.go`, `network_partition_test.go`, `geographic_test.go`:
  process, routing and partition scenarios. Geographic labels are local simulation.
- `steward_ha_test.go`, `configuration_continuity_test.go`,
  `authentication_workflow_test.go`: actual steward connection/config/auth behavior.

Read each test's body, assertions and skips. A surviving connection through a
leader change is not the same scenario as reconnecting after its serving node dies.

## Run

```bash
make test-integration-ha                                       # Docker
CFGMS_TEST_CONTAINER_ENGINE=podman make test-integration-ha    # rootless podman
```

The target runs the suite `ha` of
[`scripts/validator-docker-tier.sh`](../../../scripts/validator-docker-tier.sh):
it checks the host, starts the databases, runs the tests in the runner container
on the `cfgms-test` network, prints one PASS or FAIL line and removes the
containers, networks and volumes of the run. The header of the script lists the host prerequisites and the
engine settings.

The `go test` limit is 60 minutes for the whole suite: each test starts its own
three-node cluster. The recorded runs, in which every test passed, took 23
minutes with rootless podman and 19 minutes with Docker (busy host, 2026-12-23).
An earlier podman run on the same host took 28 minutes.
No other target starts these clusters: `make test-e2e-ci`,
`make test-integration-unified` and the default suites of
`make test-validator-docker` leave the package out, and targets that run it with
`-short` skip every test that needs a cluster.

For one scenario, with the databases of `make test-integration-setup` running:

```bash
go test -v ./test/integration/ha -run '^TestClusterFormation$'
```

On the host the tests use the published ports on `localhost`. In a Docker or
podman container they use the service names. Without a Docker daemon the package
prints `[SKIP]` and exits 0; with `CFGMS_TEST_INTEGRATION=1`, which the make
target sets, it fails.

## Access

The controllers run with `CFGMS_SEED_TEST_TOKENS=1` and
`CFGMS_SEED_TEST_API_KEYS=1`. These test-only seeds create the tenant
`test-tenant-integration`, the registration tokens of the stewards and one API
key per controller, which belongs to that tenant.
`TestHASeededRegionKey_ReachesSuiteRoutes` in `features/controller/server` checks
without containers that the key reaches the HA, workflow and push routes. When
the suite calls a new route that needs no connected steward, add it to that test.

The HA containers and the runner have fixed host entries (`x-ha-hosts` in
`docker-compose.test.yml`), because the name service of a podman network can time
out on a busy host. A new shared service of the cluster needs an entry there.
The suite reuses running database, object store and OpenBao containers; remove
them once when their address in the compose file has changed.

A refused request is an error with its HTTP status in the test output. It never
counts as a cluster without a leader.

## Infrastructure ownership

[`docker_helper.go`](docker_helper.go) uses the root `docker-compose.test.yml`
with the `ha` profile. It names controllers `controller-east`, `controller-central`,
`controller-west` and separately manages support services. Shared TimescaleDB,
S3-compatible blob storage and OpenBao/CA initialization must satisfy the helper's
preconditions. Reuse infrastructure according to that helper instead of creating
colliding globally named containers or removing another run's shared volumes.

`git-server-ha` is retained by configuration-continuity fixtures; it is not the
current production storage backend or inter-controller replication mechanism.
Current cluster state lives in shared durable stores with lease-backed authority.

## Report

Timing limits in assertions and fixture environment variables are test-specific.
Do not copy the fixture's election or heartbeat values into production or claim
speedup percentages without measured comparable runs. Record command, revision,
fixture, elapsed result and skips separately. Use the
[product E2E guide](../../../docs/testing/e2e-testing-guide.md) for shared hygiene.
