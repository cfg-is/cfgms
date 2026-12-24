// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DockerComposeHelper manages Docker Compose operations for HA testing
type DockerComposeHelper struct {
	ComposeFile string
	ProjectName string
}

// haControllerServices are the Compose services that form the HA controller
// cluster. They carry the `ha` profile and their container names are unique to
// that profile, so this suite can own their lifecycle without touching the
// shared test infrastructure.
var haControllerServices = []string{"controller-east", "controller-central", "controller-west"}

// haSupportServices are the remaining `ha`-profile services started after the
// controllers are healthy: the stewards register against a controller, and the
// HA git server is addressed by the configuration-continuity tests.
var haSupportServices = []string{"steward-east", "steward-central", "steward-west", "git-server-ha"}

// sharedDatabaseContainer is the TimescaleDB container the HA controllers use.
// It carries the `timescale` profile and a fixed container_name, and the CI job
// starts it before the test binary runs (production-gates.yml,
// "Set up Docker test infrastructure" -> make test-integration-setup) under a
// different Compose project. Container names are global to the daemon, so any
// attempt by this suite to create it again fails the whole `up` with
// "Conflict. The container name /cfgms-timescaledb-test is already in use".
const sharedDatabaseContainer = "cfgms-timescaledb-test"

// sharedDatabaseService is the Compose service name for sharedDatabaseContainer.
const sharedDatabaseService = "timescaledb-test"

// blobStoreService is the S3-compatible object store the controllers require in
// cluster mode: features/controller/server.assertClusterBackendsReady refuses to
// start a cluster node without an installer artifact bucket. Like the database
// it is shared infrastructure rather than per-test state, so it is started once
// and reused.
const (
	blobStoreService   = "s3-test"
	blobStoreContainer = "cfgms-s3-test"
)

// vaultService is the OpenBao instance that holds the cluster CA and
// config-signing key (certificate.cluster_ca in test/fixtures/ha/controller-ha.cfg).
// It must be up before ha-ca-init seeds the CA.
const (
	vaultService   = "openbao-test"
	vaultContainer = "cfgms-openbao-test"
)

// caInitService puts the certificate material the three controllers share into
// their common volume: the cluster CA, held in OpenBao, and the server
// certificate. Running --init per node instead would leave the nodes and
// stewards without one common root.
//
// The service is a one-shot: it exits 0 once the CA exists and is a no-op on
// reruns, so StartCluster can invoke it unconditionally.
const caInitService = "ha-ca-init"

// haServiceContainers maps the Compose services this suite starts to their
// container names, for log capture when a service fails to come up and for
// StartService.
var haServiceContainers = map[string]string{
	"controller-east":    "controller-east",
	"controller-central": "controller-central",
	"controller-west":    "controller-west",
	caInitService:        "cfgms-ha-ca-init",
}

// prepareTimeout bounds the one-time credential generation and image build, so
// that an unresponsive Docker daemon surfaces as a named error instead of
// consuming the time budget of the whole suite.
const prepareTimeout = 8 * time.Minute

// controllerReadyTimeout bounds `up --wait` for the three HA controllers and
// databaseReadyTimeout bounds it for the backing store. Both are passed to
// Compose as --wait-timeout so a container that never reports healthy fails the
// calling test with the Compose diagnostics instead of stalling until the test
// binary's own timeout fires.
const (
	controllerReadyTimeout = 3 * time.Minute
	databaseReadyTimeout   = 2 * time.Minute
)

var (
	prepareOnce sync.Once
	prepareErr  error
)

// ensurePrepared generates test credentials and builds the Compose images at
// most once per test binary.
//
// Image builds are the dominant cost in this suite: a cold build of the
// controller image takes minutes, and every test calls StartCluster. Building
// per test made the cumulative Docker time exceed the binary timeout, so the
// build is hoisted here behind a sync.Once and reuses the layer cache. Cluster
// lifecycle (down/up) stays per test, which preserves the isolation each test
// relies on at container-start cost rather than image-build cost.
func (h *DockerComposeHelper) ensurePrepared() error {
	prepareOnce.Do(func() {
		prepareErr = h.prepare()
	})
	return prepareErr
}

func (h *DockerComposeHelper) prepare() error {
	ctx, cancel := context.WithTimeout(context.Background(), prepareTimeout)
	defer cancel()

	if err := h.ensureCredentials(ctx); err != nil {
		return err
	}

	fmt.Println("HA test setup: building Compose images (once per test binary)...")
	buildOutput, err := h.compose(ctx, "--profile", "ha", "--profile", "timescale", "build")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("image build did not finish within %v (%w)\nOutput: %s",
				prepareTimeout, ctxErr, buildOutput)
		}
		return fmt.Errorf("failed to build images: %w\nOutput: %s", err, buildOutput)
	}

	fmt.Println("HA test setup: Compose images ready")
	return nil
}

// ensureCredentials generates .env.test only when it is absent. CI generates it
// before the suite runs and exports the same values into the test process
// environment; regenerating would rotate the passwords out from under those
// exported values.
func (h *DockerComposeHelper) ensureCredentials(ctx context.Context) error {
	if _, err := os.Stat(h.envFile()); err == nil {
		return nil
	}

	fmt.Println("HA test setup: generating test credentials...")
	credCmd := exec.CommandContext(ctx, "./scripts/generate-test-credentials.sh")
	credCmd.Dir = h.repoRoot()
	if output, err := credCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to generate test credentials: %w\nOutput: %s", err, string(output))
	}
	return nil
}

// repoRoot returns the repository root relative to the package directory, which
// is where `go test` runs this suite from.
func (h *DockerComposeHelper) repoRoot() string {
	return filepath.Join("..", "..", "..")
}

// envFile returns the path to the generated Compose environment file.
func (h *DockerComposeHelper) envFile() string {
	return filepath.Join(h.repoRoot(), ".env.test")
}

// NewDockerComposeHelper creates a new Docker Compose helper
// Uses the unified docker-compose.test.yml with --profile ha
func NewDockerComposeHelper() *DockerComposeHelper {
	return &DockerComposeHelper{
		ComposeFile: "../../../docker-compose.test.yml", // Unified test configuration
		ProjectName: "cfgms-test",                       // Use same project name as other integration tests
	}
}

// StartCluster starts the HA cluster using Docker Compose with --profile ha.
//
// Credentials and images are prepared once per test binary (see ensurePrepared);
// each call then recreates the `ha`-profile containers so the test gets freshly
// started controllers and stewards.
//
// Scope: only `ha`-profile services are created, recreated or removed, and every
// `up` of them runs with --no-deps. The shared TimescaleDB container is reused
// when it is already running (see ensureDatabase): it may belong to another
// Compose project, and other suites use it at the same time.
func (h *DockerComposeHelper) StartCluster(ctx context.Context) error {
	// Step 1: one-time credential generation and image build.
	fmt.Println("Step 1/4: Ensuring credentials and images are prepared...")
	if err := h.ensurePrepared(); err != nil {
		return err
	}

	// Step 2: the controllers need their backing stores before they start. In
	// cluster mode that is both the database and the S3 installer artifact
	// store; the controller fails closed without either.
	fmt.Println("Step 2/4: Ensuring the TimescaleDB and object-store backends are running...")
	if err := h.ensureDatabase(ctx); err != nil {
		return err
	}
	if err := h.ensureBlobStore(ctx); err != nil {
		return err
	}

	// Step 2a: the cluster CA lives in OpenBao, so it must be up first.
	if err := h.ensureVault(ctx); err != nil {
		return err
	}

	// Step 2b: bootstrap the shared CA. Idempotent, so it runs on every
	// StartCluster and short-circuits once the ha_cluster_certs volume is warm.
	if err := h.ensureSharedCA(ctx); err != nil {
		return err
	}

	// Step 3: recreate the controllers and wait for their healthchecks. --wait
	// replaces the dependency ordering that --no-deps switches off, so the
	// stewards started in step 4 still find healthy controllers.
	//
	// The first node is started alone. Cluster-wide secrets that no node has
	// created yet — the audit chain HMAC key above all — are created lazily on
	// first server start, not by --init, which only establishes the CA and
	// storage. Starting all three at once made each read "not found" and write
	// its own copy into the shared database concurrently, and the losers of that
	// race then failed to decrypt the winner's ciphertext:
	//
	//	load audit HMAC key: failed to decrypt secret:
	//	secret ciphertext authentication failed
	//
	// Letting one node establish the shared secrets first removes the race; the
	// remaining two then read what it wrote. Subsequent StartCluster calls find
	// the secrets already present, so this costs one container start, once.
	fmt.Println("Step 3/4: Recreating HA controllers (bootstrap node first)...")

	// All three controllers come down before the bootstrap node goes back up, so
	// that no node of an earlier run (a killed test, a manually started cluster)
	// is still serving or holding the leadership lease.
	stopArgs := append([]string{
		"--profile", "ha",
		"--profile", "timescale",
		"rm", "-f", "-s", "-v",
	}, haControllerServices...)
	if output, err := h.compose(ctx, stopArgs...); err != nil {
		return fmt.Errorf("failed to stop the HA controllers before recreating them: %w\nOutput: %s", err, output)
	}

	if output, err := h.upControllers(ctx, haControllerServices[:1]); err != nil {
		return fmt.Errorf("failed to start the bootstrap HA controller %s: %w\nOutput: %s%s",
			haControllerServices[0], err, output, h.failedServiceLogs(ctx, haControllerServices[0]))
	}

	// The bootstrap node is not part of this step: recreating it would restart
	// it out from under the peers that are joining.
	if output, err := h.upControllers(ctx, haControllerServices[1:]); err != nil {
		return fmt.Errorf("failed to start the remaining HA controllers: %w\nOutput: %s%s",
			err, output, h.failedServiceLogs(ctx, haControllerServices[1:]...))
	}

	// Step 4: recreate the stewards and the HA git server against the
	// controllers that step 3 confirmed healthy.
	fmt.Println("Step 4/4: Recreating stewards and HA git server...")
	args := append([]string{
		"--profile", "ha",
		"--profile", "timescale",
		"up", "-d", "--force-recreate", "--no-deps",
	}, haSupportServices...)
	if output, err := h.compose(ctx, args...); err != nil {
		return fmt.Errorf("failed to start HA support services: %w\nOutput: %s", err, output)
	}

	fmt.Println("HA cluster started")
	return nil
}

// StopCluster stops and removes the HA services this suite owns.
//
// The shared TimescaleDB container is deliberately left running: it is started
// by the CI job (and by `make test-integration-setup` locally) for the whole
// integration suite, and removing it breaks the packages running alongside this
// one.
func (h *DockerComposeHelper) StopCluster(ctx context.Context) error {
	services := make([]string, 0, len(haSupportServices)+len(haControllerServices))
	services = append(services, haSupportServices...)
	services = append(services, haControllerServices...)

	args := append([]string{
		"--profile", "ha",
		"--profile", "timescale",
		"rm", "-f", "-s", "-v",
	}, services...)
	output, err := h.compose(ctx, args...)
	if err != nil {
		return fmt.Errorf("failed to stop HA services: %w\nOutput: %s", err, output)
	}

	return nil
}

// ensureDatabase makes sure the TimescaleDB container the HA controllers use is
// running, without recreating it when another Compose project owns it.
func (h *DockerComposeHelper) ensureDatabase(ctx context.Context) error {
	if containerRunning(ctx, sharedDatabaseContainer) {
		fmt.Printf("Reusing the running %s container\n", sharedDatabaseContainer)
		return nil
	}

	output, err := h.compose(ctx,
		"--profile", "timescale",
		"up", "-d", "--wait", "--wait-timeout", strconv.Itoa(int(databaseReadyTimeout.Seconds())),
		sharedDatabaseService)
	if err != nil {
		return fmt.Errorf("failed to start %s: %w\nOutput: %s", sharedDatabaseService, err, output)
	}
	return nil
}

// ensureBlobStore makes sure the S3-compatible object store is running. Like
// ensureDatabase it reuses an already-running container rather than recreating
// shared infrastructure out from under a concurrent suite.
func (h *DockerComposeHelper) ensureBlobStore(ctx context.Context) error {
	if containerRunning(ctx, blobStoreContainer) {
		fmt.Printf("Reusing the running %s container\n", blobStoreContainer)
		return nil
	}

	output, err := h.compose(ctx,
		"--profile", "ha",
		"up", "-d", "--wait", "--wait-timeout", strconv.Itoa(int(databaseReadyTimeout.Seconds())),
		blobStoreService)
	if err != nil {
		return fmt.Errorf("failed to start %s: %w\nOutput: %s", blobStoreService, err, output)
	}
	return nil
}

// ensureVault makes sure the OpenBao instance holding the cluster CA is running
// and healthy, reusing an already-running container.
func (h *DockerComposeHelper) ensureVault(ctx context.Context) error {
	if containerRunning(ctx, vaultContainer) {
		fmt.Printf("Reusing the running %s container\n", vaultContainer)
		return nil
	}

	output, err := h.compose(ctx,
		"--profile", "ha",
		"up", "-d", "--wait", "--wait-timeout", strconv.Itoa(int(databaseReadyTimeout.Seconds())),
		vaultService)
	if err != nil {
		return fmt.Errorf("failed to start %s: %w\nOutput: %s", vaultService, err, output)
	}
	return nil
}

// ensureSharedCA runs the one-shot CA bootstrap and waits for it to exit.
//
// --exit-code-from makes Compose propagate the service's exit status, so a
// failed bootstrap surfaces here instead of as three separate "controller not
// initialized" startup failures further down.
func (h *DockerComposeHelper) ensureSharedCA(ctx context.Context) error {
	output, err := h.compose(ctx,
		"--profile", "ha",
		"up", "--no-deps", "--exit-code-from", caInitService, caInitService)
	if err != nil {
		return fmt.Errorf("failed to bootstrap the shared HA certificate authority: %w\nOutput: %s%s",
			err, output, h.failedServiceLogs(ctx, caInitService))
	}
	return nil
}

// maxStartRepeats bounds how often one controller start step is repeated.
const maxStartRepeats = 2

// databaseLookupFailure is in the log of a controller that exited because the
// DNS service of the container network did not answer for the database. In
// production the service unit starts such a controller again. The host entries
// of the controllers (x-ha-hosts in the compose file) should prevent it.
const databaseLookupFailure = "lookup " + sharedDatabaseService

// retryStart reports whether a failed start step may run again: at least one
// controller exited, and the log of every exited one holds a failed lookup of
// the database.
func retryStart(exitedLogs map[string]string) bool {
	for _, logs := range exitedLogs {
		if !strings.Contains(logs, databaseLookupFailure) {
			return false
		}
	}
	return len(exitedLogs) > 0
}

// upControllers starts fresh containers of services and waits until they are
// healthy. It repeats the start only as retryStart allows.
func (h *DockerComposeHelper) upControllers(ctx context.Context, services []string) (string, error) {
	// Both profiles are enabled so the Compose model resolves: the controllers
	// declare depends_on the `timescale`-profile database. --no-deps then keeps
	// `up` from creating that database, which ensureDatabase has accounted for.
	profiles := []string{"--profile", "ha", "--profile", "timescale"}
	up := func(flags ...string) (string, error) {
		args := append(slices.Clone(profiles), "up", "-d", "--no-deps",
			"--wait", "--wait-timeout", strconv.Itoa(int(controllerReadyTimeout.Seconds())))
		args = append(args, flags...)
		return h.compose(ctx, append(args, services...)...)
	}

	output, err := up("--force-recreate")
	for repeat := 1; err != nil && repeat <= maxStartRepeats; repeat++ {
		exited := h.exitedServiceLogs(ctx, services...)
		if !retryStart(exited) {
			break
		}
		names := slices.Sorted(maps.Keys(exited))
		fmt.Printf("HA test setup: %v could not look up %s, starting again (repeat %d of %d)\n",
			names, sharedDatabaseService, repeat, maxStartRepeats)
		// Removed so that the next log holds no line of this attempt.
		rm := append(append(slices.Clone(profiles), "rm", "-f", "-s", "-v"), names...)
		if rmOutput, rmErr := h.compose(ctx, rm...); rmErr != nil {
			return output + rmOutput, errors.Join(err, rmErr)
		}
		output, err = up()
	}
	return output, err
}

// exitedServiceLogs returns the logs of every named service whose container is
// not running. Diagnostics must never mask the original failure, so a log that
// cannot be read is replaced by a note.
func (h *DockerComposeHelper) exitedServiceLogs(ctx context.Context, services ...string) map[string]string {
	exited := make(map[string]string)
	for _, service := range services {
		container, ok := haServiceContainers[service]
		if !ok || containerRunning(ctx, container) {
			continue
		}

		logs, err := h.GetContainerLogs(ctx, service)
		if err != nil {
			logs = fmt.Sprintf("logs unavailable: %v", err)
		}
		exited[service] = logs
	}
	return exited
}

// failedServiceLogs formats the logs of the exited services for an error
// message. Compose alone reports only "container X exited (1)".
func (h *DockerComposeHelper) failedServiceLogs(ctx context.Context, services ...string) string {
	exited := h.exitedServiceLogs(ctx, services...)
	var b strings.Builder
	for _, service := range services {
		if logs, ok := exited[service]; ok {
			fmt.Fprintf(&b, "\n--- %s logs ---\n%s", haServiceContainers[service], tailLines(logs, containerLogTailLines))
		}
	}
	return b.String()
}

// containerLogTailLines bounds how much of a failed container's output is
// attached to an error. The startup failures this captures report their cause
// in the last few lines, and an unbounded dump would bury it.
const containerLogTailLines = 40

// allLogLines asks GetStewardLogs for the whole file rather than a tail. `tail
// -n` with a count larger than the file simply returns the file.
const allLogLines = 1000000

// tailLines returns the last n lines of s.
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) <= n {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

// containerRunning reports whether a container with the given name exists and
// is running. A missing container makes `docker container inspect` exit
// non-zero, which is reported as "not running" rather than as an error.
func containerRunning(ctx context.Context, name string) bool {
	// #nosec G204 -- fixed argv; name is a package-level constant.
	cmd := exec.CommandContext(ctx, "docker", "container", "inspect", "-f", "{{.State.Running}}", name)
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(output)) == "true"
}

// compose runs `docker compose` against this suite's file, env file and project
// and returns the combined output.
func (h *DockerComposeHelper) compose(ctx context.Context, args ...string) (string, error) {
	argv := append([]string{
		"compose",
		"-f", h.ComposeFile,
		"--env-file", h.envFile(),
		"-p", h.ProjectName,
	}, args...)

	// #nosec G204 -- integration-only Docker Compose invocation; executable is
	// fixed and all variable arguments are owned by the local HA test harness.
	cmd := exec.CommandContext(ctx, "docker", argv...)
	cmd.Env = composeEnv()
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// composeEnv returns the environment for a `docker compose` invocation: this
// process's environment with CFGMS_SECRETS_KEY_FILE removed.
//
// Compose resolves ${VAR} from the shell environment first and only then from
// --env-file, so the value TestMain sets via testutil.ProvisionSecretsEnv wins
// over the one in .env.test. That key is generated fresh per test binary in a
// temporary directory that is deleted on exit, while the Compose volumes and the
// cfgms_ha_test database it protects survive between runs. The next run's
// controllers therefore booted with a new key against secrets sealed under the
// old one and every node died at startup:
//
//	failed to initialize audit manager: load audit HMAC key:
//	failed to decrypt secret: secret ciphertext authentication failed
//
// The audit HMAC key is written once, on first boot, into the shared database
// (pkg/audit.WithSecretsStore), so this is unrecoverable without wiping state —
// the suite passed only on a freshly pruned Docker host and failed on every
// rerun. Dropping the variable here restores the pairing the design intends:
// containers use the .env.test key, whose lifetime matches the volumes', and
// the ephemeral key stays scoped to in-process controller construction, which is
// what ProvisionSecretsEnv documents itself as covering.
func composeEnv() []string {
	const secretsKeyVar = "CFGMS_SECRETS_KEY_FILE="

	environ := os.Environ()
	filtered := make([]string, 0, len(environ))
	for _, entry := range environ {
		if strings.HasPrefix(entry, secretsKeyVar) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

// GetContainerLogs retrieves logs from a specific container, both streams.
func (h *DockerComposeHelper) GetContainerLogs(ctx context.Context, service string) (string, error) {
	output, err := h.compose(ctx, "logs", "--no-color", service)
	if err != nil {
		return "", fmt.Errorf("failed to get logs for %s: %w\nOutput: %s", service, err, output)
	}
	return output, nil
}

// GetStewardLogs returns the last lines of the steward's structured log. The HA
// stewards use the file logging provider, so their container stdout holds only
// a startup banner; the records are in CFGMS_LOG_DIR inside the container.
func (h *DockerComposeHelper) GetStewardLogs(ctx context.Context, stewardName string, lines int) (string, error) {
	// #nosec G204 -- integration-only Docker Compose exec; the service name is
	// a harness constant and the shell command is fixed apart from the numeric
	// tail count.
	cmd := exec.CommandContext(ctx, "docker", "compose",
		"-f", h.ComposeFile,
		"--env-file", h.envFile(),
		"-p", h.ProjectName,
		"exec", "-T", stewardName,
		"sh", "-c", fmt.Sprintf("cat /tmp/cfgms/*.log 2>/dev/null | tail -n %d", lines))
	cmd.Env = composeEnv()

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get steward logs for %s: %w", stewardName, err)
	}

	return string(output), nil
}

// stewardIDPattern matches the identifier the controller assigns at
// registration, as the steward records it in its own structured log. The
// trailing "(?:-[0-9a-f]+)?" tolerates both the legacy steward-<nanos> shape
// and the current steward-<nanos>-<hex> shape minted by generateStewardID
// (features/controller/api/handlers_registration.go).
var stewardIDPattern = regexp.MustCompile(`"steward_id":"(steward-[0-9]+(?:-[0-9a-f]+)?)"`)

// StewardID returns the identifier the controller assigned to stewardName.
//
// The controller mints this at registration via generateStewardID
// (features/controller/api/handlers_registration.go), which appends 8
// cryptographically random bytes to the timestamp, and returns it in the
// registration response, which the steward logs. It is not derivable from the
// Compose service name: these tests previously addressed
// GET /api/v1/stewards/{id} as "<service>-1" (e.g. "steward-east-1"), a value no
// controller ever issues, so every lookup answered 404 and every steward was
// reported "disconnected" no matter how healthy the connection was.
//
// The steward's own log is the authority — it is the party that received the
// assignment. The whole file is read rather than a tail, because registration
// happens once at startup and later chatter pushes it out of any fixed window.
func (h *DockerComposeHelper) StewardID(ctx context.Context, stewardName string) (string, error) {
	logs, err := h.GetStewardLogs(ctx, stewardName, allLogLines)
	if err != nil {
		return "", err
	}

	match := stewardIDPattern.FindStringSubmatch(logs)
	if match == nil {
		return "", fmt.Errorf("no controller-assigned steward ID in %s logs; it has not completed registration", stewardName)
	}
	return match[1], nil
}

// Messages of the steward's gRPC control plane provider
// (pkg/controlplane/providers/grpc) about its connection.
const (
	firstConnectMessage   = "gRPC control plane client connected"
	reconnectMessage      = "reconnected to controller"
	connectionLostMessage = "ControlChannel receive error"
)

// controlPlaneAddrPattern captures the host of the controller address in a
// connect record.
var controlPlaneAddrPattern = regexp.MustCompile(`"addr":"([^":]+):[0-9]+"`)

// parseConnectionHistory reads a whole steward log. connected is true when the
// last connection event is a connect or reconnect, controller is then the host
// it names, and connections counts all connects and reconnects.
func parseConnectionHistory(logs string) (connected bool, controller string, connections int) {
	for _, line := range strings.Split(logs, "\n") {
		switch {
		case strings.Contains(line, firstConnectMessage), strings.Contains(line, reconnectMessage):
			connected, controller = true, "unknown"
			if match := controlPlaneAddrPattern.FindStringSubmatch(line); match != nil {
				controller = match[1]
			}
			connections++
		case strings.Contains(line, connectionLostMessage):
			connected, controller = false, ""
		}
	}
	return connected, controller, connections
}

// CheckStewardConnection reports whether stewardName holds a control plane
// connection now, and the host name of the controller it is connected to. The
// failover tests compare that name with Compose service names.
func (h *DockerComposeHelper) CheckStewardConnection(ctx context.Context, stewardName string) (bool, string, error) {
	logs, err := h.GetStewardLogs(ctx, stewardName, allLogLines)
	if err != nil {
		return false, "", err
	}
	connected, controller, _ := parseConnectionHistory(logs)
	return connected, controller, nil
}

// StopService stops a specific service in the cluster
func (h *DockerComposeHelper) StopService(ctx context.Context, service string) error {
	return h.serviceCommand(ctx, service, "stop")
}

// StartService starts a stopped controller again. It starts the container and
// not the Compose service: `docker compose start` looks for the depends_on
// services in its own project, and the shared database can belong to another
// one (see sharedDatabaseContainer).
func (h *DockerComposeHelper) StartService(ctx context.Context, service string) error {
	container, ok := haServiceContainers[service]
	if !ok {
		return fmt.Errorf("failed to start %s: not a service with a known container", service)
	}
	// #nosec G204 -- fixed argv; container is a value of a package-level map.
	if output, err := exec.CommandContext(ctx, "docker", "start", container).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to start %s: %w\nOutput: %s", container, err, output)
	}
	return nil
}

// restartStopTimeout is how many seconds a restarted service has to stop before
// it is killed. It is the default of Docker.
const restartStopTimeout = "10"

// RestartService restarts a service with a clean stop. It names the stop
// timeout because podman 4 and 5 take a restart without one as timeout 0 on
// their Docker API and kill the service at once. Its peers then learn of the
// loss only from their idle timeouts.
func (h *DockerComposeHelper) RestartService(ctx context.Context, service string) error {
	return h.serviceCommand(ctx, service, "restart", "--timeout", restartStopTimeout)
}

// serviceCommand runs one Compose lifecycle command, with its flags, on a service.
func (h *DockerComposeHelper) serviceCommand(ctx context.Context, service string, command ...string) error {
	args := append([]string{"--profile", "ha", "--profile", "timescale"}, command...)
	output, err := h.compose(ctx, append(args, service)...)
	if err != nil {
		return fmt.Errorf("failed to %s %s: %w\nOutput: %s", command[0], service, err, output)
	}
	return nil
}

// GetServiceStatus checks if all specified services are running
func (h *DockerComposeHelper) GetServiceStatus(ctx context.Context, services ...string) (map[string]bool, error) {
	// #nosec G204 -- integration-only Docker Compose status invocation with a
	// fixed argument vector; requested services are filtered in Go afterward.
	cmd := exec.CommandContext(ctx, "docker", "compose",
		"-f", h.ComposeFile,
		"--env-file", h.envFile(),
		"-p", h.ProjectName,
		"ps", "--services", "--filter", "status=running")
	cmd.Env = composeEnv()

	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to get service status: %w", err)
	}

	runningServices := make(map[string]bool)
	for _, service := range services {
		runningServices[service] = false
	}

	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			runningServices[line] = true
		}
	}

	return runningServices, nil
}

// WaitForServices waits for all specified services to be running
func (h *DockerComposeHelper) WaitForServices(ctx context.Context, timeout time.Duration, services ...string) error {
	deadline := time.Now().Add(timeout)

	var missing []string
	var statusErr error
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var status map[string]bool
		if status, statusErr = h.GetServiceStatus(ctx, services...); statusErr != nil {
			time.Sleep(2 * time.Second)
			continue
		}

		missing = slices.DeleteFunc(slices.Clone(services), func(service string) bool { return status[service] })
		if len(missing) == 0 {
			return nil
		}

		time.Sleep(2 * time.Second)
	}

	var logs strings.Builder
	for _, service := range missing {
		output, err := h.GetContainerLogs(ctx, service)
		if err != nil {
			output = err.Error()
		}
		fmt.Fprintf(&logs, "\n--- %s logs ---\n%s", service, tailLines(output, containerLogTailLines))
	}
	return errors.Join(fmt.Errorf("services did not start within %v, not running: %v%s", timeout, missing, logs.String()), statusErr)
}
