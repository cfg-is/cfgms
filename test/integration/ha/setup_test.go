// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/testutil"
)

// Controller endpoints used by every test in this package.
//
// The HA controllers publish their HTTP API on the host (9080/9081/9082) and
// listen on the same port inside the cfgms-test Compose network. Which of the
// two addresses works depends on where the test binary runs:
//
//   - on a developer host, the published ports are reachable on localhost;
//   - in a container attached to that network (make test-integration-ha, and
//     the HA job of production-gates.yml), the controllers must be addressed by
//     their Compose service names.
var (
	controllerEastURL    = controllerEndpoint("controller-east", 9080)
	controllerCentralURL = controllerEndpoint("controller-central", 9081)
	controllerWestURL    = controllerEndpoint("controller-west", 9082)
)

// haStewardTenant is the tenant the HA stewards belong to. They register with
// the seeded "integration_reusable" token, which carries this tenant
// (features/controller/server.Server, CFGMS_SEED_TEST_TOKENS block), and the
// API keys this suite authenticates with are scoped to it. Steward reads and
// configuration pushes are both tenant-scoped, so naming any other tenant here
// produces STEWARD_NOT_FOUND and 403 rather than a visible authorization error.
const haStewardTenant = "test-tenant-integration"

// certServerName is the name verified during the TLS handshake with an HA
// controller, pinned here rather than taken from the dial address.
//
// The controllers' server certificate carries every name the cluster is reached
// by: test/fixtures/ha/controller-ha.cfg lists localhost, cfgms-controller and
// all three controller-<region> names under certificate.server.dns_names, and
// docker-compose.test.yml also sets CFGMS_EXTERNAL_HOSTNAME per node, which
// initialization.TransportCertSANs merges in. "localhost" is in that set on
// every node, so pinning it verifies whether the tests address a controller by
// service name (in-container) or through a published port (on the host). The
// handshake is fully verified against the cluster's CA either way; only the
// expected name is fixed.
const certServerName = "localhost"

// controllerEndpoint returns the base URL for an HA controller service.
func controllerEndpoint(service string, port int) string {
	host := "localhost"
	if testutil.RunningInContainer() {
		host = service
	}
	return fmt.Sprintf("https://%s:%d", host, port)
}

// controllerTLSConfig returns the TLS settings shared by the suite's HTTP
// clients: TLS 1.3 and, when addressing containers by service name, the
// certificate name to verify against.
func controllerTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if testutil.RunningInContainer() {
		cfg.ServerName = certServerName
	}
	return cfg
}

// getDockerCACert extracts the CA certificate PEM from a Docker container.
// The certificate is read from /app/certs/ca/ca.crt (default CFGMS cert path inside Docker).
func getDockerCACert(containerName string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", containerName, "cat", "/app/certs/ca/ca.crt")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to read CA cert from container %s: %w", containerName, err)
	}
	return output, nil
}

// buildTLSClient creates an HTTP client with the CA cert from the given Docker container.
// Falls back to the system root pool when Docker is unavailable.
func buildTLSClient(containerName string) *http.Client {
	tlsConfig := controllerTLSConfig()
	if caCertPEM, err := getDockerCACert(containerName); err == nil {
		caCertPool := x509.NewCertPool()
		if caCertPool.AppendCertsFromPEM(caCertPEM) {
			tlsConfig.RootCAs = caCertPool
		}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
}

// buildMultiControllerTLSClient creates an HTTP client with CA certs from all specified containers.
// This allows a single client to talk to multiple controllers that have different CAs.
// RootCAs is only set when at least one cert is successfully parsed; otherwise the system root pool
// is used so the client never proceeds with an empty trust pool.
func buildMultiControllerTLSClient(containerNames ...string) *http.Client {
	caCertPool := x509.NewCertPool()
	certsAdded := false
	for _, name := range containerNames {
		if caCertPEM, err := getDockerCACert(name); err == nil {
			if caCertPool.AppendCertsFromPEM(caCertPEM) {
				certsAdded = true
			}
		}
	}
	tlsConfig := controllerTLSConfig()
	if certsAdded {
		tlsConfig.RootCAs = caCertPool
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
}

// TestMain sets up the process-level environment for the HA suite.
//
// The only precondition is a reachable Docker daemon, which the whole cluster
// is built from. Without one the suite reports a skip and exits 0, except under
// CFGMS_TEST_INTEGRATION=1, which the jobs that run Docker suites set: there an
// unreachable daemon is a broken job, so the suite fails instead of turning
// green without running anything.
//
// Images are built once per test binary (DockerComposeHelper.ensurePrepared),
// because a build in every test does not fit the binary time limit. The database
// container is shared with other suites and is reused, never recreated, because
// container names are global to the daemon (StartCluster).
//
// The controller containers take CFGMS_SECRETS_KEY_FILE from .env.test (see
// composeEnv). The value provisioned here covers only controller code that runs
// in this process.
func TestMain(m *testing.M) {
	if err := checkDockerAvailable(); err != nil {
		if os.Getenv("CFGMS_TEST_INTEGRATION") == "1" {
			fmt.Fprintf(os.Stderr, "test/integration/ha: %v (CFGMS_TEST_INTEGRATION=1 requires Docker)\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[SKIP] test/integration/ha: %v\n", err)
		os.Exit(0)
	}

	cleanup, err := testutil.ProvisionSecretsEnv("cfgms-ha-integration-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "provision test secrets: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// checkDockerAvailable returns nil if the Docker daemon is reachable, or an
// error if docker info fails or times out.
func checkDockerAvailable() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- no user input; fixed command for environment probe only.
	cmd := exec.CommandContext(ctx, "docker", "info")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker not available: %w", err)
	}
	return nil
}
