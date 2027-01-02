// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleetkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// FleetControllerHTTP is the fleet controller's HTTPS base URL as reachable from the test host.
const FleetControllerHTTP = "https://localhost:8090"

// validFleetContainers is the allowlist of permitted container names.
var validFleetContainers = map[string]bool{
	"fleet-controller": true,
	"fleet-steward-1":  true,
	"fleet-steward-2":  true,
}

// FleetTestSuite holds shared state for the fleet walkthrough test sequence.
type FleetTestSuite struct {
	ControllerURL string
	HTTPClient    *http.Client      // mTLS client (admin bundle) for authenticated endpoints
	StewardIDs    map[string]string // container name → steward ID
	TmpDir        string            // scratch dir for the admin bundle and patched config files
	BundlePath    string            // admin bundle file on disk, passed to `cfg --bundle`
}

// cfgBinary returns the path to the cfg CLI binary. CFG_BINARY is exported by
// make test-e2e-fleet; it falls back to "cfg" on PATH for ad-hoc local runs.
func cfgBinary() string {
	if b := os.Getenv("CFG_BINARY"); b != "" {
		return b
	}
	return "cfg"
}

// adminBundle mirrors the YAML structure of the fleet controller's persisted
// /app/data/admin.bundle.yaml.
type adminBundle struct {
	CertPEM       string `yaml:"cert_pem"`
	KeyPEM        string `yaml:"key_pem"`
	CAPEM         string `yaml:"ca_pem"`
	ControllerURL string `yaml:"controller_url"`
}

// stewardAPIResponse is the data envelope from GET /api/v1/stewards/{id}.
type stewardAPIResponse struct {
	Data struct {
		ID              string `json:"id"`
		ConnectionState string `json:"connection_state"`
	} `json:"data"`
}

// SetupFleetSuite initialises the fleet test suite.
// Immediately skips if CFGMS_FLEET_TEST=1 is not set.
func SetupFleetSuite(t *testing.T) *FleetTestSuite {
	t.Helper()

	if os.Getenv("CFGMS_FLEET_TEST") != "1" {
		t.Skip("Fleet E2E tests require CFGMS_FLEET_TEST=1 (run via: make test-e2e-fleet)")
	}

	s := &FleetTestSuite{
		ControllerURL: "https://localhost:8090",
		StewardIDs:    make(map[string]string),
		TmpDir:        t.TempDir(),
	}

	for _, name := range []string{"fleet-controller", "fleet-steward-1", "fleet-steward-2"} {
		if !s.WaitForContainerHealthy(t, name, 90*time.Second) {
			t.Fatalf("container %s did not reach healthy state within 90s", name)
		}
	}

	if err := s.RebuildClients(t); err != nil {
		t.Fatalf("failed to build HTTP clients: %v", err)
	}

	// Distribute the controller's self-signed CA to each steward so the steward
	// retry loop can complete TLS verification against the controller. The
	// docker-compose fleet steward services do not mount any CA at start time —
	// without this step they retry forever with "x509: certificate signed by
	// unknown authority" and never register. In production this is the install
	// package's job (and TestFleetInstallPackageFlow exercises that full path);
	// here in suite setup we use a direct docker cp from the controller's
	// pkg/cert storage location for speed and to keep the install-package test
	// independently meaningful.
	s.distributeControllerCAToStewards(t)

	for _, name := range []string{"fleet-steward-1", "fleet-steward-2"} {
		id, err := s.GetStewardIDFromLogs(t, name)
		if err != nil {
			t.Fatalf("failed to get steward ID from %s: %v", name, err)
		}
		s.StewardIDs[name] = id
		t.Logf("Fleet suite: %s → steward ID %s", name, id)
	}

	return s
}

// distributeControllerCAToStewards extracts the controller's self-signed CA
// from /app/certs/ca/ca.crt (per controller.cfg's certificate.ca_path setting
// inside fleet-controller) and writes it to /etc/cfgms/controller-ca.crt on
// each fleet steward. The stewards' 5s retry loop picks up the new cert on
// its next attempt and completes TLS verification against the controller.
func (s *FleetTestSuite) distributeControllerCAToStewards(t *testing.T) {
	t.Helper()

	hostCA := filepath.Join(s.TmpDir, "controller-ca.crt")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	out, err := exec.CommandContext(ctx, "docker", "cp",
		"fleet-controller:/app/certs/ca/ca.crt", hostCA).CombinedOutput()
	require.NoError(t, err, "extract controller CA: %s", string(out))

	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		DockerExecRoot(t, container, "mkdir", "-p", "/etc/cfgms")
		DockerExecRoot(t, container, "chmod", "755", "/etc/cfgms")

		cpCtx, cpCancel := context.WithTimeout(context.Background(), 10*time.Second)
		// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
		cpOut, cpErr := exec.CommandContext(cpCtx, "docker", "cp",
			hostCA, fmt.Sprintf("%s:/etc/cfgms/controller-ca.crt", container)).CombinedOutput()
		cpCancel()
		require.NoError(t, cpErr, "place CA in %s: %s", container, string(cpOut))

		DockerExecRoot(t, container, "chmod", "644", "/etc/cfgms/controller-ca.crt")
		t.Logf("Distributed controller CA to %s:/etc/cfgms/controller-ca.crt", container)
	}
}

// RebuildClients re-extracts the admin bundle from fleet-controller and rebuilds both clients.
// Call this after a controller restart (the admin bundle changes on every init).
func (s *FleetTestSuite) RebuildClients(t *testing.T) error {
	t.Helper()

	bundleYAML, err := s.DockerExec(t, "fleet-controller", "cat", "/app/data/admin.bundle.yaml")
	if err != nil {
		return fmt.Errorf("read admin bundle: %w", err)
	}

	var bundle adminBundle
	if err := yaml.Unmarshal([]byte(bundleYAML), &bundle); err != nil {
		return fmt.Errorf("parse admin bundle: %w", err)
	}
	if bundle.CertPEM == "" || bundle.KeyPEM == "" || bundle.CAPEM == "" {
		return fmt.Errorf("admin bundle incomplete (cert=%v key=%v ca=%v)",
			bundle.CertPEM != "", bundle.KeyPEM != "", bundle.CAPEM != "")
	}

	// Persist the bundle to disk so the `cfg` CLI can authenticate via --bundle.
	// The controller regenerates the bundle on every init, so this is rewritten
	// after each controller restart.
	s.BundlePath = filepath.Join(s.TmpDir, "admin.bundle.yaml")
	if err := os.WriteFile(s.BundlePath, []byte(bundleYAML), 0o600); err != nil {
		return fmt.Errorf("write admin bundle file: %w", err)
	}

	clientCert, err := tls.X509KeyPair([]byte(bundle.CertPEM), []byte(bundle.KeyPEM))
	if err != nil {
		return fmt.Errorf("load admin cert/key pair: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(bundle.CAPEM)) {
		return fmt.Errorf("parse CA cert from admin bundle")
	}

	s.HTTPClient = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{clientCert},
				RootCAs:      caPool,
				MinVersion:   tls.VersionTLS13,
			},
		},
	}

	return nil
}

// ValidateFleetContainer returns an error if name is not in the fleet allowlist.
func ValidateFleetContainer(name string) error {
	if !validFleetContainers[name] {
		return fmt.Errorf("container %q not in fleet allowlist", name)
	}
	return nil
}

// DockerExec runs args in a named container and returns stdout output.
func (s *FleetTestSuite) DockerExec(t *testing.T, container string, args ...string) (string, error) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmdArgs := append([]string{"exec", container}, args...)
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	out, err := exec.CommandContext(ctx, "docker", cmdArgs...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker exec %s %v: %w (output: %s)", container, args, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// stewardIDPollAttempts × stewardIDPollInterval = ~90s window. The first
// registration attempt after distributeControllerCAToStewards may still be
// in-flight (5s retry loop in the steward command), so we need headroom beyond a
// single retry cycle. Without this margin the steward ID may not appear before the
// poll exits — see prior fleet-e2e timing failure on Issue #1709.
const (
	stewardIDPollAttempts = 90
	stewardIDPollInterval = 1 * time.Second
)

// GetStewardIDFromLogs returns the steward ID from the newest /tmp/cfgms log file
// in the container. It keeps polling while the log carries only redacted
// steward_id values (ParseStewardIDFromLogText), so it never returns "steward-…"
// (Issue #6346). Every caller shares this behaviour.
func (s *FleetTestSuite) GetStewardIDFromLogs(t *testing.T, container string) (string, error) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		return "", err
	}
	return pollStewardID(t, container, stewardIDPollAttempts, stewardIDPollInterval, func() (string, error) {
		return s.ReadStewardLog(t, container)
	})
}

// pollStewardID reads the steward log with read up to attempts times, interval
// apart, and returns the first complete steward ID it finds. A read that fails, or
// whose log holds no complete ID yet (empty, or only redacted values), is retried.
func pollStewardID(t *testing.T, container string, attempts int, interval time.Duration, read func() (string, error)) (string, error) {
	t.Helper()
	for attempt := 1; attempt <= attempts; attempt++ {
		if logText, err := read(); err == nil {
			if id, ok := ParseStewardIDFromLogText(logText); ok {
				return id, nil
			}
		}
		if attempt%10 == 0 {
			t.Logf("Waiting for a complete steward ID in %s logs (attempt %d/%d)...", container, attempt, attempts)
		}
		if attempt < attempts {
			time.Sleep(interval)
		}
	}
	return "", fmt.Errorf("complete steward ID not found in %s logs after %d attempts", container, attempts)
}

// WaitForContainerHealthy polls docker ps until the container reports healthy or timeout expires.
func (s *FleetTestSuite) WaitForContainerHealthy(t *testing.T, container string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
		out, err := exec.CommandContext(ctx, "docker", "ps",
			"--filter", "name="+container,
			"--filter", "health=healthy",
			"--format", "{{.Names}}").CombinedOutput()
		cancel()
		if err == nil && strings.Contains(string(out), container) {
			t.Logf("Container %s is healthy", container)
			return true
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("Container %s did not reach healthy within %v", container, timeout)
	return false
}

// WaitForConvergence polls GET /api/v1/stewards/{id} until connection_state == "connected".
func (s *FleetTestSuite) WaitForConvergence(t *testing.T, stewardID string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		state, err := s.GetStewardConnectionState(t, stewardID)
		if err == nil && state == "connected" {
			t.Logf("Steward %s: connection_state=connected", stewardID)
			return true
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("Steward %s did not reach connected state within %v", stewardID, timeout)
	return false
}

// GetStewardConnectionState returns connection_state from GET /api/v1/stewards/{id}.
func (s *FleetTestSuite) GetStewardConnectionState(t *testing.T, stewardID string) (string, error) {
	t.Helper()
	url := fmt.Sprintf("%s/api/v1/stewards/%s", s.ControllerURL, stewardID)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("GET %s: status %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var apiResp stewardAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return "", fmt.Errorf("decode steward response: %w", err)
	}
	return apiResp.Data.ConnectionState, nil
}

// UploadConfig uploads configPath to a steward using the `cfg config upload` CLI —
// the same user-facing command an operator runs. The config's steward.id is patched
// to stewardID in a temp copy first, and the admin bundle extracted from
// fleet-controller authenticates the mTLS request.
func (s *FleetTestSuite) UploadConfig(t *testing.T, stewardID, configPath string) error {
	t.Helper()

	if s.BundlePath == "" {
		return fmt.Errorf("admin bundle path not set; call rebuildClients first")
	}

	rawYAML, err := os.ReadFile(configPath) // #nosec G304 -- configPath is the test-controlled admin bundle path, local test tooling
	if err != nil {
		return fmt.Errorf("read %s: %w", configPath, err)
	}

	var cfg map[string]interface{}
	if err := yaml.Unmarshal(rawYAML, &cfg); err != nil {
		return fmt.Errorf("parse config YAML: %w", err)
	}
	if section, ok := cfg["steward"].(map[string]interface{}); ok {
		section["id"] = stewardID
	}
	patched, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal patched config: %w", err)
	}

	tmpConfig := filepath.Join(s.TmpDir, "upload-"+stewardID+".yaml")
	if err := os.WriteFile(tmpConfig, patched, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 - cfgBinary() and all args are test-controlled, not user input.
	cmd := exec.CommandContext(ctx, cfgBinary(),
		"config", "upload", tmpConfig,
		"--steward", stewardID,
		"--bundle", s.BundlePath,
		"--url", s.ControllerURL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("cfg config upload for %s: %w (output: %s)",
			stewardID, err, strings.TrimSpace(string(out)))
	}

	t.Logf("Config uploaded for steward %s via cfg config upload: %s",
		stewardID, strings.TrimSpace(string(out)))
	return nil
}

// ContainerRestart restarts a fleet container and waits for it to reach healthy.
func (s *FleetTestSuite) ContainerRestart(t *testing.T, container string, healthTimeout time.Duration) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		t.Fatalf("containerRestart: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	if out, err := exec.CommandContext(ctx, "docker", "restart", "-t", "10", container).CombinedOutput(); err != nil {
		t.Fatalf("docker restart %s: %v (output: %s)", container, err, strings.TrimSpace(string(out)))
	}
	t.Logf("Restarted %s; waiting for healthy...", container)
	if !s.WaitForContainerHealthy(t, container, healthTimeout) {
		t.Fatalf("container %s did not reach healthy after restart", container)
	}
}

// ContainerStop stops a fleet container (its writable layer — including the
// stored steward cert — survives; only the /test-workspace tmpfs is cleared).
func (s *FleetTestSuite) ContainerStop(t *testing.T, container string) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		t.Fatalf("containerStop: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	if out, err := exec.CommandContext(ctx, "docker", "stop", container).CombinedOutput(); err != nil {
		t.Fatalf("docker stop %s: %v (output: %s)", container, err, strings.TrimSpace(string(out)))
	}
	t.Logf("Stopped %s", container)
}

// ContainerStart starts a previously stopped fleet container and waits for healthy.
func (s *FleetTestSuite) ContainerStart(t *testing.T, container string, healthTimeout time.Duration) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		t.Fatalf("containerStart: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	if out, err := exec.CommandContext(ctx, "docker", "start", container).CombinedOutput(); err != nil {
		t.Fatalf("docker start %s: %v (output: %s)", container, err, strings.TrimSpace(string(out)))
	}
	t.Logf("Started %s; waiting for healthy...", container)
	if !s.WaitForContainerHealthy(t, container, healthTimeout) {
		t.Fatalf("container %s did not reach healthy after start", container)
	}
}

// ReadStewardLog returns the contents of the most recent steward log file.
// The steward exposes no HTTP status endpoint; its structured log is the
// authoritative local record of convergence and drift events.
func (s *FleetTestSuite) ReadStewardLog(t *testing.T, container string) (string, error) {
	t.Helper()
	return s.DockerExec(t, container, "sh", "-c",
		`ls -t /tmp/cfgms/cfgms-*.log 2>/dev/null | head -1 | xargs cat 2>/dev/null`)
}

const UpgradeAPIKey = "cfgms-upgrade-test-key"

// upgradeStatusResponse mirrors the controller's APIResponse wrapper for upgrade records.
type upgradeStatusResponse struct {
	Data struct {
		Status string `json:"status"`
	} `json:"data"`
}

// FetchUpgradeStatus polls GET /api/v1/stewards/upgrade/{upgrade_id} until the status
// is terminal (committed, failed, rolled_back) or the timeout expires.
// Returns the last observed status string, or "timeout" if no terminal status was seen.
func FetchUpgradeStatus(t *testing.T, client *http.Client, upgradeID string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := "unknown"
	for time.Now().Before(deadline) {
		url := fmt.Sprintf("%s/api/v1/stewards/upgrade/%s", FleetControllerHTTP, upgradeID)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		req.Header.Set("X-API-Key", UpgradeAPIKey)
		resp, err := client.Do(req)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			time.Sleep(2 * time.Second)
			continue
		}
		var result upgradeStatusResponse
		if jerr := json.Unmarshal(body, &result); jerr != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		last = result.Data.Status
		if last == "committed" || last == "failed" || last == "rolled_back" {
			return last
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("FetchUpgradeStatus: timeout after %v; last status = %q", timeout, last)
	return "timeout"
}

// WaitForStewardVersion polls the steward container's log until the specified version
// string appears (indicating the upgrade handler processed that version). Returns true
// if found within the timeout.
func (s *FleetTestSuite) WaitForStewardVersion(t *testing.T, container, version string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		log, err := s.ReadStewardLog(t, container)
		if err == nil && strings.Contains(log, version) {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

// ExpireStewardCerts replaces the steward's stored mTLS client certificate with an
// expired one, simulating a steward that has been offline past cert expiry.
//
// It docker-copies the cert store from the container to a host temp dir, loads a
// cert.Manager from it to find existing client cert serials, writes expired cert/key/
// metadata files directly into each existing serial directory, and copies the modified
// store back. The in-place serial-directory approach sidesteps docker cp's additive
// behaviour: files inside existing directories are overwritten, but no new serial
// directories are created and no container-side deletions are needed.
//
// device_identity.enc and steward-identity.json are preserved because they live in
// the cert store root, not in per-serial subdirectories.
//
// The container must be stopped before calling this helper.
func (s *FleetTestSuite) ExpireStewardCerts(t *testing.T, container string) {
	t.Helper()
	if err := ValidateFleetContainer(container); err != nil {
		t.Fatalf("expireStewardCerts: %v", err)
	}

	const certStoreDir = "/var/lib/cfgms/steward/certs"

	// Copy cert store from container to a host temp directory.
	hostCertDir := filepath.Join(s.TmpDir, "certstore-"+container)
	if err := os.MkdirAll(hostCertDir, 0o750); err != nil {
		t.Fatalf("expireStewardCerts: create host cert dir: %v", err)
	}

	cpOutCtx, cpOutCancel := context.WithTimeout(context.Background(), 30*time.Second)
	// docker cp container:dir/. dst copies directory CONTENTS (not the dir itself).
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	out, err := exec.CommandContext(cpOutCtx, "docker", "cp",
		fmt.Sprintf("%s:%s/.", container, certStoreDir), hostCertDir).CombinedOutput()
	cpOutCancel()
	require.NoError(t, err, "expireStewardCerts: docker cp cert store out: %s", string(out))

	// Load the cert.Manager from the copied store.
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath:    hostCertDir,
		LoadExistingCA: true,
	})
	require.NoError(t, err, "expireStewardCerts: load cert manager")

	// Record serial numbers of existing client certs to replace in-place.
	certs, err := mgr.ListCertificates()
	require.NoError(t, err, "expireStewardCerts: list certificates")
	var oldSerials []string
	for _, c := range certs {
		if c.Type == cert.CertificateTypeClient {
			oldSerials = append(oldSerials, c.SerialNumber)
		}
	}
	require.NotEmpty(t, oldSerials,
		"expireStewardCerts: no client certs found in %s cert store; steward may not be registered", container)

	// Generate a self-signed cert+key pair with NotBefore/NotAfter both in the past.
	expiredCertPEM, expiredKeyPEM := generateExpiredClientCertPEM(t)

	// Replace each client cert IN-PLACE: write expired cert data into the same serial
	// directories that already exist in the container. docker cp is additive — it merges
	// files into the destination but never deletes directories. By overwriting the files
	// in the existing serial directories (rather than creating a new serial directory),
	// the docker cp below replaces the valid cert data with expired data in-place, so
	// the steward's cert store contains only expired client certs after the copy-back.
	now := time.Now().UTC()
	for _, serial := range oldSerials {
		serialDir := filepath.Join(hostCertDir, serial)
		if err := os.WriteFile(filepath.Join(serialDir, "cert.pem"), expiredCertPEM, 0o600); err != nil {
			t.Fatalf("expireStewardCerts: overwrite cert.pem for serial %s: %v", serial, err)
		}
		if err := os.WriteFile(filepath.Join(serialDir, "key.pem"), expiredKeyPEM, 0o600); err != nil {
			t.Fatalf("expireStewardCerts: overwrite key.pem for serial %s: %v", serial, err)
		}
		// Overwrite metadata.json with expired timestamps so loadCertificates recomputes
		// IsValid = false (time.Now().Before(ExpiresAt) → false when ExpiresAt is in the past).
		meta := &cert.CertificateInfo{
			Type:         cert.CertificateTypeClient,
			CommonName:   "cfgms-expired-test-client",
			SerialNumber: serial,
			CreatedAt:    now.Add(-48 * time.Hour),
			ExpiresAt:    now.Add(-24 * time.Hour),
			IsValid:      false,
		}
		metaJSON, jerr := json.MarshalIndent(meta, "", "  ")
		require.NoError(t, jerr, "expireStewardCerts: marshal metadata for serial %s", serial)
		if err := os.WriteFile(filepath.Join(serialDir, "metadata.json"), metaJSON, 0o600); err != nil {
			t.Fatalf("expireStewardCerts: overwrite metadata.json for serial %s: %v", serial, err)
		}
	}

	// Copy the modified cert store back to the container — preserving the steward's
	// ownership. The steward process runs as user cfgms (UID/GID 1001; see
	// cmd/steward/Dockerfile.debian), and /var/lib/cfgms/steward/certs is chowned to
	// cfgms at image build. A plain `docker cp src/. container:dst` re-creates the
	// copied files (and the destination dir) owned by the HOST uid running the test
	// (empirically the host UID, not the container's), so the steward can no longer
	// read steward-identity.json or write machine-id in that directory. That silently
	// disables registration-refresh ("Failed to create device identity key store;
	// registration-refresh disabled") and the steward falls back to a FULL HTTP
	// re-registration instead of the refresh handshake — making every refresh-path
	// assertion fail. To avoid that, stream a tar of the cert store with every entry
	// forced to 1001:1001 and feed it to `docker cp -`, which extracts to DEST
	// preserving the tar's uid/gid. This restores the steward's access on restart.
	const stewardUIDGID = "1001" // cfgms user/group in cmd/steward/Dockerfile.debian
	cpInCtx, cpInCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cpInCancel()
	var tarBuf bytes.Buffer
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	tarCmd := exec.CommandContext(cpInCtx, "tar", "-C", hostCertDir,
		"--owner="+stewardUIDGID, "--group="+stewardUIDGID, "-cf", "-", ".")
	tarCmd.Stdout = &tarBuf
	var tarErr bytes.Buffer
	tarCmd.Stderr = &tarErr
	require.NoError(t, tarCmd.Run(), "expireStewardCerts: tar cert store with cfgms ownership: %s", tarErr.String())

	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	cpInCmd := exec.CommandContext(cpInCtx, "docker", "cp", "-",
		fmt.Sprintf("%s:%s", container, certStoreDir))
	cpInCmd.Stdin = &tarBuf
	out, err = cpInCmd.CombinedOutput()
	require.NoError(t, err, "expireStewardCerts: docker cp modified cert store back: %s", string(out))

	t.Logf("expireStewardCerts: replaced %d client cert(s) with expired version in %s (in-place)",
		len(oldSerials), container)
}

// generateExpiredClientCertPEM creates a self-signed RSA cert+key pair with
// NotBefore=-48h and NotAfter=-24h, simulating a cert that expired yesterday.
// The cert does not need to be CA-signed; cert.Manager.ImportCertificate only
// validates that the cert and key match, not that the cert is CA-signed.
func generateExpiredClientCertPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, "generateExpiredClientCertPEM: generate RSA key")

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err, "generateExpiredClientCertPEM: generate serial")

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "cfgms-expired-test-client"},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-24 * time.Hour), // expired 24 hours ago
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	// Self-signed: parent == template, signer == key.
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err, "generateExpiredClientCertPEM: create certificate")

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// GetDeviceIDFromContainer reads the device_id from the steward-identity.json
// stored in the container's cert store. The container must be running.
func (s *FleetTestSuite) GetDeviceIDFromContainer(t *testing.T, container string) string {
	t.Helper()
	const identityFile = "/var/lib/cfgms/steward/certs/steward-identity.json"
	raw, err := s.DockerExec(t, container, "cat", identityFile)
	require.NoError(t, err, "getDeviceIDFromContainer: read %s from %s", identityFile, container)
	var id struct {
		DeviceID string `json:"device_id"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &id),
		"getDeviceIDFromContainer: parse steward-identity.json from %s", container)
	require.NotEmpty(t, id.DeviceID,
		"getDeviceIDFromContainer: device_id is empty in %s:%s", container, identityFile)
	return id.DeviceID
}

// SetStewardStatusByID sets the lifecycle status of the steward with the given ID
// via the controller's test-mode REST endpoint (PUT /api/v1/test/stewards/{id}/status).
// The fleet-controller must have CFGMS_ENABLE_TEST_ENDPOINTS=true.
func (s *FleetTestSuite) SetStewardStatusByID(t *testing.T, stewardID, status string) {
	t.Helper()
	url := fmt.Sprintf("%s/api/v1/test/stewards/%s/status", s.ControllerURL, stewardID)
	body, err := json.Marshal(map[string]string{"status": status})
	require.NoError(t, err, "setStewardStatusByID: marshal request body")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, url, strings.NewReader(string(body)))
	require.NoError(t, err, "setStewardStatusByID: build request")
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTPClient.Do(req)
	require.NoError(t, err, "setStewardStatusByID: send request")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusNoContent, resp.StatusCode,
		"setStewardStatusByID: unexpected response for steward %s → %s", stewardID, status)
}

// SetRefreshPolicy sets the per-tenant refresh policy via the controller REST API.
// mode is one of: "auto_accept", "require_approval", "reject".
//
// It uses the test-mode endpoint, not PUT /tenants/{tenant_path}/refresh-policy: that
// route requires a Strong session plus a per-action passkey tap (refresh:set-policy),
// which the suite's admin certificate cannot produce. The fleet-controller must have
// CFGMS_ENABLE_TEST_ENDPOINTS=true.
func (s *FleetTestSuite) SetRefreshPolicy(t *testing.T, tenantID, mode string) {
	t.Helper()
	url := fmt.Sprintf("%s/api/v1/test/tenants/%s/refresh-policy", s.ControllerURL, tenantID)
	body, err := json.Marshal(map[string]string{"mode": mode})
	require.NoError(t, err, "setRefreshPolicy: marshal request body")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, url, strings.NewReader(string(body)))
	require.NoError(t, err, "setRefreshPolicy: build request")
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTPClient.Do(req)
	require.NoError(t, err, "setRefreshPolicy: send request")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"setRefreshPolicy: unexpected response for tenant %s mode %s: %s", tenantID, mode, resp.Status)
}

// pendingRefreshEntry is the API representation of a pending refresh queue entry.
type pendingRefreshEntry struct {
	PendingID string `json:"pending_id"`
	DeviceID  string `json:"device_id"`
	TenantID  string `json:"tenant_id"`
	Status    string `json:"status"`
}

// ListPendingRefreshes fetches pending refresh entries from the controller.
// An empty tenant_id returns all entries (admin-scoped call).
func (s *FleetTestSuite) ListPendingRefreshes(t *testing.T, tenantID string) []pendingRefreshEntry {
	t.Helper()
	url := fmt.Sprintf("%s/api/v1/stewards/refresh/pending", s.ControllerURL)
	if tenantID != "" {
		url += "?tenant_id=" + strings.ReplaceAll(tenantID, "/", "%2F")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	require.NoError(t, err, "listPendingRefreshes: build request")
	resp, err := s.HTTPClient.Do(req)
	require.NoError(t, err, "listPendingRefreshes: send request")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"listPendingRefreshes: unexpected response: %s", resp.Status)
	var entries []pendingRefreshEntry
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&entries), "listPendingRefreshes: decode response")
	return entries
}

// ApproveRefreshViaCLI approves a pending refresh using the operator-facing
// `cfg steward refresh approve <pending_id>` CLI verb — the acceptance criterion
// names the CLI command, and the CLI is the user-facing UX (a raw REST call is not
// an acceptable substitute). Authenticates with the admin bundle over mTLS, the
// same way the other cfg invocations in this suite do (see UploadConfig).
func (s *FleetTestSuite) ApproveRefreshViaCLI(t *testing.T, pendingID string) {
	t.Helper()
	require.NotEmpty(t, s.BundlePath, "approveRefreshViaCLI: admin bundle path not set; call rebuildClients first")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 - cfgBinary() and all args are test-controlled, not user input.
	cmd := exec.CommandContext(ctx, cfgBinary(),
		"steward", "refresh", "approve", pendingID,
		"--bundle", s.BundlePath,
		"--url", s.ControllerURL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("approveRefreshViaCLI: cfg steward refresh approve %s failed: %v: %s\n%s",
			pendingID, err, strings.TrimSpace(string(out)), s.ControllerStallDiagnostics())
	}
	t.Logf("Approved pending refresh %s via cfg steward refresh approve: %s",
		pendingID, strings.TrimSpace(string(out)))
}

// QueryAuditActionCount returns the number of audit entries with the given action
// attributed to the given device_id. Calls the test-mode controller endpoint which
// flushes the audit manager before querying.
func (s *FleetTestSuite) QueryAuditActionCount(t *testing.T, action, deviceID string) int {
	t.Helper()
	params := url.Values{}
	params.Set("action", action)
	if deviceID != "" {
		params.Set("device_id", deviceID)
	}
	rawURL := fmt.Sprintf("%s/api/v1/test/audit/count?%s", s.ControllerURL, params.Encode())
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	require.NoError(t, err, "queryAuditActionCount: build request")
	resp, err := s.HTTPClient.Do(req)
	require.NoError(t, err, "queryAuditActionCount: send request")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"queryAuditActionCount: unexpected response: %s", resp.Status)
	var result struct {
		Count int `json:"count"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&result), "queryAuditActionCount: decode response")
	return result.Count
}

// diagnosticsSectionTimeout bounds each section of a stalled-state capture. The
// capture runs exactly when the controller may be unresponsive, so no section may
// wait on it for longer than this.
const diagnosticsSectionTimeout = 10 * time.Second

// diagnosticsLogKeywords select the controller log lines that matter to a
// control-session stall, besides the lines that name the steward itself.
var diagnosticsLogKeywords = []string{
	"timeout", "timed out", "DeadlineExceeded", "refused", "ControlChannel",
	"on-connect", "disconnect", "push_signing_cert", "sync_dna", "identity",
}

// diagnosticsSection is one piece of stalled-state evidence. collect must honour
// ctx; gatherDiagnostics returns without it when a collector ignores the deadline.
type diagnosticsSection struct {
	title   string
	collect func(ctx context.Context) (string, error)
}

// gatherDiagnostics runs every section with its own timeout and renders the
// results under their titles. A failing or hanging section is reported in place
// and never stops the others, so one dead dependency cannot hide the rest.
func gatherDiagnostics(timeout time.Duration, sections []diagnosticsSection) string {
	var b strings.Builder
	for _, sec := range sections {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		type result struct {
			out string
			err error
		}
		done := make(chan result, 1)
		go func() {
			out, err := sec.collect(ctx)
			done <- result{out, err}
		}()
		fmt.Fprintf(&b, "── %s ──\n", sec.title)
		select {
		case r := <-done:
			if r.err != nil {
				fmt.Fprintf(&b, "(unavailable: %v)\n", r.err)
			}
			if out := strings.TrimRight(r.out, "\n"); out != "" {
				b.WriteString(out + "\n")
			}
		case <-ctx.Done():
			fmt.Fprintf(&b, "(timed out after %v)\n", timeout)
		}
		cancel()
	}
	return b.String()
}

// fetchDiagnosticsBody GETs target with client and returns the status line and body.
// A non-2xx status is returned as content, not as an error: the body of a refusal
// is evidence.
func fetchDiagnosticsBody(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("read body: %w", err)
	}
	return fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, strings.TrimSpace(string(body))), nil
}

// filterLogLines keeps the lines of log that contain any of needles, then the
// last max of those.
func filterLogLines(log string, max int, needles ...string) string {
	var kept []string
	for _, line := range strings.Split(log, "\n") {
		for _, n := range needles {
			if n != "" && strings.Contains(line, n) {
				kept = append(kept, line)
				break
			}
		}
	}
	if len(kept) > max {
		kept = kept[len(kept)-max:]
	}
	return strings.Join(kept, "\n")
}

// stewardCertStoreDir and stewardIdentityFile are the steward's cert store and
// stored identity inside the fleet containers (cmd/steward/identity.go).
const (
	stewardCertStoreDir  = "/var/lib/cfgms/steward/certs"
	stewardIdentityFile  = stewardCertStoreDir + "/steward-identity.json"
	stewardClientCertsSh = `for f in ` + stewardCertStoreDir + `/*/cert.pem; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done; true`
	stewardNewestLogSh   = `ls -t /tmp/cfgms/cfgms-*.log 2>/dev/null | head -1 | xargs cat 2>/dev/null`
)

// reconnectPathLogKeywords select the steward log lines that explain which way a
// restarted steward got back in — the stored identity, the re-admission handshake
// or a fresh registration — and why it left the stored identity
// (cmd/steward/main.go registerAndConnect / tryReconnectWithStoredIdentity).
var reconnectPathLogKeywords = []string{
	"Starting steward connect sequence", "tored identity", "tored-identity",
	"e-admission", "efresh", "egistering", "egistered", "egistration",
	"Controller refused", "Controller has no record", "device key", "device identity",
	"Connected to controller", "Reconnected to controller",
	"clone", "falling back", "expired", "no valid client certificate",
}

// diagnosticsSources are the evidence channels the diagnostics sections read. They
// are fields so a test can drive every section without Docker or a controller.
type diagnosticsSources struct {
	// httpGet fetches path from the controller API.
	httpGet func(ctx context.Context, path string) (string, error)
	// controllerLog returns the tail of the controller's log.
	controllerLog func(ctx context.Context) (string, error)
	// containerExec runs a fixed command in a fleet container.
	containerExec func(ctx context.Context, container string, args ...string) (string, error)
}

// diagnosticsSources returns the live channels of the suite's fleet.
func (s *FleetTestSuite) diagnosticsSources() diagnosticsSources {
	return diagnosticsSources{
		httpGet: func(ctx context.Context, path string) (string, error) {
			return fetchDiagnosticsBody(ctx, s.HTTPClient, s.ControllerURL+path)
		},
		controllerLog: func(ctx context.Context) (string, error) {
			if err := ValidateFleetContainer("fleet-controller"); err != nil {
				return "", err
			}
			// #nosec G204 -- docker is a fixed binary; the container name is validated against the fleet allowlist above
			out, err := exec.CommandContext(ctx, "docker", "logs", "--tail", "2000", "fleet-controller").CombinedOutput()
			return string(out), err
		},
		containerExec: func(ctx context.Context, container string, args ...string) (string, error) {
			if err := ValidateFleetContainer(container); err != nil {
				return "", err
			}
			// #nosec G204 -- docker is a fixed binary; the container is allowlisted and args are fixed commands, never external input
			out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", container}, args...)...).CombinedOutput()
			if err != nil {
				return string(out), fmt.Errorf("docker exec %s: %w (output: %s)", container, err, strings.TrimSpace(string(out)))
			}
			return string(out), nil
		},
	}
}

// distinctStewardIDs returns ids without empty entries and duplicates, in order.
func distinctStewardIDs(ids []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// controllerDiagnosticsSections are the controller's view of each of stewardIDs
// (record and session-table entry), the whole session table, and the controller's
// log lines naming any of the IDs or a session stall.
func controllerDiagnosticsSections(src diagnosticsSources, stewardIDs []string) []diagnosticsSection {
	get := func(path string) func(context.Context) (string, error) {
		return func(ctx context.Context) (string, error) { return src.httpGet(ctx, path) }
	}
	ids := distinctStewardIDs(stewardIDs)
	var sections []diagnosticsSection
	for _, id := range ids {
		sections = append(sections,
			diagnosticsSection{"controller steward record " + id, get("/api/v1/stewards/" + url.PathEscape(id))},
			diagnosticsSection{"controller session " + id, get("/api/v1/stewards/" + url.PathEscape(id) + "/connection")},
		)
	}
	sections = append(sections,
		diagnosticsSection{"controller session table", get("/api/v1/stewards/connections/all")},
		diagnosticsSection{"controller log (sessions, timeouts, refusals)", func(ctx context.Context) (string, error) {
			out, err := src.controllerLog(ctx)
			return filterLogLines(out, 80, append(append([]string{}, ids...), diagnosticsLogKeywords...)...), err
		}},
	)
	return sections
}

// stewardDiagnosticsSections are the steward's own state in container: its stored
// identity and client certificates (values only, never key material), the steward
// log lines that explain its reconnect path, and the last steward_id fields it
// logged — the values a log-based ID lookup would have seen.
func stewardDiagnosticsSections(src diagnosticsSources, container string) []diagnosticsSection {
	return []diagnosticsSection{
		{"steward stored identity " + container, func(ctx context.Context) (string, error) {
			raw, err := src.containerExec(ctx, container, "cat", stewardIdentityFile)
			if err != nil {
				return "no stored identity readable at " + stewardIdentityFile, err
			}
			return formatStoredIdentity(raw)
		}},
		{"steward client certificates " + container, func(ctx context.Context) (string, error) {
			raw, err := src.containerExec(ctx, container, "sh", "-c", stewardClientCertsSh)
			if err != nil {
				return "", err
			}
			return formatStoredCerts(raw, time.Now()), nil
		}},
		{"steward log: reconnect path " + container, func(ctx context.Context) (string, error) {
			raw, err := src.containerExec(ctx, container, "sh", "-c", stewardNewestLogSh)
			return filterLogLines(raw, 60, reconnectPathLogKeywords...), err
		}},
		{"steward log: last steward_id fields " + container, func(ctx context.Context) (string, error) {
			raw, err := src.containerExec(ctx, container, "sh", "-c", stewardNewestLogSh)
			return filterLogLines(raw, 10, `"steward_id"`), err
		}},
	}
}

// formatStoredIdentity renders the stored-identity fields that show whether a
// restarted steward is the same steward: steward_id, device_id and
// overlap_expires_at. Nothing else of the file is printed.
func formatStoredIdentity(raw string) (string, error) {
	var id struct {
		StewardID        string `json:"steward_id"`
		DeviceID         string `json:"device_id"`
		OverlapExpiresAt string `json:"overlap_expires_at"`
	}
	if err := json.Unmarshal([]byte(raw), &id); err != nil {
		return "", fmt.Errorf("stored identity is not valid JSON: %w", err)
	}
	overlap := id.OverlapExpiresAt
	if overlap == "" {
		overlap = "(none)"
	}
	return fmt.Sprintf("steward_id: %s\ndevice_id: %s\noverlap_expires_at: %s", id.StewardID, id.DeviceID, overlap), nil
}

// formatStoredCerts renders, for every certificate in raw (the "== <path>" headed
// cert.pem files of the cert store), its serial, issuer, subject, expiry and
// whether it is expired at now. A store with no certificate is reported as such.
func formatStoredCerts(raw string, now time.Time) string {
	var b strings.Builder
	found := 0
	// "\n"+raw makes the first header a separator too; parts[0] is what precedes it.
	for _, chunk := range strings.Split("\n"+raw, "\n== ")[1:] {
		path, pemText, _ := strings.Cut(chunk, "\n")
		path = strings.TrimSpace(path)
		block, _ := pem.Decode([]byte(pemText))
		if block == nil {
			fmt.Fprintf(&b, "%s: no PEM certificate\n", path)
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			fmt.Fprintf(&b, "%s: unparseable certificate: %v\n", path, err)
			continue
		}
		found++
		fmt.Fprintf(&b, "%s: serial=%s issuer=%q subject=%q notAfter=%s expired=%t\n",
			path, c.SerialNumber.Text(16), c.Issuer.String(), c.Subject.String(),
			c.NotAfter.UTC().Format(time.RFC3339), now.After(c.NotAfter))
	}
	if found == 0 && b.Len() == 0 {
		return "no certificate present in " + stewardCertStoreDir
	}
	return b.String()
}

// ControllerStallDiagnostics captures what the controller reports about each of
// stewardIDs' control sessions when a wait on the controller fails: the steward
// record, its session-table entry (connected_at, remote_addr, last_activity), the
// whole session table, and the controller's log lines about those IDs, sessions,
// timeouts and refusals. stewardIDs may be empty, or hold empty strings, for a
// failure that names no steward.
//
// It cannot dump the controller's goroutines: the controller exposes no debug
// endpoint, and signalling it would kill the process every later test depends on.
func (s *FleetTestSuite) ControllerStallDiagnostics(stewardIDs ...string) string {
	return gatherDiagnostics(diagnosticsSectionTimeout, controllerDiagnosticsSections(s.diagnosticsSources(), stewardIDs))
}

// ReconnectDiagnostics is ControllerStallDiagnostics plus the steward's own state
// in container (stored identity, certificates, reconnect-path log lines). A test
// that restarts a steward passes both the ID it expected and the ID it read, so
// the failure shows whether the controller knows either and what the steward did.
func (s *FleetTestSuite) ReconnectDiagnostics(container string, stewardIDs ...string) string {
	src := s.diagnosticsSources()
	return gatherDiagnostics(diagnosticsSectionTimeout,
		append(controllerDiagnosticsSections(src, stewardIDs), stewardDiagnosticsSections(src, container)...))
}

// RequireStewardConnected fails the calling test, at the calling step, when
// stewardID is not connection_state=connected within timeout. what names the
// process that was expected to connect; the failure carries the controller's
// view of the session so a stall is named at its first step rather than surfacing
// as timeouts in later tests.
func (s *FleetTestSuite) RequireStewardConnected(t *testing.T, container, stewardID string, timeout time.Duration, what string) {
	t.Helper()
	if s.WaitForConvergence(t, stewardID, timeout) {
		return
	}
	state, err := s.GetStewardConnectionState(t, stewardID)
	t.Fatalf("%s did not reconnect: steward %s in %s was not connection_state=connected within %v (last state %q, last error %v)\n%s\n%s",
		what, stewardID, container, timeout, state, err,
		s.ReconnectDiagnostics(container, stewardID), s.LauncherDiagnostics(t, container))
}

// DockerExecRoot runs a command in the container as root.
func DockerExecRoot(t *testing.T, container string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmdArgs := append([]string{"exec", "--user", "root", container}, args...)
	// #nosec G204 -- docker/tar are fixed binaries; arguments are test-controlled fleet container names and paths, never external input
	out, err := exec.CommandContext(ctx, "docker", cmdArgs...).CombinedOutput()
	require.NoError(t, err, "docker exec root in %s failed: %s", container, string(out))
}
