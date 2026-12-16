// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// standin is the steward stand-in of the real-service end-to-end launcher
// rollout tests. The launcher runs it as the steward; every 200 ms it reports
// to the test controller over HTTPS: its PID, its parent's PID (the launcher)
// and the launcher version the launcher set in its environment. The
// controller URL and the controller's CA certificate (PEM) are in the files
// controller-url and controller-ca.pem next to the executable; the server
// certificate is verified against that CA. Like fakeproc it stays up until its
// parent is gone (it is re-parented) or three minutes have passed, so a lost
// test cannot leave it behind. It exits 2 when its configuration is missing.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/version"
)

// Report is what the stand-in sends; the test decodes the same fields.
type Report struct {
	PID             int    `json:"pid"`
	PPID            int    `json:"ppid"`
	LauncherVersion string `json:"launcher_version"`
}

const (
	reportInterval = 200 * time.Millisecond
	lifetime       = 3 * time.Minute
)

func main() {
	url, client, err := configure()
	if err != nil {
		fmt.Fprintf(os.Stderr, "standin: %v\n", err)
		os.Exit(2)
	}
	parent := os.Getppid()
	body, err := json.Marshal(Report{PID: os.Getpid(), PPID: parent, LauncherVersion: os.Getenv(version.EnvLauncherVersion)})
	if err != nil {
		fmt.Fprintf(os.Stderr, "standin: %v\n", err)
		os.Exit(2)
	}
	deadline := time.Now().Add(lifetime)
	for time.Now().Before(deadline) && os.Getppid() == parent {
		if err := report(client, url, body); err != nil {
			fmt.Fprintf(os.Stderr, "standin: report: %v\n", err)
		}
		time.Sleep(reportInterval)
	}
}

// configure reads the controller URL and CA next to the executable and
// returns an HTTPS client that trusts only that CA.
func configure() (string, *http.Client, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Dir(exe)
	url, err := os.ReadFile(filepath.Join(dir, "controller-url")) // #nosec G304 -- test program: next to its own executable
	if err != nil {
		return "", nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "controller-ca.pem")) // #nosec G304 -- see above
	if err != nil {
		return "", nil, err
	}
	tlsConfig, err := cert.CreateClientTLSConfig(nil, nil, caPEM, "", tls.VersionTLS12)
	if err != nil {
		return "", nil, fmt.Errorf("controller-ca.pem: %w", err)
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}
	return strings.TrimSpace(string(url)), client, nil
}

func report(client *http.Client, url string, body []byte) error {
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("status %s", resp.Status)
	}
	return nil
}
