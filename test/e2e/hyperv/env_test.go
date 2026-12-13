// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build e2e

package hyperv_e2e

import "os"

// getenvDefault returns the value of the environment variable key, or def when
// it is unset or empty. Shared by every e2e test file in this package; it lives
// in a file without an OS suffix so the package builds on every GOOS.
func getenvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
