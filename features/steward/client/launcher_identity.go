// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/version"
)

// DNA attribute names under which a steward reports the launcher that
// supervises it.
const (
	// DNAAttrStewardVersion is the running steward binary version.
	DNAAttrStewardVersion = "steward.version"
	// DNAAttrLauncherVersion is the launcher's build version, taken from
	// version.EnvLauncherVersion. Absent under launchers that predate it.
	DNAAttrLauncherVersion = "steward.launcher.version"
	// DNAAttrLauncherSHA256 is the hex SHA-256 of the launcher binary at its
	// fixed path. It identifies launchers too old to report a version.
	DNAAttrLauncherSHA256 = "steward.launcher.sha256"
)

// enrichDNAAttrs returns a copy of attrs with the steward version and, when the
// steward is launcher-managed, the launcher identity injected. A bare steward
// reports no launcher attributes even if it inherited a stale
// version.EnvLauncherVersion from its environment. The caller's map is not
// mutated.
//
// These attributes are part of the local DNA map, so they feed the DNA hash the
// heartbeat reports, but no DNA fragment carries them and the controller stores
// only fragments. The controller learns the version and the launcher identity
// from the heartbeat fields instead (SendHeartbeat).
func (c *TransportClient) enrichDNAAttrs(attrs map[string]string) map[string]string {
	enriched := make(map[string]string, len(attrs)+3)
	for k, v := range attrs {
		enriched[k] = v
	}
	enriched[DNAAttrStewardVersion] = version.Short()

	launcherVersion, launcherSHA256 := c.launcherIdentity()
	if launcherVersion != "" {
		enriched[DNAAttrLauncherVersion] = launcherVersion
	}
	if launcherSHA256 != "" {
		enriched[DNAAttrLauncherSHA256] = launcherSHA256
	}
	return enriched
}

// launcherIdentity returns the version and binary SHA-256 of the launcher
// supervising this steward. Both are empty for a steward that is not
// launcher-managed, whatever its environment says. The version is empty under
// a launcher that predates version.EnvLauncherVersion; the hash is empty while
// the launcher binary cannot be read.
func (c *TransportClient) launcherIdentity() (launcherVersion, launcherSHA256 string) {
	if !c.isLauncherManaged() {
		return "", ""
	}
	return launcherVersionFromEnv(), c.launcherBinarySHA256()
}

// isLauncherManaged reports whether a launcher supervises this steward.
func (c *TransportClient) isLauncherManaged() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.launcherManaged
}

// launcherVersionFromEnv returns the running launcher's version as the
// launcher passes it to its child (version.EnvLauncherVersion); empty under a
// launcher that predates it. Callers gate on isLauncherManaged.
func launcherVersionFromEnv() string { return os.Getenv(version.EnvLauncherVersion) }

// launcherBinarySHA256 returns the hex SHA-256 of the launcher binary. Only a
// successful hash is cached (the launcher cannot change without a service
// restart); when the file cannot be read it returns "" and the next call
// retries. Callers gate on launcherManaged.
func (c *TransportClient) launcherBinarySHA256() string {
	c.launcherIdentityMu.Lock()
	defer c.launcherIdentityMu.Unlock()
	if c.launcherSHA256Done {
		return c.launcherSHA256
	}
	path := c.launcherPathOverride
	if path == "" {
		path = launcherPath()
	}
	sum, err := hashFile(path)
	if err != nil {
		return ""
	}
	c.launcherSHA256 = sum
	c.launcherSHA256Done = true
	return sum
}

// hashFile returns the hex SHA-256 of the file at path.
func hashFile(path string) (string, error) {
	f, err := os.Open(path) //#nosec G304 -- fixed launcher path or test override
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// launcherChange returns the state and target version of the most recent
// launcher change, read from the launcher-change markers. Both are empty for a
// steward that is not launcher-managed, when no change has happened and when the
// markers cannot be read: a read error is logged at debug and never fails the
// heartbeat. Unlike the launcher hash it is read on every call, because the
// state changes while the steward runs (pending, then committed or rolled back).
func (c *TransportClient) launcherChange() (state, changeVersion string) {
	c.mu.RLock()
	managed := c.launcherManaged
	c.mu.RUnlock()
	if !managed {
		return "", ""
	}
	paths := launcherupdate.DefaultPaths()
	if c.launcherRootOverride != "" {
		paths.Root = c.launcherRootOverride
	}
	status, err := launcherupdate.ReadChangeStatus(paths)
	if err != nil {
		c.logger.Debug("Cannot read launcher change status",
			"error", logging.SanitizeLogValue(err.Error()))
		return "", ""
	}
	return string(status.State), status.Version
}
