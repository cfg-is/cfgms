// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package file

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type exampleResource struct {
	Name   string                 `yaml:"name"`
	Module string                 `yaml:"module"`
	Config map[string]interface{} `yaml:"config"`
}

type exampleConfig struct {
	Resources []exampleResource `yaml:"resources"`
}

var driveLetterPrefix = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// isAbsPlatformNeutral reports whether p is absolute on either POSIX or
// Windows, independent of the platform running the test.
func isAbsPlatformNeutral(p string) bool {
	return strings.HasPrefix(p, "/") || driveLetterPrefix.MatchString(p)
}

// pathWithin reports whether path equals or lies under base, comparing with
// separators normalised and case-insensitively for drive-letter paths.
func pathWithin(path, base string) bool {
	p := strings.ReplaceAll(path, `\`, "/")
	b := strings.TrimRight(strings.ReplaceAll(base, `\`, "/"), "/")
	if driveLetterPrefix.MatchString(base) {
		p, b = strings.ToLower(p), strings.ToLower(b)
	}
	return p == b || strings.HasPrefix(p, b+"/")
}

// checkFileResource returns the problems found with a file/directory resource.
func checkFileResource(r exampleResource) []string {
	problems := checkMode(r.Config)
	// The base-path and type checks must also run when the mode is unusable.
	withoutMode := maps.Clone(r.Config)
	delete(withoutMode, "permissions")
	delete(withoutMode, "mode")
	cfg, err := extractFileConfig(withoutMode)
	if err != nil {
		return append(problems, err.Error())
	}

	switch {
	case cfg.AllowedBasePath == "":
		problems = append(problems, "allowed_base_path is missing")
	case !isAbsPlatformNeutral(cfg.AllowedBasePath):
		problems = append(problems, "allowed_base_path is not absolute: "+cfg.AllowedBasePath)
	case cfg.Path == "":
		problems = append(problems, "path is missing")
	case !pathWithin(cfg.Path, cfg.AllowedBasePath):
		problems = append(problems, "path "+cfg.Path+" is not under allowed_base_path "+cfg.AllowedBasePath)
	}

	if r.Module == "directory" && cfg.Type != "directory" {
		problems = append(problems, "module \"directory\" requires explicit type: directory")
	}
	return problems
}

// checkMode returns the problems found with the declared mode: a mode the module
// accepts everywhere except on Windows, where the module accepts none.
func checkMode(config map[string]interface{}) []string {
	_, hasPermissions := config["permissions"]
	_, hasMode := config["mode"]
	declared := hasPermissions || hasMode

	path, _ := config["path"].(string)
	if driveLetterPrefix.MatchString(path) {
		if declared {
			return []string{"permissions and mode are not supported on a Windows path"}
		}
		return nil
	}
	if !declared {
		return []string{"no permissions or mode declared"}
	}
	if _, err := declaredMode(config); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// providedBases are the base directories that exist before an example config is
// applied, or that a package or script resource of the same config creates.
var providedBases = map[string]bool{
	"/etc": true, "/etc/cron.d": true, "/etc/logrotate.d": true, "/etc/systemd/system": true,
	"/opt": true, "/usr/local/bin": true, "/var/backups": true, "/var/lib": true, "/var/log": true,
	"/etc/nginx":      true,                              // nginx package
	"/etc/postgresql": true, "/var/lib/postgresql": true, // postgresql package
	"/var/lib/docker":  true, // Docker install script
	`C:\Program Files`: true,
	"/etc/cfgms":       true, "/var/lib/cfgms": true, "/var/log/cfgms": true, // single-controller walkthrough
}

var driveRoot = regexp.MustCompile(`^[A-Za-z]:[\\/]$`)

// checkBaseExists returns a problem when the base directory of r would be missing on
// a fresh host, where the module refuses the resource. created holds the paths of
// the directory resources before r in the same config.
func checkBaseExists(r exampleResource, created map[string]bool) []string {
	base, _ := r.Config["allowed_base_path"].(string)
	if base == "" || created[base] || providedBases[base] || driveRoot.MatchString(base) {
		return nil
	}
	return []string{"allowed_base_path " + base + " does not exist on a fresh host: create it with an earlier directory resource"}
}

// checkExampleFile checks every file and directory resource of the config at path
// and returns how many it found.
func checkExampleFile(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- reads the repo's own docs tree
	require.NoError(t, err, path)

	var cfg exampleConfig
	require.NoError(t, yaml.Unmarshal(data, &cfg), "parse %s", path)

	checked := 0
	created := map[string]bool{}
	for _, r := range cfg.Resources {
		if r.Module != "file" && r.Module != "directory" {
			continue
		}
		checked++
		for _, problem := range append(checkFileResource(r), checkBaseExists(r, created)...) {
			assert.Failf(t, "invalid example resource", "%s: resource %q: %s", path, r.Name, problem)
		}
		if p, ok := r.Config["path"].(string); ok && r.Module == "directory" {
			created[p] = true
		}
	}
	return checked
}

func TestExampleConfigs_FileAndDirectoryResourcesValid(t *testing.T) {
	docsDir := filepath.Join("..", "..", "..", "..", "docs")
	checked := 0

	err := filepath.WalkDir(docsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && filepath.Ext(path) == ".cfg" {
			checked += checkExampleFile(t, path)
		}
		return nil
	})
	require.NoError(t, err)
	require.Positive(t, checked, "no file or directory resources found under docs/")

	fleetExample := filepath.Join(docsDir, "deployment", "fleet", "example-fleet-config.yaml")
	require.Positive(t, checkExampleFile(t, fleetExample), "no file or directory resources in %s", fleetExample)
}

func TestExampleConfigs_CheckRejectsBadResource(t *testing.T) {
	noBase := exampleResource{Name: "no-base", Module: "file",
		Config: map[string]interface{}{"path": "/etc/app.conf", "mode": "0644"}}
	problems := checkFileResource(noBase)
	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], "allowed_base_path is missing")

	noType := exampleResource{Name: "no-type", Module: "directory",
		Config: map[string]interface{}{"path": "/var/app", "allowed_base_path": "/var", "mode": "0755"}}
	problems = checkFileResource(noType)
	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], "type: directory")

	relative := exampleResource{Name: "relative", Module: "file",
		Config: map[string]interface{}{"path": "app/x", "allowed_base_path": "app"}}
	assert.NotEmpty(t, checkFileResource(relative))

	outside := exampleResource{Name: "outside", Module: "file",
		Config: map[string]interface{}{"path": "/etc/x", "allowed_base_path": "/var"}}
	assert.NotEmpty(t, checkFileResource(outside))

	for _, tt := range []struct {
		name, path string
		mode       map[string]interface{}
		want       string
	}{
		{"decimal permissions", "/etc/app.conf", map[string]interface{}{"permissions": 750}, "permissions 750"},
		{"bad mode", "/etc/app.conf", map[string]interface{}{"mode": "rwxr-x"}, "mode"},
		{"no mode", "/etc/app.conf", nil, "no permissions or mode declared"},
		{"permissions on Windows", `C:\App\app.conf`, map[string]interface{}{"permissions": 0644}, "Windows"},
		{"mode on Windows", "C:/App/app.conf", map[string]interface{}{"mode": "0644"}, "Windows"},
	} {
		config := map[string]interface{}{"path": tt.path, "allowed_base_path": "/etc"}
		if strings.HasPrefix(tt.path, "C:") {
			config["allowed_base_path"] = "C:/App"
		}
		maps.Copy(config, tt.mode)
		problems = checkFileResource(exampleResource{Name: tt.name, Module: "file", Config: config})
		require.Len(t, problems, 1, tt.name)
		assert.Contains(t, problems[0], tt.want, tt.name)
	}

	good := exampleResource{Name: "win", Module: "directory",
		Config: map[string]interface{}{"type": "directory", "path": `D:\Shares\Data`, "allowed_base_path": `d:\shares`}}
	assert.Empty(t, checkFileResource(good))
}
