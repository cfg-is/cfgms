// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testInput is the input of goos rooted at root. The Windows folders carry no
// volume name, so the Windows footprint can be computed and run on Linux.
func testInput(goos, root string, controller bool) Input {
	return Input{
		GOOS:                goos,
		Root:                root,
		ProgramData:         "/ProgramData",
		ProgramFiles:        "/Program Files",
		SystemRoot:          "/Windows",
		MacHomes:            []string{"/var/root", "/tmp"},
		ControllerInstalled: controller,
	}
}

type installCase struct {
	paths       []string // everything an install and the steward create
	neighbours  []string // what must stay with or without a controller
	shared      []string // what additionally stays on a controller host
	alone       []string // what additionally goes when no controller is there
	thingsAlone []ThingID
	thingsBoth  []ThingID
}

var installCases = map[string]installCase{
	"linux": {
		paths: []string{
			"/usr/local/bin/cfgms-launcher", "/usr/local/bin/cfgms-launcher.tmp",
			"/usr/local/bin/.cfgms-launcher.incoming", "/usr/local/bin/.cfgms-launcher.incoming.tmp-123",
			"/usr/local/bin/cfgms-steward", "/usr/local/bin/cfgms-steward.tmp",
			"/etc/systemd/system/cfgms-steward.service",
			"/etc/systemd/system/multi-user.target.wants/cfgms-steward.service",
			"/etc/systemd/system/.cfgms-steward.service.77.tmp",
			"/etc/systemd/system/cfgms-launcher-guard.service",
			"/etc/systemd/system/multi-user.target.wants/cfgms-launcher-guard.service",
			"/etc/systemd/system/.cfgms-launcher-guard-5",
			"/opt/cfgms/versions/v1.0.0/cfgms-steward", "/opt/cfgms/state.json", "/opt/cfgms/state.lock",
			"/opt/cfgms/current.txt", "/opt/cfgms/previous.txt", "/opt/cfgms/launchers/guard.lock",
			"/opt/cfgms/modules/a/module.yaml", "/usr/local/lib/cfgms/modules/cfgms/file/bundle.yaml",
			"/etc/cfgms/controller-ca.crt", "/etc/cfgms/.controller-ca.crt.9.tmp",
			"/etc/cfgms/registration-token", "/etc/cfgms/.registration-token.12.tmp",
			"/var/lib/cfgms/steward/certs/device_identity.enc",
			"/var/lib/cfgms/steward/certs/steward-identity.json",
			"/var/lib/cfgms/steward/modules/run/sockets/cfgms-module-file-1.sock",
			"/var/lib/cfgms-script-helpers/cfgms-api-x-1/cfgms_api",
			"/tmp/cfgms/cfgms-0.log", "/tmp/cfgms-run-123/script.sh", "/tmp/cfgms-script-1",
			"/tmp/cfgms-exec_1-1234567890/api.sock", "/root/.cfgms-regtoken",
			"/opt/cfgms-steward", "/opt/cfgms-steward-launcher", "/tmp/cfgms-steward.deb",
			"/var/lib/cfgms/certs/acme/accounts/x", "/var/lib/cfgms/secrets/salt", "/var/lib/cfgms/secrets/machine-id",
			"/var/lib/cfgms/secrets/index.json.enc", "/var/lib/cfgms/secrets/blobs/abababababababababababababababababababababababababababababababab.enc",
		},
		neighbours: []string{
			"/usr/local/bin/cfg", "/usr/local/bin/other-tool", "/etc/cfgms/admin.bundle.yaml",
			"/etc/systemd/system/other.service", "/home/op/.config/cfgms/credentials/a.enc",
			"/root/.config/cfgms/credentials/a.enc", "/opt/other/x", "/var/lib/other/x", "/var/log/other.log",
			"/usr/local/lib/other/x", "/tmp/other/x", "/tmp/cfgms-notes", "/tmp/cfgms-diff-1234567890/left.yaml", "/root/.bashrc",
		},
		shared: []string{
			"/etc/cfgms/controller.cfg", "/usr/local/bin/cfgms-controller",
			"/etc/systemd/system/cfgms-controller.service", "/var/lib/cfgms/secrets/index.json",
			"/var/lib/cfgms/certs/ca/ca.key", "/var/log/cfgms/cfgms-0.log", "/var/lib/cfgms/cfgms.db",
			"/opt/cfgms/controller.dat",
		},
		alone:       []string{"/var/log/cfgms/cfgms-0.log", "/var/lib/cfgms/unknown/x", "/opt/cfgms/unknown"},
		thingsBoth:  []ThingID{ThingDeviceKeys},
		thingsAlone: []ThingID{ThingServiceAccount},
	},
	"darwin": {
		paths: []string{
			"/usr/local/bin/cfgms-launcher", "/usr/local/bin/cfgms-launcher.tmp",
			"/usr/local/bin/.cfgms-launcher.incoming", "/usr/local/bin/cfgms-steward",
			"/usr/local/bin/cfgms-steward.tmp",
			"/Library/LaunchDaemons/com.cfgms.steward.plist",
			"/Library/LaunchDaemons/.com.cfgms.steward.plist.3.tmp",
			"/Library/LaunchDaemons/com.cfgms.launcher-guard.plist",
			"/Library/LaunchDaemons/.cfgms-launcher-guard-5",
			"/opt/cfgms/versions/v1.0.0/cfgms-steward", "/opt/cfgms/state.json", "/opt/cfgms/launchers/guard.plist",
			"/opt/cfgms/modules/a/module.yaml", "/usr/local/lib/cfgms/modules/file/bundle.yaml",
			"/etc/cfgms/controller-ca.crt", "/etc/cfgms/.controller-ca.crt.9.tmp",
			"/etc/cfgms/registration-token", "/etc/cfgms/.registration-token.12.tmp",
			"/usr/local/var/log/cfgms/cfgms-0.log", "/var/log/cfgms-steward.log",
			"/Library/Application Support/cfgms/osquery/run1/x",
			"/Library/Application Support/cfgms/steward-deploy.plist",
			"/Library/Application Support/cfgms-script-helpers/a/cfgms_api",
			"/var/lib/cfgms/staging/cert.pem",
			"/var/root/Library/Application Support/cfgms/steward/certs/device_identity.enc",
			"/var/root/Library/Application Support/cfgms/secrets/salt",
			"/var/root/Library/Application Support/cfgms/certs/acme/accounts/x",
			"/tmp/Library/Application Support/cfgms/steward/certs/device_identity.enc",
			"/tmp/Library/Application Support/cfgms/secrets/salt",
			"/var/root/Library/Application Support/cfgms/secrets/index.json.enc",
			"/var/root/Library/Application Support/cfgms/secrets/blobs/abababababababababababababababababababababababababababababababab.enc",
			"/tmp/cfgms/cfgms-0.log", "/tmp/cfgms-run-123/script.sh",
		},
		neighbours: []string{
			"/usr/local/bin/cfg", "/etc/cfgms/admin.bundle.yaml", "/Library/LaunchDaemons/com.other.plist",
			"/var/root/Library/Application Support/cfgms/credentials/a.enc",
			"/Users/op/Library/Application Support/cfgms/credentials/a.enc",
			"/Library/Application Support/other/x", "/opt/other/x", "/var/log/other.log",
			"/usr/local/var/log/other.log", "/usr/local/lib/other/x", "/tmp/other/x", "/var/lib/other/x",
		},
		shared: []string{
			"/etc/cfgms/controller.cfg", "/usr/local/bin/cfgms-controller",
			"/Library/LaunchDaemons/com.cfgms.controller.plist", "/var/log/cfgms-controller.log",
			"/var/lib/cfgms/secrets/index.json", "/var/lib/cfgms/certs/ca/ca.key",
			"/var/log/cfgms/cfgms-0.log", "/opt/cfgms/controller.dat",
			// The controller may keep its secrets under the same home.
			"/var/root/Library/Application Support/cfgms/secrets/root/a.yaml",
		},
		thingsBoth: []ThingID{ThingDeviceKeys, ThingPkgReceipt},
	},
	"windows": {
		paths: []string{
			"/Program Files/CFGMS/cfgms-steward.exe", "/Program Files/CFGMS/cfgms-steward.exe.tmp",
			"/Program Files/CFGMS/cfgms-steward-launcher.exe", "/Program Files/CFGMS/cfgms-steward-launcher.exe.tmp",
			"/Program Files/CFGMS/.cfgms-steward-launcher.exe.incoming",
			"/Program Files/CFGMS/versions/v1.0.0/cfgms-steward.exe", "/Program Files/CFGMS/state.json",
			"/Program Files/CFGMS/state.lock", "/Program Files/CFGMS/current.txt", "/Program Files/CFGMS/previous.txt",
			"/Program Files/CFGMS/launchers/guard-task.xml", "/Program Files/CFGMS/modules/file/bundle.yaml",
			"/ProgramData/cfgms/steward/certs/device_identity.enc", "/ProgramData/cfgms/steward/modules/run/x",
			"/ProgramData/cfgms/certs/acme/certificates/www.example.com/key.pem", "/ProgramData/cfgms/controller-ca.crt",
			"/ProgramData/cfgms/.controller-ca.crt.9.tmp", "/ProgramData/cfgms/registration-token",
			"/ProgramData/cfgms/.registration-token.00ff.tmp",
			"/ProgramData/cfgms/staging/a", "/ProgramData/cfgms/dna-staging/a",
			"/ProgramData/cfgms/script-staging/a", "/ProgramData/cfgms/script-user-staging/a",
			"/ProgramData/cfgms/hyperv-staging/a", "/ProgramData/cfgms/hyperv/move-a.err",
			"/ProgramData/cfgms/choco-staging/a", "/ProgramData/cfgms/activedirectory-scripts/a",
			"/Windows/Temp/cfgms-verify-1.ps1", "/Windows/Temp/cfgms-script-1.ps1",
			"/Windows/Temp/cfgms-run-1/a", "/Windows/Temp/cfgms-regtoken", "/Windows/Temp/cfgms-ans-0f/regtoken",
			"/Windows/SystemTemp/cfgms-ans-0f/regtoken", "/Windows/SystemTemp/cfgms-script-1.ps1",
			"/Windows/SystemTemp/cfgms-regtoken",
			"/ProgramData/cfgms/secrets/salt", "/ProgramData/cfgms/secrets/index.json.enc",
			"/ProgramData/cfgms/secrets/blobs/abababababababababababababababababababababababababababababababab.enc",
		},
		neighbours: []string{
			"/Program Files/Other/x", "/ProgramData/Other/x", "/Windows/Temp/other.tmp",
			"/Users/op/AppData/Roaming/cfgms/credentials/a.enc", "/Program Files/CFGMS CLI/cfg.exe",
			"/ProgramData/cfgms/admin.bundle.yaml", "/Windows/SystemTemp/other.tmp",
		},
		shared: []string{
			"/Program Files/CFGMS/cfgms-controller.exe", "/ProgramData/cfgms/controller.cfg",
			"/ProgramData/cfgms/secrets/index.json", "/ProgramData/cfgms/certs/ca/ca.key",
			"/ProgramData/cfgms/logs/cfgms-0.log",
		},
		alone:      []string{"/ProgramData/cfgms/logs/cfgms-0.log", "/ProgramData/cfgms/unknown/x", "/Program Files/CFGMS/unknown"},
		thingsBoth: []ThingID{ThingDeviceKeys, ThingEventLogSource, ThingTaskFolder},
	},
}

// covers reports whether the footprint removes path: by name, as part of a
// folder that goes whole, or as a matching name in a listed folder.
func covers(f Footprint, path string) bool {
	for _, e := range f.Entries {
		switch e.Kind {
		case KindFile:
			if e.Path() == path {
				return true
			}
		case KindTree:
			below, under := strings.CutPrefix(path, e.Path()+string(filepath.Separator))
			if under {
				child, _, _ := strings.Cut(below, string(filepath.Separator))
				under = !slices.Contains(e.Keep, child)
			}
			if e.Path() == path || under {
				return true
			}
		case KindMatching:
			rel, err := filepath.Rel(e.Path(), path)
			if err != nil || strings.HasPrefix(rel, "..") {
				continue
			}
			name, inside, _ := strings.Cut(rel, string(filepath.Separator))
			if e.Names.MatchString(name) && (e.Holding == "" || inside == e.Holding) {
				return true
			}
		}
	}
	return false
}

func TestFootprintCoversEverythingAnInstallCreates(t *testing.T) {
	for goos, tc := range installCases {
		t.Run(goos, func(t *testing.T) {
			f := Compute(testInput(goos, "", false))
			for _, p := range tc.paths {
				assert.True(t, covers(f, filepath.FromSlash(p)), "not covered: %s", p)
			}
			for _, p := range append(append([]string{}, tc.neighbours...), "/usr/local/bin/cfg") {
				assert.False(t, covers(f, filepath.FromSlash(p)), "neighbour covered: %s", p)
			}
			ids := thingIDs(f)
			for _, id := range append(append([]ThingID{}, tc.thingsBoth...), tc.thingsAlone...) {
				assert.Contains(t, ids, id)
			}
			shared := thingIDs(Compute(testInput(goos, "", true)))
			for _, id := range tc.thingsBoth {
				assert.Contains(t, shared, id)
			}
			for _, id := range tc.thingsAlone {
				assert.NotContains(t, shared, id)
			}
		})
	}
}

func thingIDs(f Footprint) []ThingID {
	var ids []ThingID
	for _, r := range f.Things {
		ids = append(ids, r.ID)
	}
	return ids
}

func seed(t *testing.T, root string, paths []string) {
	t.Helper()
	for _, p := range paths {
		full := filepath.Join(root, filepath.FromSlash(p))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
		require.NoError(t, os.WriteFile(full, []byte("x"), 0o600))
	}
}

func allStages(t *testing.T, e *Engine) {
	t.Helper()
	for _, s := range []Stage{StageData, StageProgram, StageIdentity} {
		require.NoError(t, e.Run(s))
	}
}

// quietEngine runs f with things that are not on the host.
func quietEngine(f Footprint) *Engine {
	things := map[ThingID]Thing{}
	for _, r := range f.Things {
		things[r.ID] = Thing{Present: func() (bool, error) { return false, nil }, Remove: func() error { return nil }}
	}
	return &Engine{Footprint: f, Things: things}
}

func TestRunningAllStagesLeavesOnlyNeighbours(t *testing.T) {
	for goos, tc := range installCases {
		for _, controller := range []bool{false, true} {
			t.Run(goos+map[bool]string{false: "/alone", true: "/with controller"}[controller], func(t *testing.T) {
				root := t.TempDir()
				keep := tc.neighbours
				gone := tc.paths
				if controller {
					keep = slices.Concat(keep, tc.shared)
				} else {
					gone = slices.Concat(gone, tc.alone)
				}
				seed(t, root, gone)
				seed(t, root, keep)

				e := quietEngine(Compute(testInput(goos, root, controller)))
				allStages(t, e)

				for _, p := range gone {
					assert.NoFileExists(t, filepath.Join(root, filepath.FromSlash(p)))
				}
				for _, p := range keep {
					assert.FileExists(t, filepath.Join(root, filepath.FromSlash(p)))
				}
				if !controller {
					for _, entry := range e.Footprint.Entries {
						if (entry.Kind == KindTree && len(entry.Keep) == 0) || entry.Kind == KindFile {
							assert.NoFileExists(t, entry.Path())
							assert.NoDirExists(t, entry.Path())
						}
					}
				}
				allStages(t, e)
			})
		}
	}
}

func TestSharedFoldersGoWhenEmpty(t *testing.T) {
	root := t.TempDir()
	seed(t, root, []string{"/opt/cfgms/state.json", "/var/lib/cfgms/steward/x", "/etc/cfgms/registration-token"})
	allStages(t, quietEngine(Compute(testInput("linux", root, true))))
	for _, dir := range []string{"opt/cfgms", "var/lib/cfgms", "etc/cfgms"} {
		assert.NoDirExists(t, filepath.Join(root, dir))
	}
}

func TestIdentityDirsFollowTheSteward(t *testing.T) {
	paths := func(goos string) []string {
		var got []string
		for _, dir := range Compute(testInput(goos, "", false)).IdentityDirs {
			got = append(got, filepath.ToSlash(dir.Path()))
		}
		return got
	}
	assert.Equal(t, []string{"/var/lib/cfgms/steward/certs"}, paths("linux"))
	assert.Equal(t, []string{
		"/var/root/Library/Application Support/cfgms/steward/certs",
	}, paths("darwin"), "/tmp is left out: its key files go with the folder")
}

func TestOnlyFoldersAUserCanReachAreShared(t *testing.T) {
	scripts := []string{
		"/var/lib/cfgms-script-helpers", "/Library/Application Support/cfgms-script-helpers",
		"/ProgramData/cfgms/script-user-staging",
	}
	want := map[string][]string{
		"linux":   {"/tmp"},
		"darwin":  {"/tmp"},
		"windows": {"/Windows/Temp", "/Windows/SystemTemp"},
	}
	for goos, bases := range want {
		for _, e := range Compute(testInput(goos, "", false)).Entries {
			want := slices.Contains(bases, filepath.ToSlash(e.Base)) || slices.Contains(scripts, filepath.ToSlash(e.Path()))
			assert.Equal(t, want, e.Shared, e.Path())
			assert.True(t, filepath.IsLocal(e.Rel), "Rel %q of %s", e.Rel, e.Base)
		}
	}
}

// The acme module keeps issued certificates in the clear on Linux and macOS, where
// services of the device read them. On Windows certs holds the module's own copies, and
// only a folder that an administrator chose can hold keys in use.
func TestIssuedCertificatesAreLookedForWhereServicesReadThem(t *testing.T) {
	paths := func(goos string) []string {
		var got []string
		for _, dir := range Compute(testInput(goos, "", true)).IssuedCerts {
			got = append(got, filepath.ToSlash(dir.Path()))
		}
		return got
	}
	assert.Equal(t, []string{"/var/lib/cfgms"}, paths("linux"))
	assert.Equal(t, []string{
		"/Library/Application Support/cfgms", "/var/lib/cfgms",
		"/var/root/Library/Application Support/cfgms",
	}, paths("darwin"))
	windows := Compute(testInput("windows", "", true)).IssuedCerts
	require.Len(t, windows, 1)
	assert.Equal(t, "cfgms", windows[0].Rel)
	assert.Equal(t, []string{"certs"}, windows[0].Keep)
}

func TestMacHomesIncludeTheProcessHome(t *testing.T) {
	home := t.TempDir()
	assert.Equal(t, []string{"/var/root", "/tmp", home}, macHomes(home))
	for _, own := range []string{"", "relative", "/tmp", "/var/root/"} {
		assert.Equal(t, []string{"/var/root", "/tmp"}, macHomes(own), own)
	}
}

// The service is removed without purging, so the program and identity stages
// must remove everything a purge of the service manager would.
func TestProgramAndIdentityStagesCoverTheServicePurge(t *testing.T) {
	posix := []string{
		"/usr/local/bin/cfgms-launcher", "/usr/local/bin/cfgms-steward",
		"/usr/local/bin/.cfgms-launcher.incoming", "/usr/local/bin/.cfgms-launcher.incoming.tmp-1",
		"/opt/cfgms/versions/v1/cfgms-steward", "/opt/cfgms/launchers/pending.json",
		"/opt/cfgms/state.json", "/opt/cfgms/state.lock", "/opt/cfgms/current.txt", "/opt/cfgms/previous.txt",
		"/etc/cfgms/registration-token",
	}
	const install = "/Program Files/CFGMS/"
	purged := map[string][]string{
		"linux":  posix,
		"darwin": posix,
		"windows": {
			install + "cfgms-steward-launcher.exe", install + "cfgms-steward.exe",
			install + ".cfgms-steward-launcher.exe.incoming", install + ".cfgms-steward-launcher.exe.incoming.tmp-1",
			install + "versions/v1/cfgms-steward.exe", install + "launchers/pending.json",
			install + "state.json", install + "state.lock", install + "current.txt", install + "previous.txt",
			"/ProgramData/cfgms/registration-token",
		},
	}
	for goos, paths := range purged {
		for _, controller := range []bool{false, true} {
			f := Compute(testInput(goos, "", controller))
			f.Entries = slices.DeleteFunc(f.Entries, func(e Entry) bool { return e.Stage == StageData })
			for _, p := range paths {
				assert.True(t, covers(f, filepath.FromSlash(p)), "%s, controller %v: not covered: %s", goos, controller, p)
			}
		}
	}
}

func TestInside(t *testing.T) {
	assert.True(t, Inside(`C:\Program Files\CFGMS\cfgms-steward.exe`, `C:\Program Files\CFGMS`))
	assert.True(t, Inside(`c:\program files\cfgms\versions\v1\cfgms-steward.exe`, `C:\Program Files\CFGMS`))
	assert.False(t, Inside(`C:\Program Files\CFGMS CLI\cfg.exe`, `C:\Program Files\CFGMS`))
	assert.False(t, Inside(`C:\Temp\cfgms-steward.exe`, `C:\Program Files\CFGMS`))
}
