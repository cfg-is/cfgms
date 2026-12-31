// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package removal lists what the steward and its installers put on a device and
// removes it, stage by stage, for `cfgms-steward uninstall --purge --all`.
//
// A host that also runs a controller is shared: only the steward's own files go.
// The cfg CLI (binary, user folder and keys) is never part of the footprint.
package removal

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// Stage orders the removal. Identity is last: it goes only when the stages before
// it succeeded, so a failed removal can still be reported and retried.
type Stage int

const (
	// StageData holds what the agent does not need to run.
	StageData Stage = iota + 1
	// StageProgram holds the program, once its service is removed.
	StageProgram
	// StageIdentity holds certificates, keys, secrets, logs and the account.
	StageIdentity
)

// Kind says how an entry is removed.
type Kind int

const (
	// KindFile is one file or link; a link is removed, never followed.
	KindFile Kind = iota + 1
	// KindTree is a folder removed with everything in it.
	KindTree
	// KindEmptyDir is a folder removed only when it is empty.
	KindEmptyDir
	// KindMatching is every direct child of a folder whose name matches.
	KindMatching
)

// Entry is one path of the footprint. No link below Base is followed.
type Entry struct {
	// Base is a folder of the OS that ordinary users cannot replace.
	Base string
	// Rel is the path below Base, "." for a KindMatching directly in it.
	Rel   string
	Kind  Kind
	Stage Stage
	// Names is the pattern of KindMatching.
	Names *regexp.Regexp
	// Holding narrows KindMatching to folders that are empty or hold only a file
	// of this name; "" means no such check.
	Holding string
	// Keep names the direct children of a KindTree that stay; the folder then
	// goes only when it is empty.
	Keep []string
	// Shared says that an ordinary local user can put files at the entry or hold
	// files in it open.
	Shared bool
}

// Path is the full path of the entry.
func (e Entry) Path() string { return filepath.Join(e.Base, e.Rel) }

// matches reports whether the child name of the folder of e is to be removed.
func (e Entry) matches(root *os.Root, name string) bool {
	return e.Names != nil && e.Names.MatchString(name) && e.holds(root, filepath.Join(e.Rel, name))
}

// holds applies Holding to the folder rel.
func (e Entry) holds(root *os.Root, rel string) bool {
	if e.Holding == "" {
		return true
	}
	if info, err := root.Lstat(rel); err != nil || !info.IsDir() {
		return false
	}
	children, err := list(root, rel)
	return err == nil && !slices.ContainsFunc(children, func(c fs.DirEntry) bool { return c.Name() != e.Holding })
}

// ThingID names something on the device that is not a file.
type ThingID string

const (
	ThingDeviceKeys     ThingID = "device-keys"
	ThingServiceAccount ThingID = "service-account"
	ThingEventLogSource ThingID = "event-log-source"
	ThingPkgReceipt     ThingID = "pkg-receipt"
	ThingTaskFolder     ThingID = "task-folder"
	// ThingMSI is not part of a stage: it goes before the service, because
	// its custom action runs the installed steward (Engine.RemoveMSI).
	ThingMSI ThingID = "msi-product"
)

// ThingRef places a thing in a stage.
type ThingRef struct {
	ID    ThingID
	Name  string
	Stage Stage
}

// Input is what the footprint is computed from.
type Input struct {
	GOOS string
	// Root prefixes every path; tests use it, production leaves it empty.
	Root         string
	ProgramData  string
	ProgramFiles string
	SystemRoot   string
	// MacHomes are the folders a macOS steward may have used as its home.
	MacHomes            []string
	ControllerInstalled bool
	// RemovalJob adds what a removal job may have left
	// (features/steward/removaljob). The job's own removal does not set it.
	RemovalJob bool
}

// Footprint is everything that can be on the device.
type Footprint struct {
	Entries []Entry
	Things  []ThingRef
	// IssuedCerts are the state folders in which the acme module may keep
	// certificates and keys that it issued for services of the device. While one
	// holds such a key, the removal does not start (Engine.Check). Keep names the
	// children that hold only the module's own copies; they are not looked at.
	IssuedCerts []Entry
	// IdentityDirs are the folders whose device keys ThingDeviceKeys removes.
	IdentityDirs []Entry
	// InstallDir is the Windows program folder, empty elsewhere.
	InstallDir string
}

// DefaultInput is the production input of the running OS, without the
// controller check (ControllerInstalled). The Windows folders come from the OS,
// not from environment variables a caller can set.
func DefaultInput() Input {
	programData, systemRoot := windowsFolders()
	home, _ := os.UserHomeDir()
	return Input{
		GOOS:         runtime.GOOS,
		ProgramData:  programData,
		ProgramFiles: `C:\Program Files`, // the service manager installs to this fixed path
		SystemRoot:   systemRoot,
		MacHomes:     macHomes(home),
	}
}

// macHomes are root's home, the folder a steward without HOME uses, and the
// home of this process.
func macHomes(own string) []string {
	homes := []string{"/var/root", sharedTemp}
	if filepath.IsAbs(own) && !slices.Contains(homes, filepath.Clean(own)) {
		homes = append(homes, filepath.Clean(own))
	}
	return homes
}

// Compute returns the footprint for in.
func Compute(in Input) Footprint {
	b := &builder{in: in}
	switch in.GOOS {
	case "linux":
		b.linux()
	case "darwin":
		b.darwin()
	case "windows":
		b.windows()
	default:
		return Footprint{}
	}
	if in.RemovalJob {
		b.removalJob()
	}
	b.thing(ThingDeviceKeys, "device keys", StageIdentity)
	return b.f
}

type builder struct {
	in Input
	f  Footprint
}

// path places p, given by its parts, under the input root.
func (b *builder) path(parts ...string) string {
	p := filepath.Join(parts...)
	if b.in.Root == "" {
		return p
	}
	return filepath.Join(b.in.Root, p[len(filepath.VolumeName(p)):])
}

// put adds entry; its Base is given without the input root and its Rel with
// forward slashes.
func (b *builder) put(entry Entry) { b.f.Entries = append(b.f.Entries, b.rooted(entry)) }

func (b *builder) rooted(entry Entry) Entry {
	entry.Shared = entry.Shared || slices.Contains(b.sharedBases(), entry.Base)
	entry.Base = b.path(entry.Base)
	entry.Rel = filepath.FromSlash(entry.Rel)
	return entry
}

// sharedBases are the folders of the footprint every local user can write to.
func (b *builder) sharedBases() []string {
	if b.in.GOOS == "windows" {
		return []string{b.windowsTemp("Temp"), b.windowsTemp("SystemTemp")}
	}
	return []string{sharedTemp}
}

func (b *builder) windowsTemp(name string) string { return filepath.Join(b.in.SystemRoot, name) }

func (b *builder) add(kind Kind, stage Stage, base string, rels ...string) {
	for _, rel := range rels {
		b.put(Entry{Base: base, Rel: rel, Kind: kind, Stage: stage})
	}
}

// addUserStaging adds a folder of the steward in which logged-in users own or can
// read files of their scripts.
func (b *builder) addUserStaging(base, rel string) {
	b.put(Entry{Base: base, Rel: rel, Kind: KindTree, Stage: StageData, Shared: true})
}

// acmeFolder adds the default folder of the acme module in the state folder, and
// certs when that empties it.
func (b *builder) acmeFolder(base, state string) {
	b.add(KindTree, StageIdentity, base, state+"/certs/acme")
	b.add(KindEmptyDir, StageIdentity, base, state+"/certs")
}

// issuedCerts makes the removal look for certificates in use in a state folder,
// except in its children copies.
func (b *builder) issuedCerts(base, state string, copies ...string) {
	b.f.IssuedCerts = append(b.f.IssuedCerts, b.rooted(Entry{Base: base, Rel: state, Kind: KindEmptyDir, Keep: copies}))
}

func (b *builder) matching(stage Stage, base, rel, pattern string) {
	b.put(Entry{Base: base, Rel: rel, Kind: KindMatching, Stage: stage, Names: regexp.MustCompile(pattern)})
}

// identityDir adds a folder that holds device keys.
func (b *builder) identityDir(base, rel string) {
	b.f.IdentityDirs = append(b.f.IdentityDirs, b.rooted(Entry{Base: base, Rel: rel, Kind: KindTree, Stage: StageIdentity}))
}

func (b *builder) thing(id ThingID, name string, stage Stage) {
	b.f.Things = append(b.f.Things, ThingRef{ID: id, Name: name, Stage: stage})
}

// whole adds the CFGMS-named folders that go whole when no controller shares them.
func (b *builder) whole(stage Stage, base string, rels ...string) {
	if !b.in.ControllerInstalled {
		b.add(KindTree, stage, base, rels...)
	}
}

// stewardSecrets adds the steward's secret store in the folder rel. A
// controller may keep its own secrets in the same folder, so next to one only
// the files of the steward's store (pkg/secrets/providers/steward) go, and the
// folder only when that empties it.
func (b *builder) stewardSecrets(base, rel string) {
	if !b.in.ControllerInstalled {
		b.add(KindTree, StageIdentity, base, rel)
		return
	}
	b.matching(StageIdentity, base, path.Join(rel, "blobs"), `^[0-9a-f]{64}\.enc$`)
	for _, name := range []string{"index.json.enc", "salt", "machine-id"} {
		b.add(KindFile, StageIdentity, base, path.Join(rel, name))
	}
	b.add(KindEmptyDir, StageIdentity, base, path.Join(rel, "blobs"), rel)
}

// launcherRoot adds the program files under a launcher root that is shared.
func (b *builder) launcherRoot(base, root string) {
	for _, name := range []string{"versions", "launchers", "modules"} {
		b.add(KindTree, StageProgram, base, path.Join(root, name))
	}
	for _, name := range []string{"state.json", "state.lock", "current.txt", "previous.txt"} {
		b.add(KindFile, StageProgram, base, path.Join(root, name))
	}
	b.add(KindEmptyDir, StageProgram, base, root)
}

// The names of the removal job, which features/steward/removaljob registers; a
// test there holds the two equal. Its scheduled task has no path here: it goes
// with removaljob.Starter.Withdraw.
const (
	removalJobFolder  = "cfgms-removal"
	removalJobProgram = "CFGMS-Removal"
	removalJobUnit    = "cfgms-agent-removal.service"
	removalJobPlist   = "com.cfgms.agent-removal.plist"
	removalJobTemps   = `^\.cfgms-agent-removal-`
)

// removalJob adds the folder, the registration and the temp files of the job.
func (b *builder) removalJob() {
	switch b.in.GOOS {
	case "windows":
		b.add(KindTree, StageProgram, b.in.ProgramFiles, removalJobProgram)
		return
	case "linux":
		b.units("/etc", "systemd/system",
			[]string{removalJobUnit, "multi-user.target.wants/" + removalJobUnit}, removalJobTemps)
	case "darwin":
		b.units("/Library/LaunchDaemons", ".", []string{removalJobPlist}, removalJobTemps)
	}
	b.add(KindTree, StageProgram, "/opt", removalJobFolder)
}

// Inside reports whether the Windows path exe lies under dir.
func Inside(exe, dir string) bool {
	norm := func(p string) string {
		return strings.ToLower(strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`))
	}
	return strings.HasPrefix(norm(exe), norm(dir)+`\`)
}
