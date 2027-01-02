// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

// ── Existing files at the paths of a create ───────────────────────────────────
//
// The create of a VM makes a virtual disk at vhd_path, a temporary file next to
// it for a raw cloud image, and a seed disk for a linux source. A file that is
// already at one of these paths can hold data. It is left alone and stops the
// create, with two exceptions: a file that ProvisionRecord.Made claims, and the
// disk of the VM that on_existing: recreate replaces.
//
//   - planDiskFiles looks at every path before anything on the host changes.
//   - beginAttempt removes the files that may go. Cfgms-RemoveDiskFile removes a
//     file only when it still has the creation time that planDiskFiles saw.
//   - makeDiskFile sees that a path is free, claims it in the record and then makes
//     the file. The Cfgms-* verbs that make a virtual disk file stop when there is one.
//   - startProvisionedVM ends the claim on the VM's disk before the VM starts.

// ErrDiskFileExists is returned when a create stops because a file that can hold
// data is at a path that it needs.
var ErrDiskFileExists = errors.New("hyperv: a file is already at the path of a new virtual disk")

const (
	// psStatDiskFile reports whether a file is at $Path, as JSON
	// {"exists":bool,"created":"<ticks>","content":"<last write>/<length>","checkpoint":bool}.
	psStatDiskFile = `Cfgms-StatDiskFile`

	// psFindDiskUser reports, as JSON {"vm":"<name>"}, a VM on this host that has the
	// file at $Path with the creation time $Created in the parent chain of a disk. The
	// name is empty when there is none.
	psFindDiskUser = `Cfgms-FindDiskUser`

	// psRemoveDiskFile removes the file at $Path when its creation time is
	// $Created. It does nothing when no file is there.
	psRemoveDiskFile = `Cfgms-RemoveDiskFile`

	// psPrepRawImage copies a raw cloud image to $TempPath and adds the footer
	// that makes it a fixed VHD, for psPrepCloudBootDisk.
	psPrepRawImage = `Cfgms-PrepRawImage`
)

// diskFileInWay is the text with which a verb stops at a file that it must not
// touch. winErrFileExists is the code that Hyper-V cmdlets put in their message
// when the file that they are to make is already there.
const (
	diskFileInWay    = "cfgms-file-exists"
	winErrFileExists = "0x80070050"
)

// makeWindow is how long after DiskFile.Since a file counts as created by the
// attempt: the steward's default limit for one module call (ModuleCallTimeoutSec).
// finishWindow is the same for its last write: Hyper-V can go on with a conversion
// after the call was cut off. clockSlack is for a file system whose clock is behind
// the steward's.
const (
	makeWindow   = 2 * time.Minute
	finishWindow = 10 * time.Minute
	clockSlack   = 10 * time.Second
)

// DiskFile is the claim of a create on a file that it makes.
type DiskFile struct {
	Path string `json:"path"`
	// Stamp identifies the file: its creation time, and for every file but a seed
	// disk also its last write time and length. Empty until the make has ended; it
	// stays empty when the call was cut off or the host did not show the file.
	Stamp string `json:"stamp,omitempty"`
	// Since is when the path was seen free and the make began. Without a stamp, the
	// file must have been created (or have the creation time Freed) and last written
	// shortly after it.
	Since time.Time `json:"since,omitzero"`
	// Freed is the creation time of the file that was removed to free the path.
	// Windows gives it to a new file of the same name that follows within seconds.
	Freed string `json:"freed,omitempty"`
	// Node is the host that made the file. The record of an ha_role VM can be
	// shared between hosts.
	Node string `json:"node,omitempty"`
	// Attached is true once a VM on Node can have the disk.
	Attached bool `json:"attached,omitempty"`
}

// diskFileState is what the host reports about a path.
type diskFileState struct {
	exists  bool
	created string // creation time in ticks; stays the same while the file is written to
	content string // last write time and length
	// checkpoint is true when a checkpoint disk next to it can be one of this file. The
	// VM that has the checkpoint writes there, so the file itself does not change.
	checkpoint bool
}

// stamp identifies a file together with its content.
func (s diskFileState) stamp() string { return s.created + "/" + s.content }

// ticksTime converts a file time, in 100 ns ticks since the year 1.
func ticksTime(ticks string) (time.Time, error) {
	const unixEpochTicks, ticksPerSecond = 621355968000000000, 10000000
	n, err := strconv.ParseInt(ticks, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	n -= unixEpochTicks
	return time.Unix(n/ticksPerSecond, n%ticksPerSecond*100), nil
}

// times returns when the file was created and last written to.
func (s diskFileState) times() (created, written time.Time, err error) {
	if created, err = ticksTime(s.created); err != nil {
		return created, written, err
	}
	last, _, _ := strings.Cut(s.content, "/")
	written, err = ticksTime(last)
	return created, written, err
}

// fits reports whether the file that the host reports is the claimed one.
func (f DiskFile) fits(s diskFileState) bool {
	if f.Stamp != "" {
		return f.Stamp == s.created || f.Stamp == s.stamp()
	}
	created, written, err := s.times()
	if err != nil {
		return false
	}
	within := func(t time.Time, window time.Duration) bool {
		return !t.Before(f.Since.Add(-clockSlack)) && !t.After(f.Since.Add(window))
	}
	return within(written, finishWindow) && (within(created, makeWindow) || s.created == f.Freed)
}

// diskPlan is the answer of planDiskFiles: the record that it was made from and
// the files that beginAttempt removes before the create.
type diskPlan struct {
	record *ProvisionRecord
	remove []DiskFile // Path and, as the stamp, the creation time
}

// tempDiskPath returns the temporary file next to the disk that the create makes
// from a raw cloud image, or "" when it makes none.
func tempDiskPath(cfg *VMConfig) string {
	if cfg.VHDPath == "" || cfg.Source == nil || !cfg.Source.isCloudInit() {
		return ""
	}
	_, ext := splitWindowsExt(cfg.Source.Image)
	if strings.EqualFold(ext, ".vhd") || strings.EqualFold(ext, ".vhdx") {
		return ""
	}
	base, _ := splitWindowsExt(cfg.VHDPath)
	return base + ".fixed.vhd"
}

// splitWindowsExt splits a Windows path before the extension of its file name.
func splitWindowsExt(path string) (base, ext string) {
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 || dot < strings.LastIndexAny(path, `\/`) {
		return path, ""
	}
	return path[:dot], path[dot:]
}

// windowsFileName returns the part of a Windows path after the last separator.
func windowsFileName(path string) string {
	return path[strings.LastIndexAny(path, `\/`)+1:]
}

// seedPathsOf returns the seed disk paths that the create touches: the one it
// makes, and on a recreate also the one next to the disk of the VM that is
// removed. A windows source has no seed disk to make.
func (m *hypervModule) seedPathsOf(cfg *VMConfig, vmName string, existing *VMConfig) []string {
	var disks, paths []string
	if cfg.Source != nil && cfg.Source.OSFamily == "linux" {
		disks = append(disks, cfg.VHDPath)
	}
	if existing != nil {
		disks = append(disks, seedCleanupPath(cfg, existing))
	}
	for _, disk := range disks {
		path := seedVHDPath(vmName, disk, m.seedDir)
		if validateSeedPath(path) != nil || (len(paths) > 0 && sameWindowsPath(paths[0], path)) {
			continue
		}
		paths = append(paths, path)
	}
	return paths
}

// endedBeforeStart reports whether the state of the record is one of an attempt
// that did not get to the start of its VM. Somebody can have started the VM since:
// the claim on its disk has ended then, or its stamp no longer fits.
func endedBeforeStart(record *ProvisionRecord) bool {
	return record.State == ProvisionStateAbsent || record.State == ProvisionStateCreating || failedDuringSeedPhase(record)
}

// claimOnPath returns whether f is a claim on path as this host sees it: a path
// that is not on a CSV means another file on another host.
func (m *hypervModule) claimOnPath(f DiskFile, path string) bool {
	return sameWindowsPath(f.Path, path) && (f.Node == m.nodeHostname || isUnderCSV(path))
}

// unclaimed returns claims without the ones on path.
func (m *hypervModule) unclaimed(claims []DiskFile, path string) []DiskFile {
	return slices.DeleteFunc(slices.Clone(claims), func(f DiskFile) bool { return m.claimOnPath(f, path) })
}

// claimed reports whether the record shows that the file at path was made by a
// create of this VM and holds no data of a guest. A file that another host made
// counts only when the attempt there has failed without making a VM. A file with a
// checkpoint disk does not count, since a VM that somebody made from it can need it;
// for the seed disk that makes no difference.
func (m *hypervModule) claimed(record *ProvisionRecord, path string, state diskFileState) bool {
	if state.checkpoint && !isSeedDisk(record.VMName, path) {
		return false
	}
	if sameWindowsPath(record.Disk, path) && !endedBeforeStart(record) {
		return false
	}
	return slices.ContainsFunc(record.Made, func(f DiskFile) bool {
		usable := f.Node == m.nodeHostname || (record.State == ProvisionStateFailed && !f.Attached)
		return usable && m.claimOnPath(f, path) && f.fits(state)
	})
}

// isRebuiltDisk reports whether the file at path is the disk that
// on_existing: recreate replaces: the record names it, and it is the disk of the
// VM that is there (existing), or the recreate has already removed that VM.
func (m *hypervModule) isRebuiltDisk(record *ProvisionRecord, cfg, existing *VMConfig, path string, state diskFileState) bool {
	if !sameWindowsPath(path, cfg.VHDPath) || !sameWindowsPath(path, record.Disk) {
		return false
	}
	if existing != nil {
		return sameWindowsPath(existing.VHDPath, path)
	}
	return cfg.Source.OnExisting == "recreate" && record.Node == m.nodeHostname && record.Rebuild == state.created
}

// diskInUse reports whether the disk that the record names can be one that a VM was
// started from, and the VM was last seen on this host.
func (m *hypervModule) diskInUse(record *ProvisionRecord) bool {
	if record.Disk == "" || record.Node != m.nodeHostname {
		return false
	}
	return !endedBeforeStart(record) || len(m.unclaimed(record.Made, record.Disk)) == len(record.Made)
}

// statDiskFile asks the host for the file at path. An answer that cannot be
// read is an error: it must never pass for "no file".
func (m *hypervModule) statDiskFile(ctx context.Context, path string) (diskFileState, error) {
	output, err := m.transport.ExecutePS(ctx, psStatDiskFile, map[string]string{"Path": path})
	if err != nil {
		return diskFileState{}, fmt.Errorf("hyperv: look for a file at %q: %w", path, err)
	}
	var parsed struct {
		Exists     *bool  `json:"exists"`
		Created    string `json:"created"`
		Content    string `json:"content"`
		Checkpoint bool   `json:"checkpoint"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &parsed); err != nil {
		return diskFileState{}, fmt.Errorf("hyperv: parse the file check for %q: %w", path, err)
	}
	if parsed.Exists == nil {
		return diskFileState{}, fmt.Errorf("hyperv: the file check for %q gave no answer", path)
	}
	state := diskFileState{exists: *parsed.Exists, created: parsed.Created, content: parsed.Content, checkpoint: parsed.Checkpoint}
	if _, _, err := state.times(); state.exists && err != nil {
		return diskFileState{}, fmt.Errorf("hyperv: the file check for %q gave no file times", path)
	}
	return state, nil
}

// isOwnLeftover reports whether the file at path is claimed and no VM on this host
// needs it. Somebody can have made a VM from it, or from a child disk of it with any
// name; the file itself does not change then. For the seed disk the claim is enough.
// An answer that cannot be read is an error.
func (m *hypervModule) isOwnLeftover(ctx context.Context, record *ProvisionRecord, path string, state diskFileState) (bool, error) {
	claimed := m.claimed(record, path, state)
	if !claimed || isSeedDisk(record.VMName, path) {
		return claimed, nil
	}
	output, err := m.transport.ExecutePS(ctx, psFindDiskUser, map[string]string{"Path": path, "Created": state.created})
	if err != nil {
		return false, fmt.Errorf("hyperv: look for a VM that uses the file at %q: %w", path, err)
	}
	var parsed struct {
		VM *string `json:"vm"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &parsed); err != nil || parsed.VM == nil {
		return false, fmt.Errorf("hyperv: look for a VM that uses the file at %q: the host gave no answer", path)
	}
	if *parsed.VM == "" {
		return true, nil
	}
	if logger, ok := m.GetLogger(); ok {
		logger.Warn("hyperv: another VM uses a file of an earlier create, so the create keeps the file",
			"vm_name", logging.SanitizeLogValue(record.VMName),
			"used_by", logging.SanitizeLogValue(*parsed.VM))
	}
	return false, nil
}

// lookAtPath returns what is at path and whether the create may replace it.
func (m *hypervModule) lookAtPath(ctx context.Context, record *ProvisionRecord, cfg, existing *VMConfig, path string) (state diskFileState, replace bool, err error) {
	state, err = m.statDiskFile(ctx, path)
	if err != nil || !state.exists {
		return state, false, err
	}
	if m.isRebuiltDisk(record, cfg, existing, path, state) {
		return state, true, nil
	}
	replace, err = m.isOwnLeftover(ctx, record, path, state)
	return state, replace, err
}

// planDiskFiles decides whether the VM can be created without touching a file
// that can hold data. It changes nothing on the host and nothing in the store.
// existing is the VM that on_existing: recreate is about to remove, or nil.
func (m *hypervModule) planDiskFiles(ctx context.Context, cfg *VMConfig, vmName string, existing *VMConfig) (*diskPlan, error) {
	if isSeedDisk(vmName, cfg.VHDPath) {
		// The seed disk would take the place of the disk that the same create made, or
		// in another folder the disk would pass for the seed disk (see isOwnLeftover).
		return nil, fmt.Errorf("hyperv: create VM %q: vhd_path %q has the file name of the VM's seed disk; use another vhd_path", vmName, cfg.VHDPath)
	}
	record, err := m.loadOrInitProvision(ctx, cfg, vmName)
	if err != nil {
		return nil, fmt.Errorf("hyperv: read the provisioning record of VM %q: %w", vmName, err)
	}
	plan := &diskPlan{record: record}
	paths := append([]string{cfg.VHDPath, tempDiskPath(cfg)}, m.seedPathsOf(cfg, vmName, existing)...)
	var inWay []string
	for _, path := range paths {
		if path == "" {
			continue
		}
		state, replace, err := m.lookAtPath(ctx, record, cfg, existing, path)
		switch {
		case err != nil:
			return nil, err
		case !state.exists:
			record.Made = m.unclaimed(record.Made, path)
		case replace:
			plan.remove = append(plan.remove, DiskFile{Path: path, Stamp: state.created})
		default:
			inWay = append(inWay, path)
		}
	}
	if len(inWay) > 0 {
		return nil, m.refuseDiskFile(ctx, vmName, inWay...)
	}
	return plan, nil
}

// refuseDiskFile records the refused create and returns the error that tells
// the operator what to do.
func (m *hypervModule) refuseDiskFile(ctx context.Context, vmName string, paths ...string) error {
	recordHypervOp(ctx, m.auditMgr, m.tenantID, m.stewardID, m.nodeHostname,
		"vm-create-refused-existing-file", "vm:"+vmName, nil, nil, ErrDiskFileExists)
	return diskFileExistsError(vmName, paths...)
}

// diskFileExistsError names the files. It does not advise another vhd_path against a
// seed disk file: with seed_dir set its path does not depend on vhd_path.
func diskFileExistsError(vmName string, paths ...string) error {
	quoted := make([]string, len(paths))
	seeds := 0
	for i, p := range paths {
		quoted[i] = fmt.Sprintf("%q", p)
		if isSeedDisk(vmName, p) {
			seeds++
		}
	}
	advice := "move or remove the file by hand"
	if seeds < len(paths) {
		advice = "use another vhd_path, or " + advice
		if seeds > 0 {
			advice += " (the seed disk file has to be moved or removed)"
		}
	}
	return fmt.Errorf("%w: the create of VM %q stops at the file at %s, because it can hold data; "+
		"nothing there was overwritten or removed; %s",
		ErrDiskFileExists, vmName, strings.Join(quoted, " and at "), advice)
}

// diskVerbError turns the failure of a verb that makes or removes the file at
// path into the error for the caller, and nil into nil. A file that appeared
// after the create looked becomes the same refusal; any other failure keeps its
// own text after prefix.
func diskVerbError(vmName, path, prefix string, psErr error) error {
	if psErr == nil {
		return nil
	}
	text := strings.Join(strings.Fields(psErr.Error()), "") // PowerShell breaks long lines
	if strings.Contains(text, diskFileInWay) || strings.Contains(text, winErrFileExists) {
		return diskFileExistsError(vmName, path)
	}
	return fmt.Errorf("%s: %w", prefix, psErr)
}

// removeDiskFile removes the file at file.Path whose creation time is file.Stamp.
// What is left of the claim on it is the creation time, for DiskFile.Freed.
func (m *hypervModule) removeDiskFile(ctx context.Context, record *ProvisionRecord, file DiskFile) error {
	_, psErr := m.transport.ExecutePS(ctx, psRemoveDiskFile, map[string]string{"Path": file.Path, "Created": file.Stamp})
	recordHypervOp(ctx, m.auditMgr, m.tenantID, m.stewardID, m.nodeHostname, "Remove-Item", "vm:"+record.VMName, nil, nil, psErr)
	if psErr != nil {
		return diskVerbError(record.VMName, file.Path, fmt.Sprintf("hyperv: remove the old file at %q for VM %q", file.Path, record.VMName), psErr)
	}
	record.Made = append(m.unclaimed(record.Made, file.Path), DiskFile{Path: file.Path, Freed: file.Stamp, Node: m.nodeHostname})
	return nil
}

// beginAttempt removes the files of the plan and writes the record of a new
// attempt. The old record stays stored until the files are gone, so an attempt
// that stops here is taken up with the same answer. The new record is at absent
// until the VM exists: an attempt that a steward stop cut off while it made the
// disk does not count as one that still runs.
func (m *hypervModule) beginAttempt(ctx context.Context, cfg *VMConfig, vmName string, plan *diskPlan) (*ProvisionRecord, error) {
	old := plan.record
	if !endedBeforeStart(old) {
		old.RetryCount = 0
		old.Made = m.unclaimed(old.Made, old.Disk)
	}
	for _, file := range plan.remove {
		if err := m.removeDiskFile(ctx, old, file); err != nil {
			return nil, err
		}
	}
	record := &ProvisionRecord{
		VMName:        vmName,
		State:         old.State,
		CorrelationID: vmName,
		StartedAt:     time.Now().UTC(),
		RetryCount:    old.RetryCount,
		Node:          m.nodeHostname,
		Made:          old.Made,
	}
	if err := m.advanceProvision(ctx, cfg, vmName, record, ProvisionStateAbsent); err != nil {
		return nil, fmt.Errorf("hyperv: record the create of VM %q: %w", vmName, err)
	}
	return record, nil
}

// makeDiskFile claims path in the record and then makes the file there with run.
// The claim must be stored first: a half-made file that no record names is never
// replaced. With a nil record, for a VM without a source block, it only runs run.
func (m *hypervModule) makeDiskFile(ctx context.Context, cfg *VMConfig, record *ProvisionRecord, path string, run func() error) error {
	if record == nil {
		return run()
	}
	state, err := m.statDiskFile(ctx, path)
	if err != nil {
		return err
	}
	if state.exists {
		return m.refuseDiskFile(ctx, record.VMName, path)
	}
	claim := DiskFile{Path: path, Since: time.Now().UTC(), Node: m.nodeHostname}
	for _, f := range record.Made {
		if m.claimOnPath(f, path) {
			claim.Freed = f.Freed
		}
	}
	others := m.unclaimed(record.Made, path)
	record.Made = append(slices.Clone(others), claim)
	if err := m.storeFor(cfg).SetProvision(ctx, record); err != nil {
		record.Made = others
		return fmt.Errorf("hyperv: record the file at %q of VM %q before it is made: %w", path, record.VMName, err)
	}

	err = run()
	record.Made = others
	if !errors.Is(err, ErrDiskFileExists) {
		if settled, there := m.settleClaim(ctx, record.VMName, claim, err == nil); there {
			record.Made = append(slices.Clone(others), settled)
		}
	}
	if err != nil {
		return err // the caller stores the failure together with the claim
	}
	return m.storeFor(cfg).SetProvision(ctx, record)
}

// settleClaim looks at what the make has left and stamps the claim with it, or
// reports false when the claimed file is not there. made is true when the verb has
// succeeded: the file there is then its own, because the verb replaces none. After
// a cancelled call Hyper-V can still be at work, and a host that does not answer
// tells nothing: then the claim stays as it is, without a stamp.
func (m *hypervModule) settleClaim(ctx context.Context, vmName string, claim DiskFile, made bool) (DiskFile, bool) {
	if ctx.Err() != nil {
		return claim, true
	}
	state, err := m.statDiskFile(context.WithoutCancel(ctx), claim.Path)
	if err != nil {
		if logger, ok := m.GetLogger(); ok {
			logger.Warn("hyperv: a file of the create could not be read; the provisioning record claims it without a stamp",
				"vm_name", logging.SanitizeLogValue(vmName),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return claim, true
	}
	if !state.exists || (!made && !claim.fits(state)) {
		return claim, false
	}
	claim.Stamp = state.stamp()
	if isSeedDisk(vmName, claim.Path) {
		claim.Stamp = state.created // it is written to after the make
	}
	return claim, true
}

// isSeedDisk reports whether path has the file name of the VM's seed disk.
func isSeedDisk(vmName, path string) bool {
	return strings.EqualFold(windowsFileName(path), windowsFileName(seedVHDPath(vmName, "", "")))
}

// noteAttached marks the claim on the disk: a VM on this host has it, or can have
// it.
func (m *hypervModule) noteAttached(ctx context.Context, record *ProvisionRecord) {
	if record == nil {
		return
	}
	record.Made = slices.Clone(record.Made)
	for i := range record.Made {
		f := &record.Made[i]
		if !m.claimOnPath(*f, record.Disk) {
			continue
		}
		f.Attached = true
		// New-VM may have written to the disk when it opened it.
		created, _, _ := strings.Cut(f.Stamp, "/")
		if state, err := m.statDiskFile(ctx, f.Path); err == nil && state.exists && state.created == created {
			f.Stamp = state.stamp()
		}
	}
}

// dropTempFile removes the temporary file once the disk is made from it. When that
// fails, its claim stays, so that a later create of this VM can remove the file.
func (m *hypervModule) dropTempFile(ctx context.Context, vmName, temp string, record *ProvisionRecord) {
	state, err := m.statDiskFile(ctx, temp)
	if err == nil && state.exists {
		if !m.claimed(record, temp, state) {
			return
		}
		err = m.removeDiskFile(ctx, record, DiskFile{Path: temp, Stamp: state.created})
	}
	if err == nil {
		record.Made = m.unclaimed(record.Made, temp)
		return
	}
	if logger, ok := m.GetLogger(); ok {
		logger.Warn("hyperv: the temporary file of the cloud image was not removed",
			"vm_name", logging.SanitizeLogValue(vmName),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// failCreate stores the failure of a create that did not get to provisionVM and
// returns cause. A disk that the attempt did not make is not the VM's disk. The
// step that failed can have made the VM all the same.
func (m *hypervModule) failCreate(ctx context.Context, cfg *VMConfig, vmName string, record *ProvisionRecord, cause error) error {
	record.Made = slices.DeleteFunc(slices.Clone(record.Made), func(f DiskFile) bool { return f.Stamp == "" && f.Since.IsZero() })
	if len(m.unclaimed(record.Made, record.Disk)) == len(record.Made) {
		record.Disk = ""
	} else if _, found, err := m.readVMState(context.WithoutCancel(ctx), vmName); found || err != nil {
		m.noteAttached(context.WithoutCancel(ctx), record)
	}
	return m.failProvision(ctx, cfg, vmName, record, cause)
}

// lookForSeed looks at a seed disk path and returns the file there that this VM's
// own earlier try made, if any. Another file there is an error.
func (m *hypervModule) lookForSeed(ctx context.Context, vmName, path string, record *ProvisionRecord) ([]DiskFile, error) {
	state, err := m.statDiskFile(ctx, path)
	if err != nil || !state.exists {
		return nil, err
	}
	if !m.claimed(record, path, state) {
		return nil, m.refuseDiskFile(ctx, vmName, path)
	}
	return []DiskFile{{Path: path, Stamp: state.created}}, nil
}

// checkSeedFile looks at the seed path before provisionVM does its first step on
// the VM.
func (m *hypervModule) checkSeedFile(ctx context.Context, cfg *VMConfig, vmName string, record *ProvisionRecord) error {
	for _, path := range m.seedPathsOf(cfg, vmName, nil) {
		if _, err := m.lookForSeed(ctx, vmName, path, record); err != nil {
			return err
		}
	}
	return nil
}

// newSeedDisk makes the empty seed disk at seedPath, in place of the one that an
// earlier try of this VM left. what names the disk in the error.
func (m *hypervModule) newSeedDisk(ctx context.Context, cfg *VMConfig, vmName, seedPath, what string, record *ProvisionRecord) error {
	if err := validateSeedPath(seedPath); err != nil {
		return err
	}
	old, err := m.lookForSeed(ctx, vmName, seedPath, record)
	if err != nil {
		return err
	}
	for _, file := range old {
		if err := m.removeDiskFile(ctx, record, file); err != nil {
			return err
		}
	}
	return m.makeDiskFile(ctx, cfg, record, seedPath, func() error {
		_, psErr := m.transport.ExecutePS(ctx, psNewSeedVHD, map[string]string{"Path": seedPath, "SizeBytes": "268435456"})
		recordHypervOp(ctx, m.auditMgr, m.tenantID, m.stewardID, m.nodeHostname, "New-VHD", "vm:"+vmName, nil, nil, psErr)
		return diskVerbError(vmName, seedPath, fmt.Sprintf("hyperv: create %s for VM %q", what, vmName), psErr)
	})
}

// noteStart ends the claim on the file at disk: a VM runs from it or can be started
// from it, so it can hold data from here on.
func (m *hypervModule) noteStart(ctx context.Context, cfg *VMConfig, record *ProvisionRecord, disk string) error {
	made := record.Made
	record.Made = m.unclaimed(made, disk)
	if len(record.Made) == len(made) {
		return nil
	}
	if err := m.storeFor(cfg).SetProvision(ctx, record); err != nil {
		record.Made = made
		return fmt.Errorf("hyperv: record the start of VM %q: %w", record.VMName, err)
	}
	return nil
}

// noteObservedStart is noteStart for a VM that exists: when started is true, its
// guest runs or has run from its disk, or is about to.
func (m *hypervModule) noteObservedStart(ctx context.Context, cfg *VMConfig, record *ProvisionRecord, vm *VMConfig, started bool) error {
	if !started {
		return nil
	}
	if vm.VHDPath != "" {
		if err := m.noteStart(ctx, cfg, record, vm.VHDPath); err != nil {
			return err
		}
	}
	return m.noteStart(ctx, cfg, record, record.Disk)
}

// startProvisionedVM notes the start in the record and then powers the VM on.
// When Start-VM fails and the host shows the VM off, the note is taken back. A disk
// that a guest has written to all the same no longer has the stamp of its claim.
func (m *hypervModule) startProvisionedVM(ctx context.Context, vmName, hostName string, cfg *VMConfig, record *ProvisionRecord) error {
	made := record.Made
	if err := m.noteStart(ctx, cfg, record, record.Disk); err != nil {
		return m.failProvision(ctx, cfg, vmName, record, err)
	}
	startErr := m.execStartVM(ctx, "vm:"+vmName, hostName,
		map[string]interface{}{"state": "stopped"},
		map[string]interface{}{"state": "running"})
	if startErr == nil {
		return nil
	}
	if vm, found, err := m.readVMState(ctx, hostName); err == nil && found && vm.State == "stopped" {
		record.Made = made
	}
	return m.failProvision(ctx, cfg, vmName, record, startErr)
}

// releaseDiskClaim ends the claim that an earlier attempt with a source block
// may have on disk, because a VM without a source block has that disk now. A VM
// without a provisioning record, which is the normal case, is left as it is.
func (m *hypervModule) releaseDiskClaim(ctx context.Context, cfg *VMConfig, vmName, disk string) error {
	record, err := m.storeFor(cfg).GetProvision(ctx, vmName)
	if err == nil {
		return m.noteStart(ctx, cfg, record, disk)
	}
	if logger, ok := m.GetLogger(); ok && !errors.Is(err, ErrProvisionNotFound) {
		logger.Warn("hyperv: provisioning record of a VM without a source block could not be read",
			"vm_name", logging.SanitizeLogValue(vmName),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return nil
}

// finishStorageMove brings the provisioning record up to date with a storage move
// that has completed, and then clears the move record.
func (m *hypervModule) finishStorageMove(ctx context.Context, vmName string, desired, current *VMConfig, move *MoveRecord) error {
	if err := m.followStorageMove(ctx, vmName, desired, current, move); err != nil {
		return err
	}
	if err := m.moveStore().DeleteMove(ctx, vmName); err != nil && !errors.Is(err, ErrMoveNotFound) {
		return fmt.Errorf("hyperv: clear completed move record for VM %q: %w", vmName, err)
	}
	return nil
}

// followPendingStorageMove applies followStorageMove for a move that no converge
// cycle has seen complete yet.
func (m *hypervModule) followPendingStorageMove(ctx context.Context, vmName string, desired, current *VMConfig) error {
	move, err := m.moveStore().GetMove(ctx, vmName)
	if errors.Is(err, ErrMoveNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("hyperv: read move record for VM %q: %w", vmName, err)
	}
	return m.followStorageMove(ctx, vmName, desired, current, move)
}

// followStorageMove keeps the record correct after a storage move: when the VM is
// seen at the destination of move, the record names its files there. A claim on the
// disk ends: the record could not follow what the VM did meanwhile. An ha_role
// VM on a CSV keeps its record beside the disk, so the record itself moves too. A
// record that names no disk, or another file name, is left as it is.
func (m *hypervModule) followStorageMove(ctx context.Context, vmName string, desired, current *VMConfig, move *MoveRecord) error {
	if !sameWindowsPath(vmHomeDir(current.VHDPath), move.DestDir) {
		return nil
	}
	from, to := *desired, *desired
	if move.SourceDisk != "" {
		from.VHDPath = move.SourceDisk
	}
	to.VHDPath = current.VHDPath

	oldStore, record, err := m.recordBeforeMove(ctx, vmName, &from, current)
	if errors.Is(err, ErrProvisionNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("hyperv: read the provisioning record of moved VM %q: %w", vmName, err)
	}
	if sameWindowsPath(record.Disk, current.VHDPath) ||
		!strings.EqualFold(windowsFileName(record.Disk), windowsFileName(current.VHDPath)) {
		return nil
	}
	if record.Made, err = m.movedClaims(ctx, m.unclaimed(record.Made, record.Disk), move); err != nil {
		return err
	}
	record.Disk = current.VHDPath
	return m.moveProvisionRecord(ctx, oldStore, m.storeFor(&to), record)
}

// recordBeforeMove returns the record of a VM whose disk was moved away from the one
// that from names, and the store that has it. That is the host-local store when
// ha_role was added during the move and the VM has no cluster role yet.
func (m *hypervModule) recordBeforeMove(ctx context.Context, vmName string, from, current *VMConfig) (ProvisionStore, *ProvisionRecord, error) {
	store := m.storeFor(from)
	record, err := store.GetProvision(ctx, vmName)
	if !errors.Is(err, ErrProvisionNotFound) || from.HARole == nil || current.HARole != nil {
		return store, record, err
	}
	store = m.storeFor(nil)
	if record, err = store.GetProvision(ctx, vmName); err != nil {
		return store, nil, err
	}
	free, err := m.hasNoClusterRole(ctx, vmName, from)
	if err == nil && !free {
		err = ErrProvisionNotFound
	}
	return store, record, err
}

// movedClaims returns claims with the new path of each file that the move took to
// its destination: a storage move takes every attached disk along. A file is the
// moved one when the claimed file is gone from its old path, and the file at the
// destination has kept its creation time or was created while a move can run.
func (m *hypervModule) movedClaims(ctx context.Context, claims []DiskFile, move *MoveRecord) ([]DiskFile, error) {
	moved := slices.Clone(claims)
	for i := range moved {
		f := &moved[i]
		path := strings.TrimRight(move.DestDir, `\/`) + `\` + windowsFileName(f.Path)
		if sameWindowsPath(path, f.Path) {
			continue
		}
		before, err := m.statDiskFile(ctx, f.Path)
		if err != nil {
			return nil, err
		}
		after, err := m.statDiskFile(ctx, path)
		if err != nil {
			return nil, err
		}
		if !before.exists && after.exists && (f.fits(after) || createdByMove(after, move)) {
			f.Path, f.Stamp = path, after.created
		}
	}
	return moved, nil
}

// createdByMove reports whether the file was created while move can have run.
// StartedAt is written just after the move was started.
func createdByMove(s diskFileState, move *MoveRecord) bool {
	created, _, err := s.times()
	return err == nil && created.After(move.StartedAt.Add(-time.Minute)) && created.Before(move.StartedAt.Add(moveStallTimeout))
}

// followHARole takes the record of a VM on this host from the host-local store to the
// CSV, beside the disk, when ha_role was added to the declaration: the module looks
// for it there from then on. It does so only until the VM has its cluster role. A
// host-local record that is found later can be older than what the VM did since. When
// there is a record to take and the cluster does not tell about the role, that is an
// error: the role must not be registered with the record left behind.
//
// A record that names another disk than the one the VM has is left where it is, for
// followStorageMove. When another node has written the one on the CSV and it does not
// name the VM's disk, both stay as they are. After ha_role was removed the record
// stays on the CSV: another node can need it, and this host cannot always tell whether
// the VM is still its own.
func (m *hypervModule) followHARole(ctx context.Context, vmName string, desired, current *VMConfig) error {
	at := *desired
	at.VHDPath = current.VHDPath
	if current.HARole != nil || !m.usesCSVStore(&at) {
		return nil
	}
	from := m.storeFor(nil)
	record, err := from.GetProvision(ctx, vmName)
	if errors.Is(err, ErrProvisionNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("hyperv: read the host-local provisioning record of VM %q: %w", vmName, err)
	}
	if record.Disk != "" && !sameWindowsPath(record.Disk, current.VHDPath) {
		return nil
	}
	if free, err := m.hasNoClusterRole(ctx, vmName, desired); err != nil || !free {
		return err
	}
	return m.takeRecordToCSV(ctx, from, m.storeFor(&at), record, current.VHDPath)
}

// hasNoClusterRole asks the cluster that desired names whether the VM is none of its
// roles. VMConfig.HARole of an observed VM is no proof of that: it is also nil when
// the read failed. The host command hides a failure of Get-ClusterGroup as an empty
// list, so the answer counts only when the cluster names the owner of its core group
// as well.
func (m *hypervModule) hasNoClusterRole(ctx context.Context, vmName string, desired *VMConfig) (bool, error) {
	_, owners, err := m.clusterOwnershipHelper(ctx, desired.HARole.ClusterName)
	if err != nil {
		return false, fmt.Errorf("hyperv: look for the cluster role of VM %q: %w", vmName, err)
	}
	if owners == nil {
		return false, fmt.Errorf("hyperv: look for the cluster role of VM %q: cluster %q names no owner of its core group", vmName, desired.HARole.ClusterName)
	}
	_, isRole := owners[vmName]
	return !isRole, nil
}

// takeRecordToCSV moves the host-local record of a VM whose disk is at disk, unless
// the record that is on the CSV already has to stay (see followHARole).
func (m *hypervModule) takeRecordToCSV(ctx context.Context, from, to ProvisionStore, record *ProvisionRecord, disk string) error {
	there, err := to.GetProvision(ctx, record.VMName)
	switch {
	case errors.Is(err, ErrProvisionNotFound):
	case err != nil:
		return fmt.Errorf("hyperv: read the provisioning record of VM %q: %w", record.VMName, err)
	case sameWindowsPath(there.Disk, disk):
		return dropProvisionRecord(ctx, from, record.VMName)
	case record.Disk == "" || there.Node != m.nodeHostname:
		return nil
	}
	return m.moveProvisionRecord(ctx, from, to, record)
}

// moveProvisionRecord stores record in to and removes it from from, unless both
// are the same place.
func (m *hypervModule) moveProvisionRecord(ctx context.Context, from, to ProvisionStore, record *ProvisionRecord) error {
	if err := to.SetProvision(ctx, record); err != nil {
		return fmt.Errorf("hyperv: move the provisioning record of VM %q: %w", record.VMName, err)
	}
	if sameProvisionStore(from, to) {
		return nil
	}
	return dropProvisionRecord(ctx, from, record.VMName)
}

// dropProvisionRecord removes the record of a VM from a store that is no longer the
// place for it.
func dropProvisionRecord(ctx context.Context, from ProvisionStore, vmName string) error {
	if err := from.DeleteProvision(ctx, vmName); err != nil && !errors.Is(err, ErrProvisionNotFound) {
		return fmt.Errorf("hyperv: remove the provisioning record at the old location of VM %q: %w", vmName, err)
	}
	return nil
}

// sameProvisionStore reports whether a and b keep their records in one place.
// storeFor makes a new csvProvisionStore on each call, so those are compared by
// their directory.
func sameProvisionStore(a, b ProvisionStore) bool {
	csvA, okA := a.(*csvProvisionStore)
	csvB, okB := b.(*csvProvisionStore)
	if okA && okB {
		return sameWindowsPath(csvA.homeDir, csvB.homeDir)
	}
	return a == b
}
