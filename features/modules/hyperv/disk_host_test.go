// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// diskHost is the PowerShell boundary of a Hyper-V host that keeps state: the
// files at the disk paths and the VMs that are attached to them. The verbs that
// make, remove or move a file, and the ones that make, start, rename or remove a
// VM, do to this state what their functions in the preamble do to the host, so a
// test can ask what is left of a file after a Set. The answer ISO is not modelled.
type diskHost struct {
	mu    sync.Mutex
	clock int                  // the last file time given out, in 100 ns ticks since the year 1
	files map[string]*hostFile // key: lower-case path
	vms   map[string]*hostVM
	calls []string
	// fail holds an error for a verb; the verb fails with it after it has made
	// its file. failEarly is the same before the verb does anything.
	fail, failEarly map[string]error
	// reuseTimes gives a new file the creation time of the one that was removed from
	// its path, as Windows does for some seconds. freed holds these times.
	reuseTimes bool
	freed      map[string]int
	// offline is the start of the paths on a volume that is not there.
	offline string
	// roles holds the owner node of each VM that is a role of the host's cluster. A
	// role that is added gets hostNode.
	roles map[string]string
	// clusterDown makes the cluster cmdlets answer as they do for a cluster that is not
	// there: the preamble asks with SilentlyContinue, so there is no error.
	clusterDown bool
	// answer replaces the output of a verb.
	answer map[string]string
	// before runs at the start of a verb, before it looks at anything.
	before map[string]func()
}

type hostFile struct {
	content          string
	locked           bool // the file cannot be removed
	created, written int
	parent           string // the disk that this one is a child of
}

type hostVM struct {
	disks, dvds []string
	state       string
}

// hostNode is the name of the diskHost in its cluster.
const hostNode = "node-a"

func newDiskHost() *diskHost {
	return &diskHost{
		files: map[string]*hostFile{}, vms: map[string]*hostVM{}, freed: map[string]int{},
		roles: map[string]string{}, fail: map[string]error{}, failEarly: map[string]error{}, before: map[string]func(){},
	}
}

// now returns the time as a file time that no other file has.
func (h *diskHost) now() int {
	const unixEpochTicks = 621355968000000000
	h.clock = max(h.clock+1, unixEpochTicks+int(time.Now().UnixNano()/100))
	return h.clock
}

// put writes a new file.
func (h *diskHost) put(path, content string) {
	now, created := h.now(), 0
	if created = h.freed[strings.ToLower(path)]; created == 0 || !h.reuseTimes {
		created = now
	}
	h.files[strings.ToLower(path)] = &hostFile{content: content, created: created, written: now}
}

// content returns what is at path, or "" when there is no file.
func (h *diskHost) content(path string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if f := h.files[strings.ToLower(path)]; f != nil {
		return f.content
	}
	return ""
}

func (h *diskHost) removeFile(path string) {
	if f := h.files[strings.ToLower(path)]; f != nil {
		h.freed[strings.ToLower(path)] = f.created
	}
	delete(h.files, strings.ToLower(path))
}

func (h *diskHost) count(verb string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.calls {
		if c == verb {
			n++
		}
	}
	return n
}

// requireFree is Cfgms-RequireFreePath.
func (h *diskHost) requireFree(path string) error {
	if h.files[strings.ToLower(path)] != nil {
		return errors.New(diskFileInWay)
	}
	return nil
}

// ExecutePS runs a verb. A call whose context is already over is not made, except
// Remove-VM. In the product no verb of the persistent PowerShell host looks at the
// context; for the other ones a test gets the error sooner here.
func (h *diskHost) ExecutePS(ctx context.Context, verb string, args map[string]string) (string, error) {
	if err := ctx.Err(); err != nil && verb != psRemoveVM {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, verb)
	if f := h.before[verb]; f != nil {
		f()
	}
	if err := h.failEarly[verb]; err != nil {
		return "", err
	}
	if out, ok := h.answer[verb]; ok {
		return out, nil
	}
	out, err := h.run(verb, args)
	if err == nil {
		err = h.fail[verb]
	}
	return out, err
}

func (h *diskHost) run(verb string, args map[string]string) (string, error) {
	switch verb {
	case psGetVM:
		return h.describeVM(args["Name"])
	case psStatDiskFile:
		if h.offline != "" && strings.HasPrefix(args["Path"], h.offline) {
			return "", errors.New("the volume is not available")
		}
		f := h.files[strings.ToLower(args["Path"])]
		if f == nil {
			return `{"exists":false}`, nil
		}
		checkpoint := h.files[strings.ToLower(checkpointOf(args["Path"]))]
		return fmt.Sprintf(`{"exists":true,"created":"%d","content":"%d/%d","checkpoint":%t}`,
			f.created, f.written, len(f.content), checkpoint != nil && checkpoint.written >= f.created), nil
	case psFindDiskUser:
		return h.findDiskUser(args["Path"], args["Created"])
	case psRemoveDiskFile:
		return "", h.removeDiskFile(args["Path"], args["Created"])
	case psPrepRawImage:
		if err := h.requireFree(args["TempPath"]); err != nil {
			return "", err
		}
		h.put(args["TempPath"], "raw image")
	case psPrepCloudBootDisk:
		if err := h.requireFree(args["VhdPath"]); err != nil {
			return "", err
		}
		h.put(args["VhdPath"], "cloud image")
	case psCreateVM:
		if err := h.requireFree(args["VHDPath"]); err != nil {
			return "", err
		}
		h.put(args["VHDPath"], "empty disk")
		if h.fail[psCreateVM] == nil {
			h.vms[args["Name"]] = &hostVM{disks: []string{args["VHDPath"]}, state: "Off"}
		}
	case psCreateVMFromDisk:
		if h.fail[psCreateVMFromDisk] == nil {
			h.files[strings.ToLower(args["VHDPath"])].written = h.now() // New-VM opens the disk
			h.vms[args["Name"]] = &hostVM{disks: []string{args["VHDPath"]}, state: "Off"}
		}
	case psNewSeedVHD:
		if err := h.requireFree(args["Path"]); err != nil {
			return "", err
		}
		h.put(args["Path"], "seed")
	case psMountSeedVHD:
		h.files[strings.ToLower(args["Path"])].written = h.now()
	case psDeleteSeedMedia: // does not report a file that it could not remove
		if f := h.files[strings.ToLower(args["Path"])]; f != nil && !f.locked {
			h.removeFile(args["Path"])
		}
	case psAttachSeedDisk:
		vm := h.vms[args["Name"]]
		for name, other := range h.vms {
			if other != vm && slices.Contains(other.disks, args["SeedPath"]) {
				return "", fmt.Errorf("the disk is already connected to the virtual machine %q", name)
			}
		}
		vm.disks = append(slices.DeleteFunc(vm.disks, func(d string) bool { return d == args["SeedPath"] }), args["SeedPath"])
	case psAttachDVD:
		vm := h.vms[args["Name"]]
		vm.dvds = append(slices.DeleteFunc(vm.dvds, func(d string) bool { return d == args["ISOPath"] }), args["ISOPath"])
	case psStartVM:
		if h.fail[psStartVM] == nil {
			h.startVM(args["Name"])
		}
	case psRemoveVM:
		delete(h.vms, args["Name"])
	case psRenameVM:
		h.vms[args["NewName"]] = h.vms[args["OldName"]]
		delete(h.vms, args["OldName"])
	case psVMStorageMovePreflight:
		return `{"required_bytes":1,"free_bytes":-1}`, nil
	case psGetVMMoveError:
		return `{"error":""}`, nil
	case psMoveVMStorage:
		h.moveVM(args["Name"], args["Home"])
	case psGetClusterOwnerNode:
		if h.clusterDown {
			return `{"owner":""}`, nil
		}
		return `{"owner":"` + hostNode + `"}`, nil
	case psGetClusterResourceOwner:
		if h.clusterDown {
			return `{"owners":{}}`, nil
		}
		out, err := json.Marshal(map[string]any{"owners": h.roles})
		return string(out), err
	case psAddClusterVMRole:
		h.roles[args["VMName"]] = hostNode
	case psRemoveClusterResource:
		delete(h.roles, args["Name"])
	}
	return "", nil
}

// checkpointOf returns the path of the checkpoint disk that the host makes for disk.
func checkpointOf(disk string) string {
	base, _ := splitWindowsExt(disk)
	return base + "_6F9619FF-8B86-D011-B42D-00C04FC964FF.avhdx"
}

func (h *diskHost) describeVM(name string) (string, error) {
	vm := h.vms[name]
	if vm == nil {
		return `{"found":false}`, nil
	}
	disk := ""
	if len(vm.disks) > 0 {
		disk = vm.disks[0]
	}
	out, err := json.Marshal(map[string]any{
		"found": true, "Name": name, "MemoryStartupBytes": int64(4096) << 20, "ProcessorCount": 2, "Generation": 2,
		"Path": disk, "SwitchName": "HVSwitch_1G", "SwitchNames": []string{"HVSwitch_1G"}, "State": vm.state,
	})
	return string(out), err
}

func (h *diskHost) removeDiskFile(path, created string) error {
	f := h.files[strings.ToLower(path)]
	switch {
	case f == nil:
		return nil
	case fmt.Sprint(f.created) != created:
		return errors.New(diskFileInWay)
	case f.locked:
		return errors.New("the file is in use")
	}
	h.removeFile(path)
	return nil
}

// findDiskUser does not model a disk file that cannot be read.
func (h *diskHost) findDiskUser(path, created string) (string, error) {
	if f := h.files[strings.ToLower(path)]; f == nil || fmt.Sprint(f.created) != created {
		return "", fmt.Errorf("asked for a file that is not at %q", path)
	}
	for name, vm := range h.vms {
		for _, disk := range vm.disks {
			for disk != "" && !strings.EqualFold(disk, path) {
				f := h.files[strings.ToLower(disk)]
				if f == nil {
					break
				}
				disk = f.parent
			}
			if strings.EqualFold(disk, path) {
				return fmt.Sprintf(`{"vm":%q}`, name), nil
			}
		}
	}
	return `{"vm":""}`, nil
}

// startVM lets the guest write to its first disk.
func (h *diskHost) startVM(name string) {
	vm := h.vms[name]
	vm.state = "Running"
	if f := h.files[strings.ToLower(vm.disks[0])]; f != nil {
		f.content, f.written = "guest data", h.now()
	}
}

func (h *diskHost) moveVM(name, home string) {
	for i, disk := range h.vms[name].disks {
		dest := home + `\` + windowsFileName(disk)
		if f := h.files[strings.ToLower(disk)]; f != nil {
			h.removeFile(disk)
			h.put(dest, f.content)
		}
		h.vms[name].disks[i] = dest
	}
}

// diskCase is one kind of source that a VM is created from.
type diskCase struct {
	name   string
	source map[string]interface{}
	create string // the verb that makes the VM's disk
	isSeed bool   // the create makes a seed disk
}

func diskCases() []diskCase {
	return []diskCase{
		{"cloud image", map[string]interface{}{"image": `C:\images\debian.raw`, "os_family": "linux"}, psPrepCloudBootDisk, true},
		{"linux iso", map[string]interface{}{"iso": `C:\iso\debian.iso`, "os_family": "linux"}, psCreateVM, true},
		{"windows iso", map[string]interface{}{"iso": `C:\iso\server.iso`, "os_family": "windows"}, psCreateVM, false},
	}
}

const (
	diskVM   = "web-01"
	diskPath = `C:\VMs\web-01.vhdx`
	diskTemp = `C:\VMs\web-01.fixed.vhd`
	diskSeed = `C:\VMs\cfgms-seed-web-01.vhdx`
)

// config is the declaration of diskVM with this source; changes overrides or
// adds keys.
func (c diskCase) config(changes map[string]interface{}) rawConfigState {
	source := map[string]interface{}{"on_existing": "never"}
	for k, v := range c.source {
		source[k] = v
	}
	cfg := map[string]interface{}{
		"name": diskVM, "memory_mb": 4096, "cpu_count": 2, "vhd_path": diskPath, "generation": 2,
		"state": "running", "switch_name": "HVSwitch_1G", "source": source,
	}
	for k, v := range changes {
		if k == "on_existing" {
			source[k] = v
			continue
		}
		cfg[k] = v
	}
	return rawConfigState{m: cfg}
}

func diskModule(t *testing.T, host *diskHost) *hypervModule {
	t.Helper()
	m := provisionModuleWithTransport(t, host)
	setEnrollAssets(t, m)
	return m
}

func setDiskVM(m *hypervModule, cfg rawConfigState) error {
	return m.Set(context.Background(), "vm:"+diskVM, cfg)
}

// requireRefused asserts that err is the refusal for path and tells the operator
// what to do.
func requireRefused(t *testing.T, err error, path string) {
	t.Helper()
	require.ErrorIs(t, err, ErrDiskFileExists)
	assert.Contains(t, err.Error(), fmt.Sprintf("%q", path))
	assert.Contains(t, err.Error(), "move or remove the file by hand")
	if path != diskSeed {
		assert.Contains(t, err.Error(), "use another vhd_path, or ")
	}
}

// requireNothingMade asserts that no verb that changes the host has run since
// the host's call list was cleared.
func requireNothingMade(t *testing.T, h *diskHost) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, verb := range h.calls {
		switch verb {
		case psGetVM, psStatDiskFile, psFindDiskUser, psGetClusterResourceOwner, psGetClusterOwnerNode:
		default:
			t.Errorf("a refused create ran %s", verb)
		}
	}
}

func (h *diskHost) forgetCalls() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = nil
}

// claims reports whether the record has a claim on path.
func claims(rec *ProvisionRecord, path string) bool {
	return slices.ContainsFunc(rec.Made, func(f DiskFile) bool { return sameWindowsPath(f.Path, path) })
}

func diskRecord(t *testing.T, m *hypervModule, name string) *ProvisionRecord {
	t.Helper()
	rec, err := m.provisionStore.GetProvision(context.Background(), name)
	require.NoError(t, err)
	return rec
}
