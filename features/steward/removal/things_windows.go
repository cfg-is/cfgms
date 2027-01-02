// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package removal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	eventSourcesKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\`
	taskFolderName  = "CFGMS"
	// productCodeChars is a product code GUID with its terminator.
	productCodeChars = 39
)

var (
	msiDLL                     = windows.NewLazySystemDLL("msi.dll")
	procMsiEnumRelatedProducts = msiDLL.NewProc("MsiEnumRelatedProductsW")
	procMsiGetProductInfo      = msiDLL.NewProc("MsiGetProductInfoW")
)

// SystemThings returns how the things of f are checked and removed on this host.
func SystemThings(f Footprint) map[ThingID]Thing {
	return map[ThingID]Thing{
		ThingDeviceKeys:     deviceKeysThing(f.IdentityDirs),
		ThingEventLogSource: eventSourceThing(eventSource),
		ThingTaskFolder:     taskFolderThing(taskFolderName),
		ThingMSI:            msiThing(msiUpgradeCode),
	}
}

func eventSourceThing(source string) Thing {
	path := eventSourcesKey + source
	return Thing{
		Present: func() (bool, error) {
			key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
			if errors.Is(err, registry.ErrNotExist) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			return true, key.Close()
		},
		Remove: func() error { return registry.DeleteKey(registry.LOCAL_MACHINE, path) },
	}
}

// relatedProducts lists the product codes installed per machine under
// upgradeCode. A product a user installed for themselves is not the steward's
// installer, and any user can register one under the same upgrade code.
func relatedProducts(upgradeCode string) ([]string, error) {
	code, err := windows.UTF16PtrFromString(upgradeCode)
	if err != nil {
		return nil, err
	}
	var products []string
	for i := 0; ; i++ {
		var buf [productCodeChars]uint16
		status, _, _ := procMsiEnumRelatedProducts.Call(uintptr(unsafe.Pointer(code)), 0,
			uintptr(i), uintptr(unsafe.Pointer(&buf[0]))) // #nosec G103 -- Win32 out parameter
		switch windows.Errno(status) {
		case windows.ERROR_SUCCESS:
			product := windows.UTF16ToString(buf[:])
			perMachine, err := installedPerMachine(product)
			if err != nil {
				return nil, err
			}
			if perMachine {
				products = append(products, product)
			}
		case windows.ERROR_NO_MORE_ITEMS:
			return products, nil
		default:
			return nil, fmt.Errorf("MsiEnumRelatedProducts: %w", windows.Errno(status))
		}
	}
}

func installedPerMachine(product string) (bool, error) {
	code, err := windows.UTF16PtrFromString(product)
	if err != nil {
		return false, err
	}
	property, err := windows.UTF16PtrFromString("AssignmentType")
	if err != nil {
		return false, err
	}
	var value [8]uint16
	size := uint32(len(value))
	status, _, _ := procMsiGetProductInfo.Call(uintptr(unsafe.Pointer(code)), uintptr(unsafe.Pointer(property)),
		uintptr(unsafe.Pointer(&value[0])), uintptr(unsafe.Pointer(&size))) // #nosec G103 -- Win32 in and out parameters
	switch windows.Errno(status) {
	case windows.ERROR_SUCCESS:
		return windows.UTF16ToString(value[:]) == "1", nil
	case windows.ERROR_UNKNOWN_PRODUCT, windows.ERROR_UNKNOWN_PROPERTY:
		return false, nil
	default:
		return false, fmt.Errorf("MsiGetProductInfo: %w", windows.Errno(status))
	}
}

func msiThing(upgradeCode string) Thing {
	return Thing{
		Present: func() (bool, error) {
			products, err := relatedProducts(upgradeCode)
			return len(products) > 0, err
		},
		Remove: func() error {
			products, err := relatedProducts(upgradeCode)
			if err != nil {
				return err
			}
			var errs []error
			for _, product := range products {
				errs = append(errs, uninstallProduct(product))
			}
			return errors.Join(errs...)
		},
	}
}

func uninstallProduct(product string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	err = runTool(filepath.Join(system, "msiexec.exe"), "/x", product, "/qn", "/norestart")
	if err != nil && !msiExitOK(exitCode(err)) {
		return err
	}
	return nil
}

// taskFolderThing is the Task Scheduler folder \name, present only while it is
// empty: a folder that holds tasks is not left over.
func taskFolderThing(name string) Thing {
	return Thing{
		Present: func() (bool, error) {
			system, err := windows.GetSystemDirectory()
			if err != nil {
				return false, err
			}
			entries, err := os.ReadDir(filepath.Join(system, "Tasks", strings.TrimPrefix(name, `\`)))
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return err == nil && len(entries) == 0, err
		},
		Remove: func() error { return deleteTaskFolder(name) },
	}
}

// deleteTaskFolder deletes the folder through the Schedule.Service COM object,
// which refuses a folder that is not empty.
func deleteTaskFolder(name string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oleErr *ole.OleError
		// S_FALSE: already initialized on this thread; it still needs CoUninitialize.
		if !errors.As(err, &oleErr) || oleErr.Code() != 1 {
			return fmt.Errorf("initialize COM: %w", err)
		}
	}
	defer ole.CoUninitialize()

	unknown, err := oleutil.CreateObject("Schedule.Service")
	if err != nil {
		return fmt.Errorf("create Schedule.Service: %w", err)
	}
	defer unknown.Release()
	service, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return fmt.Errorf("query Schedule.Service: %w", err)
	}
	defer service.Release()
	return deleteRootFolder(service, name)
}

func deleteRootFolder(service *ole.IDispatch, name string) error {
	if _, err := oleutil.CallMethod(service, "Connect"); err != nil {
		return fmt.Errorf("connect to Task Scheduler: %w", err)
	}
	result, err := oleutil.CallMethod(service, "GetFolder", `\`)
	if err != nil {
		return fmt.Errorf("open the task folder root: %w", err)
	}
	root := result.ToIDispatch()
	defer root.Release()
	if _, err := oleutil.CallMethod(root, "DeleteFolder", name, 0); err != nil {
		return fmt.Errorf("delete the task folder %s: %w", name, err)
	}
	return nil
}
