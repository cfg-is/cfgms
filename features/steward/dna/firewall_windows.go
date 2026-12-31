//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"

	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

const (
	firewallNamespace = `root\StandardCimv2`
	firewallClass     = "MSFT_NetFirewallProfile"
	// wbemFlagReturnImmediately is the default of SWbemServices.InstancesOf.
	wbemFlagReturnImmediately = int32(0x10)
	// firewallReadTimeout bounds the wait for one reading.
	firewallReadTimeout = 10 * time.Second
	// maxFirewallRows bounds the instances read; Windows has three profiles.
	maxFirewallRows = 16
)

// windowsFirewall is shared by every collector of the process, so that a WMI
// provider that hangs holds one goroutine and not one per collection.
var windowsFirewall = &firewallReader{read: readFirewallRows, timeout: firewallReadTimeout}

// FirewallProfiles reads the state in force of the three firewall profiles.
func (w *WindowsNetworkCollector) FirewallProfiles(ctx context.Context) (pkgdna.FirewallProfiles, error) {
	return windowsFirewall.Read(ctx)
}

// CollectFirewall sets windows_firewall_domain_profile,
// windows_firewall_private_profile and windows_firewall_public_profile to
// "enabled" or "disabled" from FirewallProfiles.
func (w *WindowsNetworkCollector) CollectFirewall(ctx context.Context, attributes map[string]string) error {
	profiles, err := w.FirewallProfiles(ctx)
	setFirewallAttributes(profiles, attributes)
	return err
}

// readFirewallRows enumerates MSFT_NetFirewallProfile in the ActiveStore, which
// is the sum of all policy stores, group policy included. Without the
// PolicyStore context value WMI gives the local settings only.
func readFirewallRows() ([]firewallRow, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		// S_FALSE: already initialized on this thread; it still needs CoUninitialize.
		var oleErr *ole.OleError
		if !errors.As(err, &oleErr) || oleErr.Code() != 1 {
			return nil, fmt.Errorf("initialize COM: %w", err)
		}
	}
	defer ole.CoUninitialize()

	locator, err := newComObject("WbemScripting.SWbemLocator")
	if err != nil {
		return nil, err
	}
	defer locator.Release()
	services, err := comCall(locator, "ConnectServer", nil, firewallNamespace)
	if err != nil {
		return nil, err
	}
	defer services.Release()

	values, err := newComObject("WbemScripting.SWbemNamedValueSet")
	if err != nil {
		return nil, err
	}
	defer values.Release()
	added, err := oleutil.CallMethod(values, "Add", "PolicyStore", "ActiveStore")
	if err != nil {
		return nil, fmt.Errorf("select the ActiveStore: %w", err)
	}
	_ = added.Clear()

	instances, err := comCall(services, "InstancesOf", firewallClass, wbemFlagReturnImmediately, values)
	if err != nil {
		return nil, err
	}
	defer instances.Release()
	return firewallRows(instances)
}

func firewallRows(instances *ole.IDispatch) ([]firewallRow, error) {
	value, err := comProperty(instances, "Count")
	if err != nil {
		return nil, err
	}
	count, ok := value.(int32)
	if !ok || count < 0 || count > maxFirewallRows {
		return nil, fmt.Errorf("unexpected instance count %v (%T)", value, value)
	}
	rows := make([]firewallRow, 0, count)
	for i := range count {
		row, err := readFirewallRow(instances, i)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func readFirewallRow(instances *ole.IDispatch, index int32) (firewallRow, error) {
	var row firewallRow
	item, err := comCall(instances, "ItemIndex", index)
	if err != nil {
		return row, err
	}
	defer item.Release()
	for name, dst := range map[string]*any{"Name": &row.Name, "InstanceID": &row.InstanceID, "Enabled": &row.Enabled} {
		if *dst, err = comProperty(item, name); err != nil {
			return row, err
		}
	}
	return row, nil
}

func newComObject(progID string) (*ole.IDispatch, error) {
	unknown, err := oleutil.CreateObject(progID)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", progID, err)
	}
	defer unknown.Release()
	dispatch, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", progID, err)
	}
	return dispatch, nil
}

// comCall calls a method that returns an object. The caller releases it.
func comCall(object *ole.IDispatch, method string, params ...interface{}) (*ole.IDispatch, error) {
	result, err := oleutil.CallMethod(object, method, params...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if result.VT != ole.VT_DISPATCH || result.ToIDispatch() == nil {
		_ = result.Clear()
		return nil, fmt.Errorf("%s returned no object", method)
	}
	return result.ToIDispatch(), nil
}

// comProperty returns the value of a property as a Go value; null is nil.
func comProperty(object *ole.IDispatch, name string) (any, error) {
	result, err := oleutil.GetProperty(object, name)
	if err != nil {
		return nil, fmt.Errorf("property %s: %w", name, err)
	}
	value := result.Value()
	_ = result.Clear()
	return value, nil
}
