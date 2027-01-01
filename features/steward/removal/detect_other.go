// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package removal

// controllerServiceRegistered has nothing to ask outside Windows: the service
// definition is a file (controllerSigns).
func controllerServiceRegistered() (bool, error) { return false, nil }

// windowsFolders returns values that nothing uses outside Windows.
func windowsFolders() (programData, systemRoot string) { return `C:\ProgramData`, `C:\Windows` }

// DeleteAtRestart is nil: only Windows keeps a running program's file locked.
func DeleteAtRestart() func(path string) error { return nil }
