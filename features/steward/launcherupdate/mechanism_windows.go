// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import "context"

// The windows mechanism is not built yet. Preflight returns ErrUnsupported, so
// a steward refuses to place a launcher before it writes anything, and the
// running launcher stays untouched.

type unsupportedService struct{}

func (unsupportedService) Restart(context.Context) error { return ErrUnsupported }

type unsupportedSpawner struct{}

func (unsupportedSpawner) Spawn(context.Context, string) error { return ErrUnsupported }

func (unsupportedSpawner) Preflight(string) error { return ErrUnsupported }

// NewServiceController returns the steward service controller for windows.
func NewServiceController() ServiceController { return unsupportedService{} }

// NewGuardSpawner returns the guard spawner for windows.
func NewGuardSpawner() GuardSpawner { return unsupportedSpawner{} }
