// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package fleet

import (
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The repeat intervals of OnReport, for the external tests.
const (
	ReleaseRepeatInterval        = releaseRepeatInterval
	RefusalReleaseRepeatInterval = refusalReleaseRepeatInterval
)

// NewLockdownWithClock is NewLockdown with the clock that paces OnReport.
func NewLockdownWithClock(store business.StewardStore, clock cache.Clock) *Lockdown {
	l := NewLockdown(store, logging.NewNoopLogger())
	l.released = newReleasedCache(clock)
	return l
}
