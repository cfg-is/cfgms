// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

/** Shown before every decommission, for one device and for a selection. */
export const DECOMMISSION_KEEPS_SOFTWARE =
  'Decommission does not remove software: on a device that still runs, the agent stays installed, can go on applying its last configuration until it restarts, and is out of reach. To remove the agent, run "cfgms-steward uninstall --purge --all" on the device first (on Windows from a copy outside the install folder).'
