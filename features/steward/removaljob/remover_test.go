// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob_test

import (
	"github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/features/steward/removaljob"
)

// The command handler runs steward.remove through a Starter.
var _ commands.Remover = (*removaljob.Starter)(nil)
