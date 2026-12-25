// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution

import (
	"testing"

	"github.com/stretchr/testify/assert"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// A failure or an exhausted retry without an error text counts, and adds no empty line to the
// list of errors. The executor always gives a text today, so no configuration reaches this.
func TestAddModuleResult_NoErrorText(t *testing.T) {
	statuses := make(map[string]cpTypes.ModuleStatus)
	addModuleResult(statuses, ResourceResult{ResourceName: "r1", ModuleName: "m", Status: StatusRetryExhausted})
	addModuleResult(statuses, ResourceResult{ResourceName: "r2", ModuleName: "m", Status: StatusFailed})
	assert.Equal(t, "ERROR", statuses["m"].Status)
	assert.Equal(t, 1, statuses["m"].Details["error_count"])
	assert.Equal(t, 1, statuses["m"].Details["retry_exhausted_count"])
	assert.NotContains(t, statuses["m"].Details, "errors")
	assert.NotContains(t, statuses["m"].Details, "retry_exhausted_errors")
}
