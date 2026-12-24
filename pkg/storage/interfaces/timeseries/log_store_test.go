// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package timeseries

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogLimitsFromConfig(t *testing.T) {
	valid := LogLimits{MaxEntries: 1, MaxBytes: 1, MaxAge: 1}
	for name, config := range map[string]map[string]interface{}{"nil": nil, "no limits": {"path": "x"}} {
		t.Run(name, func(t *testing.T) {
			limits, err := LogLimitsFromConfig(config)
			require.NoError(t, err)
			assert.Equal(t, DefaultLogLimits(), limits)
		})
	}
	limits, err := LogLimitsFromConfig(map[string]interface{}{LogLimitsConfigKey: valid})
	require.NoError(t, err)
	assert.Equal(t, valid, limits)

	for name, value := range map[string]any{
		"nil value":        nil,
		"another type":     map[string]int{"max_entries": 1},
		"zero limits":      LogLimits{},
		"no entries":       LogLimits{MaxBytes: 1, MaxAge: 1},
		"negative bytes":   LogLimits{MaxEntries: 1, MaxBytes: -1, MaxAge: 1},
		"negative max age": LogLimits{MaxEntries: 1, MaxBytes: 1, MaxAge: -time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LogLimitsFromConfig(map[string]interface{}{LogLimitsConfigKey: value})
			assert.Error(t, err)
		})
	}
}

func TestStorableLogText(t *testing.T) {
	assert.Equal(t, "plain\n日本語", StorableLogText("plain\n日本語"))
	assert.Equal(t, "\uFFFDa\uFFFD", StorableLogText("\x00a\xc3\x28"[:3]))
}
