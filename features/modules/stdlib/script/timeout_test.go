// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestEffectiveScriptTimeout(t *testing.T) {
	assert.Equal(t, DefaultScriptTimeout, EffectiveScriptTimeout(0))
	assert.Equal(t, DefaultScriptTimeout, EffectiveScriptTimeout(-time.Second))
	assert.Equal(t, 90*time.Second, EffectiveScriptTimeout(90*time.Second))
	assert.Equal(t, MaxScriptTimeout, EffectiveScriptTimeout(2*time.Hour))
	assert.Equal(t, 60*time.Minute, MaxScriptTimeout)
}
