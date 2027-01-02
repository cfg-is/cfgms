// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package testutil

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestModuleProcessRuns(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("second"))
			_ = conn.Close()
		}
	}()
	addr := lis.Addr().String()
	assert.True(t, ModuleProcessRuns(addr+"/second"))
	assert.False(t, ModuleProcessRuns(addr+"/first"), "another process has the port now")
	assert.False(t, ModuleProcessRuns(addr+"/sec"))
	assert.False(t, ModuleProcessRuns(addr))

	require.NoError(t, lis.Close())
	assert.False(t, ModuleProcessRuns(addr+"/second"))
}
