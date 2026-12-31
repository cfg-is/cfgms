// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"encoding/binary"
	"fmt"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// TestAsGuardRunning: Place waits for a guard that the OS may still run, which
// it knows by ErrGuardRunning.
func TestAsGuardRunning(t *testing.T) {
	assert.NoError(t, asGuardRunning(nil))
	assert.ErrorIs(t, asGuardRunning(detachedjob.ErrJobRunning), ErrGuardRunning)
	assert.ErrorIs(t, asGuardRunning(fmt.Errorf("print: %w", detachedjob.ErrJobRunning)), ErrGuardRunning)
	assert.Equal(t, assert.AnError, asGuardRunning(assert.AnError))
}

// TestGuardTaskXML_Golden: the guard's scheduled task definition, byte for
// byte (UTF-16 LE with a byte order mark, CRLF after the declaration and at
// the end).
func TestGuardTaskXML_Golden(t *testing.T) {
	const golden = `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>CFGMS launcher guard (ADR-013 Amendment 1)</Description>
    <SecurityDescriptor>D:(A;;FA;;;SY)(A;;FA;;;BA)</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Program Files\CFGMS\versions\1.2.3\cfgms-steward.exe</Command>
      <Arguments>launcher-guard</Arguments>
    </Exec>
  </Actions>
</Task>`
	doc := `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" + golden + "\r\n"
	want := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(doc)) {
		want = binary.LittleEndian.AppendUint16(want, u)
	}
	got, err := guardJob(`C:\Program Files\CFGMS\versions\1.2.3\cfgms-steward.exe`).TaskXML()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestGuardJob_TempPrefix: the guard's unit file and plist are written through
// temp files with this prefix; leftovers with it are removed, also those an
// earlier steward wrote.
func TestGuardJob_TempPrefix(t *testing.T) {
	assert.Equal(t, ".cfgms-launcher-guard-", guardJob("").TempPrefix)
}
