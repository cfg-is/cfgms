// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"fmt"
	"io"
	"testing"
	"time"

	winio "github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/require"
)

// requireRefusedPipe dials the relay pipe from the test process with go-winio,
// writes a request and asserts the relay closed the connection without an
// answer.
func requireRefusedPipe(t *testing.T, pipe string) {
	t.Helper()
	timeout := 5 * time.Second
	conn, err := winio.DialPipe(pipe, &timeout)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "GET /api/v1/from-test HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	reply, _ := io.ReadAll(conn)
	require.Empty(t, reply, "a process outside the run's job gets no answer")
}
