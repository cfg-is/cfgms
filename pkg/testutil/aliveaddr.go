// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package testutil

import (
	"io"
	"net"
	"strings"
	"time"
)

// ModuleProcessRuns reports whether the process that gave alive runs. alive is the value
// alive_addr of the test module yaml_module (features/steward/execution/testdata): a
// loopback address, a slash and a text that only that process sends to a connection. The
// text is needed because the system can give the port of an ended process to another one.
func ModuleProcessRuns(alive string) bool {
	addr, id, _ := strings.Cut(alive, "/")
	conn, err := net.DialTimeout("tcp", addr, 30*time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return false
	}
	answer, err := io.ReadAll(io.LimitReader(conn, int64(len(id))+1))
	return err == nil && id != "" && string(answer) == id
}
