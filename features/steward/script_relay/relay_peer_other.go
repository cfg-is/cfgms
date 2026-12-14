// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !linux && !darwin && !windows

package scriptrelay

import (
	"errors"
	"net"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// errPeerCheckUnsupported: on a platform without a peer check every
// connection is refused.
var errPeerCheckUnsupported = errors.New("the relay peer check is not supported on this platform")

// processRoot records nothing on a platform without a peer check.
type processRoot struct{}

func newProcessRoot(script.StartedProcess, int) (*processRoot, error) {
	return nil, errPeerCheckUnsupported
}

func (p *processRoot) close() {}

func (p *processRoot) admits(net.Conn, uint64) error { return errPeerCheckUnsupported }

func peerClockNow() uint64 { return 0 }
