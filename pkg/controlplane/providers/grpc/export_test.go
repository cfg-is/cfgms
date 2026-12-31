// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"google.golang.org/grpc"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
)

// controlClientStream is the client side of a ControlChannel stream.
type controlClientStream = grpc.BidiStreamingClient[transportpb.ControlMessage, transportpb.ControlMessage]

// GetState exposes the private getState method for test-only connection state inspection.
var GetState = (*Provider).getState

// SetAddrUnderSendMu atomically updates the provider's dial address under sendMu,
// preserving the invariant that the reconnect loop reads addr under sendMu.
var SetAddrUnderSendMu = func(p *Provider, addr string) {
	p.sendMu.Lock()
	p.addr = addr
	p.sendMu.Unlock()
}

// WrapControlStreamUnderSendMu replaces the current client stream with wrap(stream)
// under sendMu. The stream's send slot stays in place.
var WrapControlStreamUnderSendMu = func(p *Provider, wrap func(controlClientStream) controlClientStream) {
	p.sendMu.Lock()
	p.controlStream = wrap(p.controlStream)
	p.sendMu.Unlock()
}
