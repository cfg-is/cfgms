// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import "github.com/cfgis/cfgms/features/steward/client"

// factSends is the history of sends behind the send limit for device facts. A
// connection that replaces another one, and the report-only link of a locked host,
// go on with it.
var factSends client.FactSendHistory

// newTransportClient makes every transport client of this process, so that all of
// them count their sends together.
func newTransportClient(cfg *client.TransportConfig) (*client.TransportClient, error) {
	cfg.FactSends = &factSends
	return client.NewTransportClient(cfg)
}
