// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"sync"

	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/logging"
)

const retiredConfigKeyMessage = "a setting in the local configuration is retired and ignored; the line can be deleted"

// retiredConfigKeyReport limits the report to one for each process start.
var retiredConfigKeyReport struct {
	sync.Mutex
	sent bool
}

// reportRetiredConfigKeys tells the controller and the local log which retired
// keys the loaded file has. It does nothing once a link has accepted the report;
// until then each new client tries again.
func reportRetiredConfigKeys(tc *client.TransportClient, logger logging.Logger) {
	retiredConfigKeyReport.Lock()
	defer retiredConfigKeyReport.Unlock()
	if tc == nil || retiredConfigKeyReport.sent {
		return
	}
	for _, dropped := range stewardconfig.DroppedRetiredKeys() {
		key := logging.SanitizeLogValue(dropped.Key)
		path := logging.SanitizeLogValue(dropped.File)
		if !tc.EnqueueLog(&transportpb.LogEntry{
			Level:     transportpb.Severity_SEVERITY_INFO,
			Message:   retiredConfigKeyMessage,
			Timestamp: timestamppb.Now(),
			Fields:    map[string]string{"source": "config", "key": key, "path": path},
		}) {
			return
		}
		logger.Info(retiredConfigKeyMessage, "operation", "retired_config_key", "key", key, "path", path)
		retiredConfigKeyReport.sent = true
	}
}
