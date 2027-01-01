// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ErrConnectionReportTooSoon is returned for a connection failure report that follows the
// stored one by less than ConnectionReportMinInterval.
var ErrConnectionReportTooSoon = errors.New("connection report too soon after the previous one")

const (
	// ConnectionReportMinInterval is the least time from the stored report of a steward to its next.
	ConnectionReportMinInterval = 10 * time.Second
	// maxConnectionReportAddressLen bounds the reported address that a message repeats.
	maxConnectionReportAddressLen = 128
)

// connectionReportAddress matches the characters of a host and port.
var connectionReportAddress = regexp.MustCompile(`^[A-Za-z0-9.:_%\[\]-]+$`)

// connectionReportMessages are the reportable connection failure codes and the sentence
// shown for each. The reader is a technician without access to the device.
var connectionReportMessages = map[string]string{
	types.ReasonCodeConnectionAddressUnusable:      "The device cannot use the address it was given. Check transport.external_address in the controller settings.",
	types.ReasonCodeConnectionNameLookupFailed:     "The device cannot look up the controller's name. Check the name and the DNS settings of the device's network.",
	types.ReasonCodeConnectionNoAnswer:             "The controller did not answer. Check that it is running and that no firewall, also on the device, blocks UDP to it.",
	types.ReasonCodeConnectionRefused:              "The connection was refused. Check that the controller is running and that the port is correct.",
	types.ReasonCodeConnectionNetworkUnreachable:   "The device has no network route to the controller. Check its network connection, gateway and VPN.",
	types.ReasonCodeConnectionBlockedOnDevice:      "The device blocked the connection. Check its firewall and security software for a rule on the agent.",
	types.ReasonCodeConnectionCertificateUntrusted: "The device does not trust the certificate at this address. Check that the address belongs to this controller.",
	types.ReasonCodeConnectionCertificateName:      "The controller's certificate is for another name. Check transport.external_address in the controller settings.",
	types.ReasonCodeConnectionCertificateExpired:   "The controller's certificate is not valid at this time. Check the clocks of the device and controller.",
	types.ReasonCodeConnectionCertificateRefused:   "The device's certificate was refused at this address. Check that the address belongs to this controller.",
	types.ReasonCodeConnectionIdentityRefused:      "The controller did not accept the device's identity. Check the device's status and reports of copied identities.",
	types.ReasonCodeConnectionFailed:               "The connection to the controller failed. Check the network between the device and the controller.",
}

// connectionReportReason builds the reason stored for a report. A code that is not
// reportable becomes connection.failed, and an address that is too long or holds other
// characters than a host and port is left out; accepted is the address that was used.
func connectionReportReason(code, address string) (reason business.HealthReasonRecord, accepted string) {
	message, known := connectionReportMessages[code]
	if !known {
		code = types.ReasonCodeConnectionFailed
		message = connectionReportMessages[code]
	}
	if len(address) <= maxConnectionReportAddressLen && connectionReportAddress.MatchString(address) {
		accepted = address
		message += " Address: " + address
	}
	return business.HealthReasonRecord{Component: types.ComponentControlConnection, Code: code, Message: message}, accepted
}

// RecordConnectionFailure records why a steward that never connected cannot open its
// control connection. code and address are steward input. recorded is false, with no
// error, when the steward has connected or is not in the registered state.
// ErrConnectionReportTooSoon is decided from the durable record, so it holds for a report
// to another controller node, and is returned as well while this node still handles an
// earlier report of the steward.
func (s *ControllerService) RecordConnectionFailure(ctx context.Context, stewardID, code, address string) (recorded bool, err error) {
	if s.stewardStore == nil {
		return false, nil
	}
	if _, busy := s.connectionReports.LoadOrStore(stewardID, struct{}{}); busy {
		return false, ErrConnectionReportTooSoon
	}
	defer s.connectionReports.Delete(stewardID)
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		return false, fmt.Errorf("read steward record: %w", err)
	}
	if !rec.NeverConnected() {
		return false, nil
	}
	reason, accepted := connectionReportReason(code, address)
	reason.At = time.Now().UTC()
	previous, reported := rec.ConnectionFailure()
	// The difference is absolute: the previous time may come from another node's clock.
	if reported && reason.At.Sub(previous.At).Abs() < ConnectionReportMinInterval {
		return false, ErrConnectionReportTooSoon
	}
	return s.storeConnectionFailure(ctx, stewardID, reason, previous.Code, accepted)
}

// storeConnectionFailure writes reason while the steward has never connected, and logs it
// when its code differs from previousCode, the stored one. recorded is as for
// RecordConnectionFailure.
func (s *ControllerService) storeConnectionFailure(ctx context.Context, stewardID string, reason business.HealthReasonRecord, previousCode, address string) (recorded bool, err error) {
	recorded, err = s.stewardStore.RecordConnectionFailure(ctx, stewardID, reason)
	if err != nil {
		return false, fmt.Errorf("record connection failure: %w", err)
	}
	if !recorded {
		return false, nil
	}
	// The next heartbeat must compare with the stored record, not with an older copy.
	s.forgetHealthReasons(stewardID)
	if previousCode != reason.Code {
		s.logger.Warn("steward cannot open its control connection",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"code", logging.SanitizeLogValue(reason.Code),
			"address", logging.SanitizeLogValue(address))
	}
	return true, nil
}

// forgetHealthReasons drops the node's cached copy of a steward's persisted reasons.
func (s *ControllerService) forgetHealthReasons(stewardID string) {
	s.healthReasonsMu.Lock()
	defer s.healthReasonsMu.Unlock()
	delete(s.healthReasons, stewardID)
}
