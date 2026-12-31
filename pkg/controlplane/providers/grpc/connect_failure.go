// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"

	quicgo "github.com/quic-go/quic-go"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

// dialAttempt holds what one attempt to open the control stream saw below gRPC.
// gRPC turns a dial error into status text, so the typed error is kept here.
type dialAttempt struct {
	addr string
	gen  uint64

	// mu guards the fields below: gRPC calls the dialer on its own goroutine and
	// may call it again.
	mu      sync.Mutex
	dialErr error
	conn    *quictransport.Conn
	sealed  bool
}

// record returns dial, keeping the outcome of its latest call.
func (a *dialAttempt) record(dial func(context.Context, string) (net.Conn, error)) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		conn, err := dial(ctx, addr)
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.sealed {
			a.dialErr = err
			a.conn, _ = conn.(*quictransport.Conn)
		}
		return conn, err
	}
}

// seal ends the recording: a later dial of the same gRPC connection is not this attempt.
func (a *dialAttempt) seal() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sealed = true
}

// cause returns the error that says why the attempt failed: the controller's
// identity refusal, else the error of the dial or of the connection, else
// streamErr.
func (a *dialAttempt) cause(streamErr error) error {
	if isIdentityRejection(streamErr) {
		return streamErr
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dialErr != nil {
		return a.dialErr
	}
	if a.conn != nil {
		if failure := a.conn.ReadFailure(); failure != nil {
			return failure
		}
	}
	return streamErr
}

// reportConnectFailure tells the callback why attempt failed with err. An attempt
// that Stop or Reconnect ended is not reported.
func (p *Provider) reportConnectFailure(attempt *dialAttempt, err error) {
	if p.onConnectFailure == nil || p.ctx.Err() != nil ||
		errors.Is(err, errDialSuperseded) || attempt.gen != p.credGen.Load() {
		return
	}
	p.onConnectFailure(classifyConnectFailure(attempt.cause(err), attempt.addr), attempt.addr)
}

// reportRefusedStream reports the end of a stream on which nothing was received: the
// controller refuses a steward on an opened stream. The end of a stream that did receive
// is the loss of a connection, not a failed attempt.
func (p *Provider) reportRefusedStream(attempt *dialAttempt, received bool, err error) {
	if received || attempt == nil {
		return
	}
	p.reportConnectFailure(attempt, err)
}

// classifyConnectFailure returns the reason code of a failed attempt to connect
// to address with err.
func classifyConnectFailure(err error, address string) string {
	if !usableAddress(address) {
		return types.ReasonCodeConnectionAddressUnusable
	}
	if isIdentityRejection(err) {
		return types.ReasonCodeConnectionIdentityRefused
	}
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return types.ReasonCodeConnectionNameLookupFailed
	}
	if code := certificateFailure(err); code != "" {
		return code
	}
	if code := socketFailure(err); code != "" {
		return code
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return types.ReasonCodeConnectionNoAnswer
	}
	return types.ReasonCodeConnectionFailed
}

// usableAddress reports whether address names a host and a port that a
// controller can be reached at.
func usableAddress(address string) bool {
	host, port, err := net.SplitHostPort(strings.TrimPrefix(address, "passthrough:///"))
	if err != nil || host == "" || port == "" {
		return false
	}
	// A port that is not a number is a service name, which the dial resolves.
	if n, err := strconv.Atoi(port); err == nil && (n < 1 || n > 65535) {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsUnspecified()
}

// certificateFailure returns the code of a certificate error, or "".
func certificateFailure(err error) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var transport *quicgo.TransportError
	switch {
	case errors.As(err, &unknown):
		return types.ReasonCodeConnectionCertificateUntrusted
	case errors.As(err, &name):
		return types.ReasonCodeConnectionCertificateName
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return types.ReasonCodeConnectionCertificateExpired
	case errors.As(err, &transport) && transport.Remote && isCertificateAlert(transport.ErrorCode):
		return types.ReasonCodeConnectionCertificateRefused
	}
	return ""
}

// isCertificateAlert reports whether code is the QUIC crypto error of a TLS alert
// about a certificate (RFC 8446 §6.2): bad, unsupported, revoked, expired or
// unknown certificate (42-46), unknown authority (48) or certificate required (116).
func isCertificateAlert(code quicgo.TransportErrorCode) bool {
	const cryptoError = 0x100
	switch code - cryptoError {
	case 42, 43, 44, 45, 46, 48, 116:
		return true
	}
	return false
}

// socketFailure returns the code of a socket error, or "".
func socketFailure(err error) string {
	for _, class := range []struct {
		code   string
		errnos []error
	}{
		{types.ReasonCodeConnectionRefused, refusedErrnos},
		{types.ReasonCodeConnectionNetworkUnreachable, unreachableErrnos},
		{types.ReasonCodeConnectionBlockedOnDevice, blockedErrnos},
	} {
		for _, errno := range class.errnos {
			if errors.Is(err, errno) || sentAsText(err, errno) {
				return class.code
			}
		}
	}
	return ""
}

// sentAsText reports whether err is quic-go's report of a socket error: an
// internal transport error that carries the error text only, with errno's text at
// its end.
func sentAsText(err, errno error) bool {
	var transport *quicgo.TransportError
	return errors.As(err, &transport) && !transport.Remote &&
		transport.ErrorCode == quicgo.InternalError &&
		strings.HasSuffix(transport.ErrorMessage, ": "+errno.Error())
}
