// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
)

// defaultStreamRevocationRecheckInterval bounds how long an already-open
// steward stream survives the revocation of its client-certificate serial or a
// steward status that admits no call. It matches the ControlChannel re-check
// interval.
const defaultStreamRevocationRecheckInterval = 30 * time.Second

// statusCheckTimeout ends one lookup of the steward's status in a store that does not
// answer in time, as approvalRecheckTimeout of the control-plane provider does for an
// open control channel.
const statusCheckTimeout = 10 * time.Second

// streamRevocationChecker reports whether a client-certificate serial is
// revoked. *cert.Manager satisfies it. A non-nil error means the status cannot
// be determined and callers must fail closed.
type streamRevocationChecker interface {
	IsRevoked(serial string) (bool, error)
}

// streamPeerIdentity returns the decimal serial and common name of the
// verified client certificate carried in the stream context.
func streamPeerIdentity(ctx context.Context) (serial, commonName string, err error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", "", fmt.Errorf("no peer info in context")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return "", "", fmt.Errorf("no peer certificate")
	}
	leaf := tlsInfo.State.PeerCertificates[0]
	return leaf.SerialNumber.String(), leaf.Subject.CommonName, nil
}

// revocationStream overrides Context so handlers see the cancellable context.
type revocationStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *revocationStream) Context() context.Context { return s.ctx }

// revokedPeerObserver is told about a stream refused because its client
// certificate serial is revoked. The repair guard uses it to see a repaired
// steward's retired credentials used again (Issue #5727). It cannot change the
// refusal.
type revokedPeerObserver interface {
	ObserveRevokedPeer(ctx context.Context, stewardID, serial string)
}

// stewardCallGate is the one admission check for the calls a steward makes on the
// shared gRPC server besides ControlChannel and Register. The control-plane provider
// admits those itself: ControlChannel with the same two checks (recheckAdmission in
// pkg/controlplane/providers/grpc repeats them, with its own messages and observer),
// Register with the certificate check, as its answer carries no steward data. No handler
// decides on its own whether the steward's status is admitted.
type stewardCallGate struct {
	// revocation checks the certificate serial. Nil without a certificate manager;
	// the steward's status is checked all the same.
	revocation streamRevocationChecker
	// approval is the admission function of the control channel. It reads the durable
	// steward record; business.StewardStatus.MayConnect lists the admitted states.
	approval grpcCP.StewardApprovalChecker
	logger   logging.Logger
	// handlers counts the stream handlers that run. A handler can outlast its call for
	// the moment it takes to see the end of it, so a graceful stop of the gRPC server
	// does not wait for it; the Stop of the controller server does.
	handlers sync.WaitGroup
}

// stewardCall is one call at the gate: who makes it, and which method it names.
type stewardCall struct {
	stewardID string
	serial    string
	method    string
}

// logFields returns the call's log fields, sanitized, followed by extra.
func (c stewardCall) logFields(extra ...interface{}) []interface{} {
	return append([]interface{}{
		"steward_id", logging.SanitizeLogValue(c.stewardID),
		"serial", logging.SanitizeLogValue(c.serial),
		"method", logging.SanitizeLogValue(c.method),
	}, extra...)
}

var (
	errCallCertRevoked   = status.Error(codes.PermissionDenied, "client certificate revoked")
	errCallNotAdmitted   = status.Error(codes.PermissionDenied, "steward not admitted")
	errCallCertUnknown   = status.Error(codes.Unavailable, "certificate revocation service unavailable")
	errCallStatusUnknown = status.Error(codes.Unavailable, "steward admission service unavailable")
)

// identify reads the caller from the verified client certificate. A call without
// one is refused.
func (g *stewardCallGate) identify(ctx context.Context, method string) (stewardCall, error) {
	serial, stewardID, err := streamPeerIdentity(ctx)
	if err != nil {
		return stewardCall{}, status.Error(codes.Unauthenticated, "failed to read peer certificate")
	}
	return stewardCall{stewardID: stewardID, serial: serial, method: method}, nil
}

// check decides on the call now: nil when it is admitted, errCallCertRevoked or
// errCallNotAdmitted when it is refused, and errCallCertUnknown or
// errCallStatusUnknown when an answer cannot be read. A refusal of one check counts
// also when the other one cannot be read.
func (g *stewardCallGate) check(ctx context.Context, call stewardCall) error {
	certErr := g.checkCertificate(call)
	if status.Code(certErr) == codes.PermissionDenied {
		return certErr
	}
	statusErr := g.checkStatus(ctx, call)
	if certErr != nil && status.Code(statusErr) != codes.PermissionDenied {
		return certErr
	}
	return statusErr
}

func (g *stewardCallGate) checkCertificate(call stewardCall) error {
	if g.revocation == nil {
		return nil
	}
	revoked, err := g.revocation.IsRevoked(call.serial)
	if err != nil {
		g.logger.Error("certificate revocation check error",
			call.logFields("error", logging.SanitizeLogValue(err.Error()))...)
		return errCallCertUnknown
	}
	if revoked {
		g.logger.Warn("steward call not admitted: client certificate revoked", call.logFields()...)
		return errCallCertRevoked
	}
	return nil
}

func (g *stewardCallGate) checkStatus(ctx context.Context, call stewardCall) error {
	lookupCtx, cancel := context.WithTimeout(ctx, statusCheckTimeout)
	defer cancel()
	admitted, err := g.approval.IsApproved(lookupCtx, call.stewardID)
	if err != nil {
		if ctx.Err() == nil {
			g.logger.Error("steward admission check error",
				call.logFields("error", logging.SanitizeLogValue(err.Error()))...)
		}
		return errCallStatusUnknown
	}
	if !admitted {
		g.logger.Warn("steward call not admitted: steward status", call.logFields()...)
		return errCallNotAdmitted
	}
	return nil
}

// watch waits for the end of an admitted call and repeats check every interval
// meanwhile. It returns the handler's result from handled, or the refusal once the
// call is no longer admitted. An answer that cannot be read keeps the call open until
// the next check. The result of a handler that ended during a check counts, whatever
// the check says.
func (g *stewardCallGate) watch(ctx context.Context, call stewardCall, interval time.Duration, handled <-chan error) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case err := <-handled:
			return err
		case <-ticker.C:
		}
		checkErr := g.check(ctx, call)
		select {
		case err := <-handled:
			return err
		default:
		}
		if status.Code(checkErr) == codes.PermissionDenied {
			return checkErr
		}
	}
}

// newStreamRevocationInterceptor returns a stream interceptor that asks gate
// before the handler runs and again every interval while the stream is open. A
// stream that is no longer admitted has its context cancelled and ends with
// PermissionDenied. ControlChannel is skipped: the control-plane provider already
// checks it.
//
// The handler runs beside the watch, so that the interceptor can return while the
// handler waits in Recv or Send. The return ends the call, those waits and the handler.
// The end of the handler cancels the context, so that a check that is running then does
// not hold back the handler's result.
//
// observer (nil disables) is told about each stream refused as revoked at
// admission; a stream closed by a later re-check is not an admission attempt.
func newStreamRevocationInterceptor(gate *stewardCallGate, interval time.Duration, observer revokedPeerObserver) grpc.StreamServerInterceptor {
	if interval <= 0 {
		interval = defaultStreamRevocationRecheckInterval
	}
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == transportpb.StewardTransport_ControlChannel_FullMethodName {
			return handler(srv, ss)
		}

		call, err := gate.identify(ss.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		if err := gate.check(ss.Context(), call); err != nil {
			if observer != nil && errors.Is(err, errCallCertRevoked) {
				observer.ObserveRevokedPeer(ss.Context(), call.stewardID, call.serial)
			}
			return err
		}

		ctx, cancel := context.WithCancel(ss.Context())
		defer cancel()
		handled := make(chan error, 1)
		gate.handlers.Go(func() {
			handled <- handler(srv, &revocationStream{ServerStream: ss, ctx: ctx})
			cancel()
		})
		return gate.watch(ctx, call, interval, handled)
	}
}

// newUnaryRevocationInterceptor returns a unary interceptor that asks gate before
// the handler runs. It is the unary counterpart of newStreamRevocationInterceptor
// and guards IssueInitialCredential, which returns plaintext initial passwords and
// must never be served to an identity that is not admitted. Register is skipped: the
// control-plane provider already checks it.
func newUnaryRevocationInterceptor(gate *stewardCallGate) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if info.FullMethod == transportpb.StewardTransport_Register_FullMethodName {
			return handler(ctx, req)
		}

		call, err := gate.identify(ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		if err := gate.check(ctx, call); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}
