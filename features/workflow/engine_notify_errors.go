// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// A notify destination is a webhook URL that often carries a token in its path or
// query. The error of a failed delivery (a *url.Error from the HTTP client, wrapped
// by the retry loop) holds the whole URL, and the engine stores, logs and serves
// the error text, so a failed notify step reports the scheme and host only.

// urlInText matches an absolute http or https URL inside error text.
var urlInText = regexp.MustCompile(`https?://[^\s"'<>]+`)

// notifyDeliveryError is the error a failed notify step returns. Its text holds no
// URL beyond scheme and host. It unwraps to a context error when the delivery was
// cut short by one, so cancellation still reads as cancellation.
type notifyDeliveryError struct {
	msg string
	ctx error
}

func (e *notifyDeliveryError) Error() string { return e.msg }
func (e *notifyDeliveryError) Unwrap() error { return e.ctx }

// schemeAndHost reduces a URL to scheme://host (the port stays with the host). A
// string that does not parse as a URL with a host reduces to "<url>".
func schemeAndHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<url>"
	}
	return u.Scheme + "://" + u.Host
}

// scrubURLs reduces every URL in text, and the exact destination string, to scheme
// and host.
func scrubURLs(text, destination string) string {
	if destination != "" {
		text = strings.ReplaceAll(text, destination, schemeAndHost(destination))
	}
	return urlInText.ReplaceAllStringFunc(text, func(m string) string {
		// A URL ends where the surrounding sentence punctuation starts; keep the
		// trailing punctuation outside the reduced form.
		trimmed := strings.TrimRight(m, ".,;:)")
		return schemeAndHost(trimmed) + m[len(trimmed):]
	})
}

// sanitizeOutboundError returns err with no URL beyond scheme and host and none of the
// free text of its cause. Every notify, http and webhook step wraps its failed request
// with it, so a URL's path or query (where a token is often written) never reaches the
// step result, the execution error or the log.
//
// When the chain holds a *url.Error (every failure of the HTTP round trip is one) the
// message is rebuilt, not filtered: the wrapper text before the *url.Error, its
// operation, the destination reduced to scheme and host, and a fixed classification of
// the cause. The cause's own text is never copied, because it can quote bytes the
// server controls (a redirect Location, a malformed header line) and because
// url.Error writes the URL with %q, which defeats matching its text. When there is no
// *url.Error the text is kept with every URL reduced, including the quoted form of
// the destination.
func sanitizeOutboundError(err error, destination string) error {
	if err == nil {
		return nil
	}
	out := &notifyDeliveryError{}
	var ue *url.Error
	if errors.As(err, &ue) {
		out.msg = rebuildURLError(err, ue, destination)
	} else {
		out.msg = scrubURLs(quotedDestinationsReduced(err.Error(), destination), destination)
	}
	switch {
	case errors.Is(err, context.Canceled):
		out.ctx = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		out.ctx = context.DeadlineExceeded
	}
	return out
}

// quotedDestinationsReduced replaces the %q-escaped form of destination, with and
// without its quotes, by its scheme and host.
func quotedDestinationsReduced(text, destination string) string {
	if destination == "" {
		return text
	}
	quoted := strconv.Quote(destination)
	reduced := schemeAndHost(destination)
	text = strings.ReplaceAll(text, quoted, strconv.Quote(reduced))
	return strings.ReplaceAll(text, quoted[1:len(quoted)-1], reduced)
}

// rebuildURLError writes the message of a failed round trip from parts that carry
// nothing the server or the URL's owner chose.
func rebuildURLError(err error, ue *url.Error, destination string) string {
	prefix := strings.TrimSuffix(err.Error(), ue.Error())
	if prefix == err.Error() {
		prefix = "notify request failed: "
	}
	target := schemeAndHost(ue.URL)
	if target == "<url>" {
		target = schemeAndHost(destination)
	}
	return fmt.Sprintf("%s%s %q: %s", prefix, ue.Op, target, classifyNotifyCause(ue.Err))
}

// classifyNotifyCause names why a round trip failed in a few fixed words, from the
// type of the error, never from its text.
func classifyNotifyCause(cause error) string {
	var (
		redirect *redirectRefusedError
		protoErr textproto.ProtocolError
	)
	switch {
	case errors.As(cause, &redirect):
		return "redirect refused"
	case errors.Is(cause, context.Canceled):
		return "cancelled"
	case errors.Is(cause, context.DeadlineExceeded):
		return "timed out"
	case isTLSVerificationError(cause):
		return "TLS verification failed"
	case errors.As(cause, &protoErr):
		return "protocol error"
	}
	return classifyNetworkCause(cause)
}

// classifyNetworkCause names a name-resolution, connection or timeout failure, and
// falls back to "request failed".
func classifyNetworkCause(cause error) string {
	var (
		dnsErr *net.DNSError
		netErr net.Error
	)
	switch {
	case errors.As(cause, &dnsErr):
		return "name resolution failed"
	case isConnectionRefused(cause):
		return "connection refused"
	case errors.As(cause, &netErr) && netErr.Timeout():
		return "timed out"
	}
	return "request failed"
}

// isTLSVerificationError reports a server certificate that did not verify.
func isTLSVerificationError(err error) bool {
	var (
		unknownCA  x509.UnknownAuthorityError
		hostErr    x509.HostnameError
		invalidErr x509.CertificateInvalidError
		verifyErr  *tls.CertificateVerificationError
	)
	return errors.As(err, &unknownCA) || errors.As(err, &hostErr) ||
		errors.As(err, &invalidErr) || errors.As(err, &verifyErr)
}
