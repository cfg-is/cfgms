// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #3721 (Epic #3711 — browser-authenticated CLI enrolment): the login command.
// Lodges a login request, prints the user code and opens the browser at the
// controller's confirmation page, then polls collect over its own already-pinned TLS
// connection until the operator approves, denies, or the request expires. The token
// never travels from the browser to this command — see handlers_cli_login.go for the
// server half of this protocol and why both rejected relay transports (a loopback
// listener, the existing WebAuthn relay helpers) are absent here (planning-review
// amendment carried into the story).
package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/logging"
)

// ---- errors -------------------------------------------------------------------------

// Distinct, clear terminal outcomes for the login poll loop (Issue #3721 AC). Each
// leaves no session stored until collection succeeds.
var (
	errCliLoginDenied      = errors.New("login request was denied by an administrator")
	errCliLoginTimedOut    = errors.New("timed out waiting for browser approval; run 'cfg credential enrol' for headless enrolment instead")
	errCliLoginGone        = errors.New("login request was already collected")
	errCliLoginInterrupted = errors.New("login interrupted; no session was stored")
)

// ---- flags ----------------------------------------------------------------------

var (
	loginURL          string
	loginName         string
	loginTLSInsecure  bool
	loginServerName   string
	loginPollInterval time.Duration
	loginWaitTimeout  time.Duration
	loginNoBrowser    bool
)

// loginSignalContextFn creates the cancelable context the login command polls under,
// canceled on an operator interrupt (SIGINT/Ctrl-C) so the poll loop exits cleanly with
// the distinct errCliLoginInterrupted message and no session stored. Overridable in
// tests, which cannot send a real OS signal to the test process without affecting the
// whole `go test` run.
var loginSignalContextFn = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// loginOpenBrowserFn opens url in the operator's default browser. Overridable in tests.
var loginOpenBrowserFn = openBrowser

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Log in via a browser passkey and store a session",
	Long: `Lodges a login request with the controller, prints a short user code and an
approval URL, and opens that URL in the default browser (or prints it, when a browser
cannot be opened automatically — the browser and the command need not be on the same
machine). The operator completes a passkey login there and confirms the matching user
code. On approval this command collects the minted session token over its own
already-pinned TLS connection and stores it in the OS keychain, so the next ordinary
cfg command succeeds.

The session inherits the approving account's own scope and permissions — including a
root-scoped account's — through the existing session-creation path. This flow never
transfers a private key or a bundle file; the certificate bundle remains the way to
bootstrap a brand-new controller or obtain a certificate carrying the root-scope
extension.

A denial, a timeout, or an operator interrupt (Ctrl-C) each exit with a distinct
message; a timeout names 'cfg credential enrol' as the headless alternative.

With a software authenticator selected (--authenticator or CFGMS_AUTHENTICATOR) no
browser is involved: the authenticator logs in to the controller it is bound to
(--url may be omitted, or must equal that controller) and its web session is stored in
the OS keychain under cfgms/authenticator-session/<name>. Later commands run with the
same --authenticator reuse it and log in again by themselves when it has lapsed;
'cfg disconnect --authenticator <name>' ends it. Without an OS keychain there is
nothing to store, and commands run with --authenticator log in per command.

Examples:
  cfg login --url https://controller:9443
  cfg login --authenticator agent-1`,
	RunE: runLogin,
}

func init() {
	loginCmd.Flags().StringVar(&loginURL, "url", "", "Controller HTTPS URL (required)")
	loginCmd.Flags().StringVar(&loginName, "name", "", "Connection label (default: derived from --url host)")
	loginCmd.Flags().BoolVar(&loginTLSInsecure, "tls-insecure", false, "Skip TLS certificate verification (development only, env: CFGMS_TLS_INSECURE)")
	loginCmd.Flags().StringVar(&loginServerName, "server-name", "", "Override TLS server name for certificate verification")
	loginCmd.Flags().DurationVar(&loginPollInterval, "poll-interval", 3*time.Second, "Interval between collect polls")
	loginCmd.Flags().DurationVar(&loginWaitTimeout, "wait-timeout", 5*time.Minute, "Maximum time to wait for browser approval")
	loginCmd.Flags().BoolVar(&loginNoBrowser, "no-browser", false, "Never attempt to open a browser automatically; only print the URL")
}

// ---- verifier -------------------------------------------------------------------

// generateCliLoginVerifier returns a fresh random verifier. Raw bytes are hex-encoded
// purely for safe display/debugging; the server treats the value as an opaque secret
// and compares only its SHA-256 hash. The raw value is retained solely in this
// process's memory and sent to the controller exactly once, at collect time, as a
// bearer credential — never in a URL (Issue #3721 AC).
func generateCliLoginVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate verifier: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// hashCliLoginVerifier returns the SHA-256 hex digest of the raw verifier — the only
// form ever sent at lodge time.
func hashCliLoginVerifier(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// buildCliLoginConfirmURL builds the browser confirmation URL for requestID: the
// controller's confirmation page, identified by the login request ID only — never the
// verifier, which never appears in a URL (Issue #3721 AC). The confirmation page
// itself is a later story in this epic (out of scope here).
func buildCliLoginConfirmURL(controllerURL, requestID string) string {
	u, err := url.Parse(controllerURL)
	if err != nil {
		return controllerURL
	}
	u.Path = "/login/confirm"
	q := u.Query()
	q.Set("request_id", requestID)
	u.RawQuery = q.Encode()
	return u.String()
}

// ---- existing-session check (revoked vs expired) ---------------------------------

// describeExistingCliSession performs a lightweight authenticated call against the
// currently stored session, if any, so login can tell the operator why that session
// stopped working before starting a fresh one. A revoked session (its account was
// disabled) and an expired one both surface as the same 401 status code from the
// bearer-auth middleware — rendering them alike would send an operator whose account
// has been disabled into a fresh login that will also fail (Issue #3721 amendment).
// Best-effort only: any failure to reach the controller here is silently ignored —
// this is an informational notice, never a precondition for login to proceed.
func describeExistingCliSession(ctx context.Context, tlsInsecure bool, serverName string) string {
	rec, err := loadSessionToken()
	if err != nil || rec == nil || rec.Token == "" {
		return ""
	}

	// A stored session whose device key is gone is not usable: nothing is sent with it
	// and login goes on to replace it.
	cfg, err := boundSessionClientConfig(rec, tlsInsecure, serverName)
	if err != nil {
		return ""
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return ""
	}

	resp, err := client.doRequest(ctx, "GET", "/api/v1/sessions", nil)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 401 {
		return ""
	}

	switch apiErrorCode(resp) {
	case "SESSION_REVOKED":
		return "Note: your previous session was revoked — this usually means the account was disabled. If a fresh login also fails, contact an administrator.\n"
	case "SESSION_EXPIRED":
		return "Note: your previous session expired. Logging in again...\n"
	default:
		return ""
	}
}

// ---- poll loop --------------------------------------------------------------------

// pollForCliLoginCollection polls collectClient for requestID every interval until the
// request is approved and collected, denied, already gone, or ctx is canceled (an
// operator interrupt or the wait timeout). It writes nothing to disk — only its return
// value carries the session token onward, so every exit path here leaves no session
// stored.
func pollForCliLoginCollection(ctx context.Context, collectClient *APIClient, requestID string, interval time.Duration, out io.Writer) (*CollectCliLoginResult, error) {
	for {
		result, err := collectClient.CollectCliLogin(ctx, requestID)
		if err != nil {
			// A canceled context can abort the in-flight HTTP call itself, not just
			// the sleep between polls.
			if ctx.Err() != nil {
				return nil, classifyCliLoginCtxErr(ctx)
			}
			return nil, fmt.Errorf("failed to poll for login collection: %w", err)
		}
		switch {
		case result.AlreadyGone:
			return nil, errCliLoginGone
		case result.Token != "":
			return result, nil
		case result.Status == "denied":
			return nil, errCliLoginDenied
		case result.Status == "expired":
			// The server-side request TTL is the authoritative timeout — surfaced with
			// the same distinct message as a client-side wait-timeout (Issue #3721 AC).
			return nil, errCliLoginTimedOut
		case result.Status == "pending":
			// keep polling
		default:
			return nil, fmt.Errorf("unexpected login request status %q", logging.SanitizeLogValue(result.Status))
		}

		_, _ = fmt.Fprintln(out, "Waiting for browser approval...")

		select {
		case <-ctx.Done():
			return nil, classifyCliLoginCtxErr(ctx)
		case <-time.After(interval):
		}
	}
}

// classifyCliLoginCtxErr distinguishes the wait-timeout deadline from an operator
// interrupt (Ctrl-C) so each produces its own distinct message (Issue #3721 AC).
func classifyCliLoginCtxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errCliLoginTimedOut
	}
	return errCliLoginInterrupted
}

// ---- command ----------------------------------------------------------------------

// loginTarget is the controller and connection a `cfg login` signs in to.
type loginTarget struct {
	name        string
	tlsInsecure bool
	serverName  string
}

// resolveLoginTarget validates the login flags and resolves the connection name and
// the TLS settings.
func resolveLoginTarget() (*loginTarget, error) {
	if loginURL == "" {
		return nil, fmt.Errorf("--url is required")
	}
	if err := requireHTTPS(loginURL); err != nil {
		return nil, err
	}
	name := loginName
	if name == "" {
		name = deriveConnectionName(loginURL)
	}
	t := &loginTarget{name: name, tlsInsecure: tlsInsecureRequested(loginTLSInsecure), serverName: loginServerName}

	// A session token is a replayable bearer credential (api_client.go), so every
	// session-carrying path demands the typed confirmation before the server
	// certificate is allowed to go unverified — connect.go and client_helpers.go do
	// the same. This command is the worst case of the three: with verification off it
	// presents the collect verifier as a bearer credential *and* receives a freshly
	// minted session token in the collect response body, so an interposing party
	// harvests a live, possibly root-scoped session rather than replaying an existing
	// one. Gate before any client is built, including the best-effort existing-session
	// probe, which also carries the stored session token — CFGMS_TLS_INSECURE=true
	// in the environment must never degrade this silently.
	if t.tlsInsecure {
		if confirmErr := requireTLSInsecureForSession(); confirmErr != nil {
			return nil, confirmErr
		}
	}
	return t, nil
}

// lodgeCliLoginBound makes the device key the new session will be bound to and lodges
// the login request with it. A controller that has retired the key's algorithm refuses
// the proof before anything was shown to the user, so the whole login then starts again
// with the next algorithm. It returns the key, the lodged request and the controller
// clock offset the lodge client learned.
func lodgeCliLoginBound(t *loginTarget, verifier string) (*deviceKey, *LodgeCliLoginResponse, time.Duration, error) {
	var lodged *LodgeCliLoginResponse
	var offset time.Duration
	key, err := withNewDeviceKey(func(key *deviceKey) error {
		lodgeClient, err := NewAPIClient(&APIClientConfig{
			BaseURL:     loginURL,
			DeviceKey:   key,
			TLSInsecure: t.tlsInsecure,
			ServerName:  t.serverName,
		})
		if err != nil {
			return fmt.Errorf("failed to create API client: %w", err)
		}
		if lodged, err = lodgeClient.LodgeCliLogin(context.Background(), hashCliLoginVerifier(verifier)); err != nil {
			return fmt.Errorf("failed to lodge login request: %w", err)
		}
		offset = lodgeClient.clockOffset()
		return nil
	})
	return key, lodged, offset, err
}

func runLogin(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	if name := selectedAuthenticator(); name != "" {
		return runAuthenticatorLogin(out, name)
	}
	t, err := resolveLoginTarget()
	if err != nil {
		return err
	}

	if note := describeExistingCliSession(context.Background(), t.tlsInsecure, t.serverName); note != "" {
		_, _ = fmt.Fprint(out, note)
	}

	verifier, err := generateCliLoginVerifier()
	if err != nil {
		return err
	}
	key, lodged, offset, err := lodgeCliLoginBound(t, verifier)
	if err != nil {
		return err
	}

	announceCliLogin(out, lodged)

	signalCtx, stopSignal := loginSignalContextFn()
	defer stopSignal()
	waitCtx, cancelWait := context.WithTimeout(signalCtx, loginWaitTimeout)
	defer cancelWait()

	result, collectOffset, err := collectCliLoginBound(waitCtx, out, t, verifier, key, lodged, offset)
	if err != nil {
		// No session was collected for the key: release what its chip holds.
		releaseDeviceKey(key)
		return err
	}

	if err := saveCliLogin(t, result, key, collectOffset); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "Logged in as %q (expires %s)\n", logging.SanitizeLogValue(t.name), result.AbsoluteExpiry.Format(time.RFC3339))
	return nil
}

// collectCliLoginBound waits within ctx for the lodged login to be approved and
// collects its session, every poll carrying a proof of key. It returns the collected
// session and the controller clock offset the collect client learned.
func collectCliLoginBound(ctx context.Context, out io.Writer, t *loginTarget, verifier string, key *deviceKey, lodged *LodgeCliLoginResponse, offset time.Duration) (*CollectCliLoginResult, time.Duration, error) {
	// The verifier is presented as a bearer credential at collect time only — never in
	// a URL, never logged (Issue #3721 AC). Every poll carries a proof of the same key.
	collectClient, err := NewAPIClient(&APIClientConfig{
		BaseURL:     loginURL,
		BearerToken: verifier,
		DeviceKey:   key,
		ClockOffset: offset,
		TLSInsecure: t.tlsInsecure,
		ServerName:  t.serverName,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create API client: %w", err)
	}
	result, err := pollForCliLoginCollection(ctx, collectClient, lodged.RequestID, loginPollInterval, out)
	if err != nil {
		return nil, 0, err
	}
	return result, collectClient.clockOffset(), nil
}

// announceCliLogin prints the user code, the approval URL and its expiry, and opens
// the URL in a browser unless --no-browser is set.
func announceCliLogin(out io.Writer, lodged *LodgeCliLoginResponse) {
	_, _ = fmt.Fprintf(out, "Code: %s\n", logging.SanitizeLogValue(lodged.UserCode))
	confirmURL := buildCliLoginConfirmURL(loginURL, lodged.RequestID)
	_, _ = fmt.Fprintf(out, "Approve this login by visiting: %s\n", confirmURL)
	_, _ = fmt.Fprintf(out, "Expires: %s\n", logging.SanitizeLogValue(lodged.ExpiresAt))

	if loginNoBrowser {
		_, _ = fmt.Fprintln(out, "Open the URL above in a browser (on this machine or another) to continue.")
	} else if browserErr := loginOpenBrowserFn(confirmURL); browserErr != nil {
		_, _ = fmt.Fprintln(out, "Could not open a browser automatically — open the URL above manually.")
	}
}

// saveCliLogin registers the connection and stores the collected session bound to key.
// A session that cannot be stored is revoked before the error is returned.
func saveCliLogin(t *loginTarget, result *CollectCliLoginResult, key *deviceKey, offset time.Duration) error {
	rec := &sessionRecord{
		Token:          result.Token,
		SessionID:      result.SessionID,
		ControllerURL:  loginURL,
		ConnectionName: t.name,
		AbsoluteExpiry: result.AbsoluteExpiry,
	}
	// Register non-secret connection metadata, mirroring runConnectFirstTime — this is
	// what makes the connection visible to `cfg connections list`. There is no bundle
	// behind it: a later expiry means running `cfg login` again, never `cfg connect
	// <name>`, which has nothing to unlock for this connection.
	if err := registerLoginConnection(t); err != nil {
		// The session exists and its key lives only in this process: end it.
		return revokeAfterFailure(rec, key, t.tlsInsecure, t.serverName, err)
	}
	if err := storeIssuedSession(rec, key, offset, t.tlsInsecure, t.serverName); err != nil {
		return fmt.Errorf("failed to store session token: %w", err)
	}
	return nil
}

// registerLoginConnection writes the login's connection registry entry.
func registerLoginConnection(t *loginTarget) error {
	reg, err := newConnectionRegistry()
	if err != nil {
		return fmt.Errorf("failed to open connection registry: %w", err)
	}
	if err := reg.Register(ConnectionEntry{
		Name:          t.name,
		ControllerURL: loginURL,
		UnlockMethod:  "browser",
	}); err != nil {
		return fmt.Errorf("failed to register connection: %w", err)
	}
	return nil
}

// runAuthenticatorLogin is `cfg login --authenticator <name>`: log in with the
// software authenticator and store its web session in the OS keychain, then end the
// session it replaced (best effort). No browser, no connection registry entry, and the
// person's stored session is not touched.
func runAuthenticatorLogin(out io.Writer, name string) error {
	ctx := context.Background()
	session, err := openAuthenticatorSession(ctx, name, loginURL, tlsInsecureRequested(loginTLSInsecure), loginServerName)
	if err != nil {
		return err
	}
	if store, storeErr := sessionStoreFn(); storeErr != nil || store == nil {
		return fmt.Errorf("the OS keychain is unavailable, so the session of authenticator %q cannot be stored: "+
			"commands run with --authenticator log in per command on this host", name)
	}
	previous := session.storedEntry() // the session this login replaces, if any
	client, expiry, err := session.login(ctx)
	if err != nil {
		return err
	}
	if err := session.storeLogin(client, expiry); err != nil {
		webSessionCloser(client)() // nothing refers to the session: end it now
		return fmt.Errorf("could not store the session of authenticator %q: %s", name, logging.SanitizeLogValue(err.Error()))
	}
	if previous != nil {
		session.endReplaced(previous)
	}
	_, _ = fmt.Fprintf(out, "Logged in with authenticator %q (expires %s)\n", name, expiry.Format(time.RFC3339))
	return nil
}
