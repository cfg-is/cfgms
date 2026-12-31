// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/security"
)

// userConfigDirFn is overridable in tests to avoid touching real user config directories.
var userConfigDirFn = os.UserConfigDir

// systemBundlePathFn is overridable in tests to avoid touching real system paths.
var systemBundlePathFn = defaultSystemBundlePath

// defaultSystemBundlePath returns the platform-appropriate system bundle path.
func defaultSystemBundlePath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "cfgms", "admin.bundle.yaml")
	}
	return "/etc/cfgms/admin.bundle.yaml"
}

// newClientFromFlags creates an unauthenticated (or CA-pinned) APIClient from resolved
// flag values. Reads the CA cert from disk if caCertPath is non-empty, then delegates to
// NewAPIClient. Env var resolution is the responsibility of each command's get*Client()
// function. This does not attach any credential — it exists for pre-authentication
// bootstrap calls (e.g. tenant creation against a fresh controller); everything else
// must go through resolveSessionOrBundleClient / requireSessionOrBundleClient.
func newClientFromFlags(url, caCertPath string, insecure bool) (*APIClient, error) {
	var caCertPEM []byte
	if caCertPath != "" {
		var err error
		// #nosec G304 G703 -- this local administrative CLI intentionally reads
		// the CA path explicitly selected by its operator; it does not serve remote input.
		caCertPEM, err = os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}
	}

	cfg := &APIClientConfig{
		BaseURL:     url,
		CACertPEM:   caCertPEM,
		TLSInsecure: insecure,
	}

	return NewAPIClient(cfg)
}

// newClientFromBundle creates an mTLS-capable APIClient from an admin bundle file.
// apiURL overrides bundle.ControllerURL when non-empty; otherwise the bundle URL is used.
// tlsInsecure skips server certificate verification (development only; prints a warning banner).
// serverName overrides the TLS server name for certificate verification; when empty, the
// hostname from apiURL is used.
func newClientFromBundle(bundleFilePath, apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	// #nosec G304 - bundle path comes from CLI flag, env var, or well-known system/user config location
	b, err := bundle.Read(bundleFilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read admin bundle: %w", err)
	}

	baseURL := apiURL
	if baseURL == "" {
		baseURL = b.ControllerURL
	}

	// Derive server name from URL when not explicitly overridden.
	resolvedServerName := serverName
	if resolvedServerName == "" && baseURL != "" {
		if parsed, parseErr := url.Parse(baseURL); parseErr == nil && parsed.Host != "" {
			resolvedServerName = parsed.Hostname()
		}
	}

	// The bundle is the only CLI credential that carries AssuranceStrong, so it is
	// the one that must be able to answer a presence challenge: without the relay a
	// Strong + presence route (e.g. signing-credential:request) is unreachable from
	// any CLI credential (Issue #4508). The closure runs only after NewAPIClient
	// returns, so client is always set.
	var client *APIClient
	cfg := &APIClientConfig{
		BaseURL:       baseURL,
		ClientCertPEM: []byte(b.CertPEM),
		ClientKeyPEM:  []byte(b.KeyPEM),
		CACertPEM:     []byte(b.CAPEM),
		ServerName:    resolvedServerName,
		TLSInsecure:   tlsInsecure,
		OnStepUpRequired: func(wwwAuthenticate, method, path string, bodyBytes []byte) (string, error) {
			return defaultStepUpHandler(client)(wwwAuthenticate, method, path, bodyBytes)
		},
	}

	client, err = NewAPIClient(cfg)
	return client, err
}

// refuseBundleOptOutConflict refuses --bundle given together with a bundle opt-out
// (--no-bundle, or CFGMS_ADMIN_BUNDLE set to an empty value). The operator named a
// bundle and asked for no bundle at once, so neither input is followed: the error names
// both. It is the first step of every bundle lookup (resolveBundleClient,
// resolveRenewalBundlePath), before any bundle file is looked at. The messages leave
// the path out.
func refuseBundleOptOutConflict() error {
	if bundlePath == "" {
		return nil
	}
	if noBundle {
		return errors.New("--bundle cannot be combined with --no-bundle: provide exactly one")
	}
	if bundleEnvVal, bundleEnvSet := os.LookupEnv("CFGMS_ADMIN_BUNDLE"); bundleEnvSet && bundleEnvVal == "" {
		return errors.New("--bundle cannot be combined with an empty CFGMS_ADMIN_BUNDLE, which opts out of bundles: unset CFGMS_ADMIN_BUNDLE or drop --bundle")
	}
	return nil
}

// resolveBundleClient returns an mTLS-capable APIClient for the admin bundle chosen by
// findBundlePath. --bundle together with an opt-out (--no-bundle, or CFGMS_ADMIN_BUNDLE=""
// explicitly set) is refused with an error that names both inputs, before any file is
// looked at (refuseBundleOptOutConflict). Returns (nil, nil) when bundle discovery is
// skipped by an opt-out given without --bundle, or no bundle is named and none exists at
// the default paths; a named bundle that is missing is an error.
// tlsInsecure and serverName are threaded through to newClientFromBundle.
func resolveBundleClient(apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	if err := refuseBundleOptOutConflict(); err != nil {
		return nil, err
	}

	// --no-bundle flag explicitly opts out of bundle discovery
	if noBundle {
		return nil, nil
	}

	// CFGMS_ADMIN_BUNDLE="" (explicitly set to empty string) is also an opt-out.
	// Unset env var (not present) proceeds to lookup chain.
	bundleEnvVal, bundleEnvSet := os.LookupEnv("CFGMS_ADMIN_BUNDLE")
	if bundleEnvSet && bundleEnvVal == "" {
		return nil, nil
	}

	path, err := findBundlePath(bundleEnvVal)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, nil
	}

	return newClientFromBundle(path, apiURL, tlsInsecure, serverName)
}

// resolveSessionOrBundleClient tries the active OS-keychain session token first,
// then falls through to resolveBundleClient.
//
// When an authenticator is selected (--authenticator or CFGMS_AUTHENTICATOR) it is
// the only credential: its web session stored in the OS keychain is reused, and the
// passkey login ceremony runs when there is none or it has lapsed (see
// resolveAuthenticatorClient). Combining it with --bundle or --no-bundle is refused.
// A web record under the person's key is never used here.
//
// --bundle together with --no-bundle or an empty CFGMS_ADMIN_BUNDLE is refused by
// resolveBundleClient with an error that names both inputs: --bundle bypasses the
// session below, so the stored session is not read and no request is sent.
//
// Falls through to bundle auth unconditionally when:
//   - a bundle is named: bundlePath is set (--bundle flag) or CFGMS_ADMIN_BUNDLE is
//     non-empty; a named bundle that is missing is then an error, not a reason to
//     use the session
//   - noBundle is set (--no-bundle flag)
//   - apiURL is non-empty (explicit --url flag or CFGMS_API_URL env var)
//   - no session token is stored
//   - the stored token has passed its absolute expiry
//   - the OS secret store is unavailable (Available()==false)
//
// When a valid session is found the returned client has OnTokenRenewed wired
// to write rolled X-Session-Token values back to the secret store, and
// OnUnauthorized wired to fall back to bundle auth on server-side 401.
//
// tlsInsecure skips server certificate verification. For the session-token path this
// requires explicit typed confirmation (or CFGMS_TLS_INSECURE_CONFIRM=yes non-interactively)
// because a session token is a replayable bearer credential.
// serverName overrides the TLS server name for certificate verification.
func resolveSessionOrBundleClient(apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	if name := selectedAuthenticator(); name != "" {
		return resolveAuthenticatorClient(name, apiURL, tlsInsecure, serverName)
	}

	// Explicit one-shot overrides bypass the session entirely.
	namedBundle, _ := namedBundlePath(os.Getenv("CFGMS_ADMIN_BUNDLE"))
	if namedBundle != "" || noBundle || apiURL != "" {
		return resolveBundleClient(apiURL, tlsInsecure, serverName)
	}

	rec, err := loadSessionToken()
	if err != nil || !personSessionUsable(rec) {
		return resolveBundleClient(apiURL, tlsInsecure, serverName)
	}
	return newSessionTokenClient(rec, tlsInsecure, serverName)
}

// personSessionUsable reports whether rec (from loadSessionToken, which only returns a
// person's bearer record) has not passed its absolute expiry.
func personSessionUsable(rec *sessionRecord) bool {
	return rec != nil && !time.Now().After(rec.AbsoluteExpiry)
}

// tlsInsecureRequested reports a TLS-skip request from a command's --tls-insecure flag
// or CFGMS_TLS_INSECURE=true.
func tlsInsecureRequested(flag bool) bool {
	return flag || os.Getenv("CFGMS_TLS_INSECURE") == "true"
}

// newSessionTokenClient builds the bearer-session client for the stored session rec.
func newSessionTokenClient(rec *sessionRecord, tlsInsecure bool, serverName string) (*APIClient, error) {
	// The session is used only with its device key; without it nothing is sent, and
	// the operator is not asked to confirm anything for a session that cannot be used.
	cfg, err := boundSessionClientConfig(rec, tlsInsecure, serverName)
	if err != nil {
		return nil, err
	}

	// Require explicit confirmation before the server certificate goes unverified: the
	// session token and its proofs would go to whoever answers.
	if tlsInsecure {
		if confirmErr := requireTLSInsecureForSession(); confirmErr != nil {
			return nil, confirmErr
		}
	}

	// Capture client by reference so the step-up handler can use it after creation.
	// The closure is not invoked until after NewAPIClient returns, so client is always set.
	var client *APIClient
	cfg.OnUnauthorized = func() (*APIClient, error) {
		// Fallback uses the mTLS banner gate (printed in NewAPIClient), not
		// another confirmation prompt — confirmation was already obtained above.
		return resolveBundleClient("", tlsInsecure, serverName)
	}
	// A stored session is Basic: an assurance-level challenge names --bundle as the
	// remedy (sessionStepUp); a presence challenge still runs the presence relay.
	cfg.OnStepUpRequired = sessionStepUp(func(wwwAuthenticate, method, path string, bodyBytes []byte) (string, error) {
		return defaultStepUpHandler(client)(wwwAuthenticate, method, path, bodyBytes)
	})
	client, err = NewAPIClient(cfg)
	return client, err
}

// resolveAuthenticatorClient returns the client of the named authenticator's web
// session. The credential refusals and the registered record come first, before any
// network call or keychain read; then the stored session is reused when it is usable,
// else a login runs and its session is stored. When it cannot be stored the session is
// kept for this command only and ended when the command finishes (see
// sessionNotStored).
func resolveAuthenticatorClient(name, apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	ctx := context.Background()
	// Callers pass their own flag value (some a constant false): the environment's
	// TLS-skip request is refused here too.
	session, err := openAuthenticatorSession(ctx, name, apiURL, tlsInsecureRequested(tlsInsecure), serverName)
	if err != nil {
		return nil, err
	}
	client, err := session.open(ctx)
	if err != nil {
		return nil, err
	}
	// The session answers presence challenges itself with the same authenticator, so
	// a guarded request never needs a browser or a human.
	auth, err := session.authenticator()
	if err != nil {
		return nil, err
	}
	client.onStepUpRequired = authenticatorStepUpHandler(client, auth)
	return client, nil
}

// errNoCredential is returned when neither an active session nor an admin mTLS bundle
// can be resolved. The cfg CLI accepts only those two credentials — API-key
// authentication was removed as a silent downgrade path (Issue #3688): a caller whose
// bundle was missing or whose session had expired used to fall through to
// CFGMS_API_KEY transparently and the command would still succeed. Automation that
// exported CFGMS_API_KEY should export CFGMS_ADMIN_BUNDLE instead.
var errNoCredential = fmt.Errorf("no credential found: provide an admin mTLS bundle (--bundle, CFGMS_ADMIN_BUNDLE, or the default bundle path) or an active session (run 'cfg connect' first)")

// requireSessionOrBundleClient resolves a client via resolveSessionOrBundleClient and
// fails explicitly with errNoCredential when neither a session nor a bundle credential
// is available, instead of silently falling back to a weaker credential.
func requireSessionOrBundleClient(apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	client, err := resolveSessionOrBundleClient(apiURL, tlsInsecure, serverName)
	if err != nil {
		if selectedAuthenticator() != "" {
			return nil, fmt.Errorf("authenticator login failed: %w", err)
		}
		// A stored session that cannot be used is no bundle failure: say it as it is.
		var unusable *sessionKeyUnusableError
		if errors.As(err, &unusable) {
			return nil, err
		}
		return nil, fmt.Errorf("bundle lookup failed: %w", err)
	}
	if client == nil {
		return nil, errNoCredential
	}
	return client, nil
}

// findBundlePath returns the admin bundle file to use. A bundle the operator named
// (--bundle, then CFGMS_ADMIN_BUNDLE) is the only candidate: when it is missing the
// lookup fails and never continues to another bundle. The default paths are used only
// when no bundle is named; ("", nil) means none exists there.
func findBundlePath(bundleEnvVal string) (string, error) {
	if named, source := namedBundlePath(bundleEnvVal); named != "" {
		return statNamedBundle(named, source)
	}
	return findDefaultBundlePath()
}

// namedBundlePath returns the bundle the operator named and where it was named.
// An empty CFGMS_ADMIN_BUNDLE is an opt-out handled by the callers.
func namedBundlePath(bundleEnvVal string) (path, source string) {
	if bundlePath != "" {
		return bundlePath, "--bundle"
	}
	if bundleEnvVal != "" {
		return bundleEnvVal, "CFGMS_ADMIN_BUNDLE"
	}
	return "", ""
}

// statNamedBundle confirms the named bundle exists. The path comes from the operator's
// flag or environment and may hold control characters, so it is sanitized in the error,
// including the OS error text, which repeats the path.
func statNamedBundle(path, source string) (string, error) {
	// #nosec G703 -- the path is the operator's explicit CLI/env choice for this local
	// administrative CLI; it does not serve remote input.
	_, statErr := os.Stat(path)
	if statErr == nil {
		return path, nil
	}
	if os.IsNotExist(statErr) {
		return "", fmt.Errorf("admin bundle named by %s not found: %s", source, logging.SanitizeLogValue(path))
	}
	return "", fmt.Errorf("cannot access admin bundle named by %s: %s", source, logging.SanitizeLogValue(statErr.Error()))
}

// findDefaultBundlePath returns the first existing bundle among the user config path and
// the system path, or ("", nil) when neither exists.
func findDefaultBundlePath() (string, error) {
	var candidates []string

	// User config dir: ~/.config/cfgms/admin.bundle.yaml (or OS equivalent)
	if configDir, err := userConfigDirFn(); err == nil {
		candidates = append(candidates, filepath.Join(configDir, "cfgms", "admin.bundle.yaml"))
	}

	// System path: /etc/cfgms/admin.bundle.yaml (Linux/macOS) or %ProgramData%\cfgms\... (Windows)
	candidates = append(candidates, systemBundlePathFn())

	for i, p := range candidates {
		// #nosec G703 -- candidates are the invoking user's config dir and the system
		// config path of this local administrative CLI.
		if _, statErr := os.Stat(p); statErr == nil {
			// The system path sits in a location other local users may be able
			// to write; refuse a bundle that is not owned and guarded by admins
			// rather than presenting requests to an attacker-chosen controller.
			if runtime.GOOS == "windows" && i == len(candidates)-1 {
				if verr := security.VerifyAdminOnlyPath(p); verr != nil {
					return "", fmt.Errorf("system admin bundle %s is not admin-only: %w", p, verr)
				}
			}
			return p, nil
		} else if !os.IsNotExist(statErr) {
			// Surfacing non-NotExist errors (e.g., permission denied) is intentional
			return "", fmt.Errorf("cannot access bundle file: %w", statErr)
		}
	}

	return "", nil
}

// escapeControl renders control characters (C0, C1, DEL, including ESC, tab and
// newline) as visible \xNN / \uNNNN escapes. Strings from a device are
// untrusted, so they must not reach the terminal raw.
func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x100 && unicode.IsControl(r):
			fmt.Fprintf(&b, "\\x%02x", r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
