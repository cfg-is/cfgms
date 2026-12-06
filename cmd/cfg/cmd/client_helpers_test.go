// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	secretsinterfaces "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain wires systemBundlePathFn's default (lowest-priority) candidate to a
// generated admin mTLS bundle for the whole cmd test binary. API-key auth was
// removed from the cfg CLI (Issue #3688), so command tests that exercise a real
// get*Client() path now need SOME resolvable credential; most of them don't care
// which one, so a shared "system" bundle keeps every such test from having to wire
// its own. Tests that specifically exercise "no credential is available" override
// systemBundlePathFn (and userConfigDirFn, bundlePath, noBundle, CFGMS_ADMIN_BUNDLE)
// themselves and restore them via t.Cleanup, which shadows this default for their
// duration.
func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "cfg-cmd-test-bundle-*")
	if err != nil {
		panic(err)
	}

	// The bundle lives in an admin-only directory so the Windows system-path
	// owner/DACL check (security.VerifyAdminOnlyPath) accepts it; the call is a
	// no-op elsewhere.
	bundleDir := filepath.Join(tmpDir, "cfgms")
	if err := security.EnsureAdminOnlyDir(bundleDir); err != nil {
		panic(err)
	}
	if err := os.MkdirAll(bundleDir, 0700); err != nil {
		panic(err)
	}
	bundleFilePath := filepath.Join(bundleDir, "admin.bundle.yaml")
	b, err := buildTestAdminBundle("https://placeholder.local:9443")
	if err != nil {
		panic(err)
	}
	if err := certbundle.Write(bundleFilePath, b); err != nil {
		panic(err)
	}

	systemBundlePathFn = func() string { return bundleFilePath }

	// No test reaches the real OS keychain: the session store is unavailable unless a
	// test injects one (overrideSessionStore).
	sessionStoreFn = func() (secretsinterfaces.SecretStore, error) { return nil, nil }

	// No test reaches a real secure chip either: a session device key is a software key
	// unless a test installs a chip source (useDeviceKeyChips, useSimulatedTPMKeys).
	deviceKeyChips = nil

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func TestNewClientFromFlags_EmptyCACert_SystemPool(t *testing.T) {
	client, err := newClientFromFlags("https://example.com", "", false)
	require.NoError(t, err)
	require.NotNil(t, client)

	transport := client.httpClient.Transport.(*http.Transport)
	assert.Nil(t, transport.TLSClientConfig.RootCAs)
	assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewClientFromFlags_Insecure(t *testing.T) {
	client, err := newClientFromFlags("https://example.com", "", true)
	require.NoError(t, err)
	require.NotNil(t, client)

	transport := client.httpClient.Transport.(*http.Transport)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewClientFromFlags_ValidCACert(t *testing.T) {
	certPEM := generateTestCACert(t)

	tmpFile, err := os.CreateTemp(t.TempDir(), "ca-cert-*.pem")
	require.NoError(t, err)
	_, err = tmpFile.Write(certPEM)
	require.NoError(t, err)
	require.NoError(t, tmpFile.Close())

	client, err := newClientFromFlags("https://example.com", tmpFile.Name(), false)
	require.NoError(t, err)
	require.NotNil(t, client)

	transport := client.httpClient.Transport.(*http.Transport)
	assert.NotNil(t, transport.TLSClientConfig.RootCAs)
	assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewClientFromFlags_MissingCACertFile(t *testing.T) {
	client, err := newClientFromFlags("https://example.com", "/nonexistent/path/ca.pem", false)
	assert.Nil(t, client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read CA certificate")
}

// TestRequireTLSInsecureForSession covers the session-token confirmation gate
// (AC: --tls-insecure for session token path requires typed confirmation or env var).
func TestRequireTLSInsecureForSession(t *testing.T) {
	// Helper: override test hooks and restore them after each sub-test.
	withHooks := func(t *testing.T, tty bool, input string) *strings.Builder {
		t.Helper()
		var out strings.Builder
		origWriter := tlsInsecureWriter
		origReader := tlsInsecureReader
		origTTY := isTTYFn
		tlsInsecureWriter = &out
		tlsInsecureReader = strings.NewReader(input)
		isTTYFn = func() bool { return tty }
		t.Cleanup(func() {
			tlsInsecureWriter = origWriter
			tlsInsecureReader = origReader
			isTTYFn = origTTY
		})
		return &out
	}

	t.Run("TTY correct phrase succeeds", func(t *testing.T) {
		out := withHooks(t, true, "I understand the risk\n")
		err := requireTLSInsecureForSession()
		require.NoError(t, err)
		assert.Contains(t, out.String(), tlsInsecureSessionWarning)
		assert.Contains(t, out.String(), tlsInsecureConfirmPrompt)
	})

	t.Run("TTY wrong phrase returns error", func(t *testing.T) {
		withHooks(t, true, "yes\n")
		err := requireTLSInsecureForSession()
		require.Error(t, err)
		assert.Contains(t, err.Error(), tlsInsecureConfirmPhrase)
	})

	t.Run("TTY empty input returns error", func(t *testing.T) {
		withHooks(t, true, "\n")
		err := requireTLSInsecureForSession()
		require.Error(t, err)
	})

	t.Run("non-TTY without env var returns error", func(t *testing.T) {
		withHooks(t, false, "")
		t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "")
		err := requireTLSInsecureForSession()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "CFGMS_TLS_INSECURE_CONFIRM=yes")
	})

	t.Run("non-TTY with CFGMS_TLS_INSECURE_CONFIRM=yes succeeds", func(t *testing.T) {
		out := withHooks(t, false, "")
		t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "yes")
		err := requireTLSInsecureForSession()
		require.NoError(t, err)
		assert.Contains(t, out.String(), tlsInsecureSessionWarning)
	})

	t.Run("non-TTY with wrong env value returns error", func(t *testing.T) {
		withHooks(t, false, "")
		t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "true")
		err := requireTLSInsecureForSession()
		require.Error(t, err)
	})
}

// resolveSessionOrBundleClient routes to the authenticator login only when one is
// selected; otherwise the bearer/bundle behavior is unchanged.
func TestResolveSessionOrBundleClient_NoAuthenticatorSelectedKeepsBundleBehavior(t *testing.T) {
	orig := authenticatorSelection
	t.Cleanup(func() { authenticatorSelection = orig })
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")
	overrideSessionStore(t, newTestSessionStore())

	client, err := resolveSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	assert.Nil(t, client, "an empty CFGMS_ADMIN_BUNDLE opts out of bundle discovery, as before")

	_, err = requireSessionOrBundleClient("", false, "")
	assert.ErrorIs(t, err, errNoCredential)
}

// An authenticator failure is reported as one, not as a bundle lookup failure.
func TestRequireSessionOrBundleClient_AuthenticatorErrorsNameTheAuthenticator(t *testing.T) {
	origSel, origBundle := authenticatorSelection, bundlePath
	t.Cleanup(func() { authenticatorSelection, bundlePath = origSel, origBundle })
	authenticatorSelection = "agent-1"
	bundlePath = filepath.Join(t.TempDir(), "admin.bundle.yaml")

	client, err := requireSessionOrBundleClient("", false, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "authenticator login failed")
	assert.Contains(t, err.Error(), "provide exactly one credential")
	assert.NotContains(t, err.Error(), "bundle lookup failed")
}

// isolateBundleLookup clears every named bundle (--bundle, --no-bundle and
// CFGMS_ADMIN_BUNDLE, left unset), points the system path at a missing file instead of
// the TestMain bundle and the user config dir at a fresh directory, and returns the
// user-config bundle path, which it does not create.
func isolateBundleLookup(t *testing.T) string {
	t.Helper()
	origBundlePath, origNoBundle := bundlePath, noBundle
	origUserConfigDirFn, origSystemBundlePathFn := userConfigDirFn, systemBundlePathFn
	t.Cleanup(func() {
		bundlePath, noBundle = origBundlePath, origNoBundle
		userConfigDirFn, systemBundlePathFn = origUserConfigDirFn, origSystemBundlePathFn
	})
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")
	require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))

	bundlePath, noBundle = "", false
	configDir := t.TempDir()
	userConfigDirFn = func() (string, error) { return configDir, nil }
	missingSystem := filepath.Join(t.TempDir(), "no-system.bundle.yaml")
	systemBundlePathFn = func() string { return missingSystem }
	return filepath.Join(configDir, "cfgms", "admin.bundle.yaml")
}

// placeBundleFile creates path (and its directory) with placeholder content; the lookup
// only checks that a file exists.
func placeBundleFile(t *testing.T, path string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, os.WriteFile(path, []byte("bundle"), 0600))
	return path
}

func TestFindBundlePath_MissingFlagBundleIsAnError(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	bundlePath = filepath.Join(t.TempDir(), "missing.bundle.yaml")

	got, err := findBundlePath("")
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), bundlePath)
	assert.Contains(t, err.Error(), "--bundle")
}

func TestFindBundlePath_MissingEnvBundleIsAnError(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	missing := filepath.Join(t.TempDir(), "missing.bundle.yaml")

	got, err := findBundlePath(missing)
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), missing)
	assert.Contains(t, err.Error(), "CFGMS_ADMIN_BUNDLE")
}

func TestFindBundlePath_MissingFlagBundleDoesNotUseEnvBundle(t *testing.T) {
	isolateBundleLookup(t)
	envBundle := placeBundleFile(t, filepath.Join(t.TempDir(), "env.bundle.yaml"))
	bundlePath = filepath.Join(t.TempDir(), "missing.bundle.yaml")

	got, err := findBundlePath(envBundle)
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), bundlePath)
	assert.NotContains(t, err.Error(), envBundle)
}

func TestFindBundlePath_ExistingFlagBundleWins(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	envBundle := placeBundleFile(t, filepath.Join(t.TempDir(), "env.bundle.yaml"))
	bundlePath = placeBundleFile(t, filepath.Join(t.TempDir(), "flag.bundle.yaml"))

	got, err := findBundlePath(envBundle)
	require.NoError(t, err)
	assert.Equal(t, bundlePath, got)
}

func TestFindBundlePath_NamedBundleErrorSanitizesThePath(t *testing.T) {
	isolateBundleLookup(t)
	dir := t.TempDir()
	bundlePath = filepath.Join(dir, "evil\n\x1b[31mname.yaml")

	got, err := findBundlePath("")
	require.Error(t, err)
	assert.Empty(t, got)
	assert.NotContains(t, err.Error(), "\n")
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), dir)
	assert.Contains(t, err.Error(), "named by --bundle")
}

// A named path below a regular file is "not a directory" on Linux and macOS, which is
// not a not-found error: that branch must stop the lookup as well.
func TestFindBundlePath_NamedBundleThatCannotBeStatedIsAnError(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	notADir := placeBundleFile(t, filepath.Join(t.TempDir(), "plain-file"))
	bundlePath = filepath.Join(notADir, "admin.bundle.yaml")

	got, err := findBundlePath("")
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), "named by --bundle")
	assert.Contains(t, err.Error(), notADir)
}

func TestResolveBundleClient_ExplicitEmptyEnvStillOptsOut(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")

	client, err := resolveBundleClient("", false, "")
	require.NoError(t, err)
	assert.Nil(t, client)
}

// A --bundle path that does not exist shows that no file was looked at: the lookup
// would have answered "not found".
func TestResolveBundleClient_BundleFlagWithEmptyEnvRefused(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	bundlePath = filepath.Join(t.TempDir(), "missing.bundle.yaml")
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")

	client, err := resolveBundleClient("", false, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "--bundle")
	assert.Contains(t, err.Error(), "CFGMS_ADMIN_BUNDLE")
	assert.NotContains(t, err.Error(), "not found")
	assert.NotContains(t, err.Error(), bundlePath)
}

func TestResolveBundleClient_BundleFlagWithNoBundleRefused(t *testing.T) {
	placeBundleFile(t, isolateBundleLookup(t))
	bundlePath = placeBundleFile(t, filepath.Join(t.TempDir(), "flag.bundle.yaml"))
	noBundle = true

	client, err := resolveBundleClient("", false, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "--bundle")
	assert.Contains(t, err.Error(), "--no-bundle")
	assert.NotContains(t, err.Error(), bundlePath)
}

// The two refusal texts are part of the operator contract (the docs quote what they
// name), and only --bundle together with an opt-out is a conflict.
func TestRefuseBundleOptOutConflict(t *testing.T) {
	const (
		noBundleConflict = "--bundle cannot be combined with --no-bundle: provide exactly one"
		emptyEnvConflict = "--bundle cannot be combined with an empty CFGMS_ADMIN_BUNDLE, which opts out of bundles: unset CFGMS_ADMIN_BUNDLE or drop --bundle"
	)
	empty, named := "", "/named/by/env.bundle.yaml"
	cases := map[string]struct {
		bundleFlag   string
		noBundleFlag bool
		env          *string // nil leaves CFGMS_ADMIN_BUNDLE unset
		want         string  // "" means no refusal
	}{
		"bundle flag alone":                        {bundleFlag: "flag.bundle.yaml"},
		"bundle flag with a non-empty variable":    {bundleFlag: "flag.bundle.yaml", env: &named},
		"no-bundle alone":                          {noBundleFlag: true},
		"empty variable alone":                     {env: &empty},
		"no-bundle with the empty variable":        {noBundleFlag: true, env: &empty},
		"bundle flag with no-bundle":               {bundleFlag: "flag.bundle.yaml", noBundleFlag: true, want: noBundleConflict},
		"bundle flag with the empty variable":      {bundleFlag: "flag.bundle.yaml", env: &empty, want: emptyEnvConflict},
		"bundle flag with both opt-outs":           {bundleFlag: "flag.bundle.yaml", noBundleFlag: true, env: &empty, want: noBundleConflict},
		"bundle flag, no-bundle, a named variable": {bundleFlag: "flag.bundle.yaml", noBundleFlag: true, env: &named, want: noBundleConflict},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			isolateBundleLookup(t)
			bundlePath, noBundle = tc.bundleFlag, tc.noBundleFlag
			if tc.env != nil {
				t.Setenv("CFGMS_ADMIN_BUNDLE", *tc.env)
			}

			err := refuseBundleOptOutConflict()
			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.want)
		})
	}
}

// A stored session is usable here, and --bundle bypasses it: the conflict must not end
// in the no-credential error, whose text tells the operator to provide --bundle.
func TestRequireSessionOrBundleClient_BundleOptOutConflictNamesBoth(t *testing.T) {
	storedSessionWithIsolatedBundles(t)
	bundlePath = filepath.Join(t.TempDir(), "missing.bundle.yaml")
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")

	client, err := requireSessionOrBundleClient("", false, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.False(t, errors.Is(err, errNoCredential))
	assert.Contains(t, err.Error(), "--bundle")
	assert.Contains(t, err.Error(), "CFGMS_ADMIN_BUNDLE")
	assert.Contains(t, err.Error(), "cannot be combined")
}

// The client resolvers that do not go through requireSessionOrBundleClient have their
// own "no client" outcome (tenant and billing build a client with no credential). The
// conflict must reach the operator from each of them as an error, with a usable stored
// session present and a bundle at the default path.
func TestBundleOptOutConflict_RefusedByEveryClientResolver(t *testing.T) {
	resolvers := map[string]func() (*APIClient, error){
		"tenant":                 getTenantAPIClient,
		"billing":                getBillingAPIClient,
		"account":                getAccountClient,
		"credential containment": getCredentialContainmentAPIClient,
		"webauthn":               getWebAuthnClient,
	}
	optOuts := map[string]func(t *testing.T){
		"--no-bundle":        func(*testing.T) { noBundle = true },
		"CFGMS_ADMIN_BUNDLE": func(t *testing.T) { t.Setenv("CFGMS_ADMIN_BUNDLE", "") },
	}
	for resolverName, resolve := range resolvers {
		for optOutName, setOptOut := range optOuts {
			t.Run(resolverName+" with "+optOutName, func(t *testing.T) {
				_, userConfigBundle := storedSessionWithIsolatedBundles(t)
				generateTestBundleFile(t, userConfigBundle, "https://default-bundle.local:9443")
				t.Setenv("CFGMS_API_URL", "https://explicit-url.local:9443")
				bundlePath = filepath.Join(t.TempDir(), "missing.bundle.yaml")
				setOptOut(t)

				client, err := resolve()
				require.Error(t, err)
				assert.Nil(t, client)
				assert.Contains(t, err.Error(), "--bundle cannot be combined with")
				assert.Contains(t, err.Error(), optOutName)
			})
		}
	}
}

func TestFindBundlePath_DefaultPathsUnchanged(t *testing.T) {
	userBundle := placeBundleFile(t, isolateBundleLookup(t))

	// Windows refuses a system bundle outside an admin-only tree; a no-op elsewhere.
	systemDir := filepath.Join(t.TempDir(), "cfgms")
	require.NoError(t, security.EnsureAdminOnlyDir(systemDir))
	systemBundle := placeBundleFile(t, filepath.Join(systemDir, "admin.bundle.yaml"))
	systemBundlePathFn = func() string { return systemBundle }

	got, err := findBundlePath("")
	require.NoError(t, err)
	assert.Equal(t, userBundle, got, "the user config bundle comes before the system bundle")

	require.NoError(t, os.Remove(userBundle))
	got, err = findBundlePath("")
	require.NoError(t, err)
	assert.Equal(t, systemBundle, got)

	require.NoError(t, os.Remove(systemBundle))
	got, err = findBundlePath("")
	require.NoError(t, err)
	assert.Empty(t, got)
}

const (
	storedSessionToken         = "stored-session-token"
	storedSessionControllerURL = "https://session-controller.local:9443"
)

// storedSessionWithIsolatedBundles stores a valid person session with no authenticator selected and no
// bundle reachable; it returns the record and the user-config bundle path, which it does not create.
func storedSessionWithIsolatedBundles(t *testing.T) (rec *sessionRecord, userConfigBundle string) {
	t.Helper()
	origSelection := authenticatorSelection
	t.Cleanup(func() { authenticatorSelection = origSelection })
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	userConfigBundle = isolateBundleLookup(t)
	overrideSessionStore(t, newTestSessionStore())
	rec = &sessionRecord{
		Token:          storedSessionToken,
		SessionID:      "sess-stored",
		ControllerURL:  storedSessionControllerURL,
		ConnectionName: "stored",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	}
	bindTestSession(t, rec)
	return rec, userConfigBundle
}

func TestResolveSessionOrBundleClient_NonEmptyBundleEnvWinsOverStoredSession(t *testing.T) {
	rec, _ := storedSessionWithIsolatedBundles(t)
	envBundle := filepath.Join(t.TempDir(), "env.bundle.yaml")
	generateTestBundleFile(t, envBundle, "https://env-bundle.local:9443")
	t.Setenv("CFGMS_ADMIN_BUNDLE", envBundle)

	client, err := resolveSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.Empty(t, client.bearerToken)
	assert.Equal(t, "https://env-bundle.local:9443", client.baseURL)
	assert.NotEqual(t, rec.ControllerURL, client.baseURL)
}

func TestResolveSessionOrBundleClient_MissingBundleEnvIsErrorWithStoredSession(t *testing.T) {
	_, userConfigBundle := storedSessionWithIsolatedBundles(t)
	generateTestBundleFile(t, userConfigBundle, "https://default-bundle.local:9443")
	t.Setenv("CFGMS_ADMIN_BUNDLE", filepath.Join(t.TempDir(), "missing.bundle.yaml"))

	client, err := resolveSessionOrBundleClient("", false, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "named by CFGMS_ADMIN_BUNDLE")
}

func TestResolveSessionOrBundleClient_EmptyBundleEnvUsesStoredSession(t *testing.T) {
	rec, userConfigBundle := storedSessionWithIsolatedBundles(t)
	generateTestBundleFile(t, userConfigBundle, "https://default-bundle.local:9443")
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")

	client, err := resolveSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.True(t, client.holdsBearerSession())
	assert.Equal(t, rec.Token, client.sessionToken)
	assert.Equal(t, rec.ControllerURL, client.baseURL)
}

func TestResolveSessionOrBundleClient_BundleFlagsOverBundleEnv(t *testing.T) {
	storedSessionWithIsolatedBundles(t)
	envBundle := filepath.Join(t.TempDir(), "env.bundle.yaml")
	generateTestBundleFile(t, envBundle, "https://env-bundle.local:9443")
	flagBundle := filepath.Join(t.TempDir(), "flag.bundle.yaml")
	generateTestBundleFile(t, flagBundle, "https://flag-bundle.local:9443")
	t.Setenv("CFGMS_ADMIN_BUNDLE", envBundle)

	t.Run("bundle flag", func(t *testing.T) {
		bundlePath, noBundle = flagBundle, false

		client, err := resolveSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		require.NotNil(t, client)
		assert.Empty(t, client.bearerToken)
		assert.Equal(t, "https://flag-bundle.local:9443", client.baseURL)
	})

	t.Run("no-bundle flag", func(t *testing.T) {
		bundlePath, noBundle = "", true

		client, err := resolveSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		assert.Nil(t, client)
	})
}
