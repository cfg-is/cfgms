// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// Device-bound authenticator sessions (ADR-014 Amendment 1). Every test runs against
// the webLoginServer, which verifies each proof with the real dpop.Verify and refuses a
// session cookie without a valid proof from the session's key.

// keyItems returns the device key items in the fixture's session store, sorted.
func (f *webLoginFixture) keyItems() []string {
	f.sessions.mu.Lock()
	defer f.sessions.mu.Unlock()
	var items []string
	for k := range f.sessions.secrets {
		if strings.HasPrefix(k, deviceKeyItemPrefix) {
			items = append(items, k)
		}
	}
	sort.Strings(items)
	return items
}

// keyLostNotice is the notice of a stored session whose device key is gone.
func keyLostNotice(name, next string) string {
	return fmt.Sprintf("Notice: the stored session of authenticator %q cannot be used on this device "+
		"(its device key is missing or unusable); %s\n", name, next)
}

// finishesRefused returns the number of login finishes answered INVALID_DPOP_PROOF.
func (f *webLoginFixture) finishesRefused() int {
	var n int
	f.configure(func(s *webLoginServer) { n = s.finishRefused })
	return n
}

// allEqual reports whether every value in list is want (and list is not empty).
func allEqual(list []string, want string) bool {
	for _, v := range list {
		if v != want {
			return false
		}
	}
	return len(list) > 0
}

// A1: a command with an empty store logs in with a new key, stores the entry naming the
// key and one key item, and the controller bound the session to that key.
func TestAuthenticatorBinding_LoginBindsAndStoresKey(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())

	entry := f.storedEntry(t)
	require.NotNil(t, entry)
	require.NotEmpty(t, entry.KeyThumbprint)
	assert.Equal(t, deviceKeyAlgorithms[0], entry.KeyAlgorithm)
	assert.Equal(t, []string{deviceKeyItem(entry.KeyThumbprint)}, f.keyItems(), "exactly the key item the entry names")
	assert.Contains(t, f.storedRaw(), `"key_thumbprint"`)
	assert.Contains(t, f.storedRaw(), `"key_algorithm"`)

	item, err := f.sessions.GetSecret(context.Background(), deviceKeyItem(entry.KeyThumbprint))
	require.NoError(t, err)
	assert.False(t, strings.Contains(f.storedRaw(), item.Value), "the entry does not contain the private key")
	key, err := sessionDeviceKey(entry)
	require.NoError(t, err)
	assert.False(t, strings.Contains(f.storedRaw(), base64.RawURLEncoding.EncodeToString(key.pkcs8)), "nor in another encoding")

	assert.True(t, f.boundTo(entry.Token) == entry.KeyThumbprint, "the server bound the session to the entry's key")
	for _, path := range []string{webCSRFPath, webLoginBeginPath, webLoginFinishPath, webLoginCommandPath} {
		assert.True(t, allEqual(f.thumbprintsOf(path), entry.KeyThumbprint), "%s carried a proof from the key", path)
	}
	assertNoSecrets(t, append(f.secrets(), item.Value), out.all())
}

// A2: a second process builds its client from the stored entry and proves with the same
// key; the entry is not replaced.
func TestAuthenticatorBinding_SecondProcessUsesStoredKey(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	entry := f.storedEntry(t)

	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	require.NoError(t, probeRequest(io.Discard, client))
	assert.Equal(t, []string{entry.KeyThumbprint}, f.thumbprintsOf(webLoginCommandPath))
	assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
	assert.True(t, entry.CSRFToken == f.storedEntry(t).CSRFToken, "the entry still holds the same session")
	assert.Equal(t, entry.KeyThumbprint, f.storedEntry(t).KeyThumbprint, "rotation write-back keeps the key fields")
	assert.Equal(t, []string{deviceKeyItem(entry.KeyThumbprint)}, f.keyItems())
}

// A3: 30 sequential commands, then a fan-out on one client: every request is accepted
// with a proof that covered its own (rotating) cookie, zero 401.
func TestAuthenticatorBinding_RotationKeepsProofsValid(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	tp := f.storedEntry(t).KeyThumbprint
	for i := 0; i < 30; i++ {
		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
	}
	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	const workers, perWorker = 8, 5
	errs := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				errs <- probeRequest(io.Discard, client)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	got := f.thumbprintsOf(webLoginCommandPath)
	assert.Equal(t, 30+workers*perWorker, len(got), "every request was accepted with a proof")
	assert.True(t, allEqual(got, tp), "from the session's key")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
	assert.Equal(t, 1, f.count(webLoginFinishPath))
	assert.Equal(t, tp, f.storedEntry(t).KeyThumbprint)
}

// A4: adopting the session another process stored switches the key with the cookie: the
// next request is accepted with the other session's key, and no request mixed them.
func TestAuthenticatorBinding_AdoptingAnotherSessionSwitchesKey(t *testing.T) {
	t.Run("before the request", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		client := f.reuseClient(t)
		other := f.directSession(t)
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), other))

		require.NoError(t, probeRequest(io.Discard, client))
		require.NoError(t, probeRequest(io.Discard, client))
		assert.True(t, allEqual(f.thumbprintsOf(webLoginCommandPath), other.KeyThumbprint), "accepted with the other session's key")
		assert.Equal(t, 2, len(f.thumbprintsOf(webLoginCommandPath)))
		assert.Zero(t, f.unauthorizedCount(webLoginCommandPath), "no request mixed one session's cookie with the other's key")
		assert.True(t, client.holdsKey(&deviceKey{thumbprint: other.KeyThumbprint}))
	})
	t.Run("after a 401 (recovery)", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		client := f.reuseClient(t)
		own := f.storedEntry(t).KeyThumbprint
		other := f.directSession(t)
		f.replaceEntryBeforeNextCommand(t, other, true)

		require.NoError(t, probeRequest(io.Discard, client))
		assert.Equal(t, 1, f.unauthorizedCount(webLoginCommandPath), "only session 1's refusal")
		assert.Equal(t, 2, f.count(webLoginCommandPath))
		assert.Equal(t, []string{other.KeyThumbprint}, f.thumbprintsOf(webLoginCommandPath), "the re-send proved with session 2's key")
		assert.False(t, own == other.KeyThumbprint)
		assert.Equal(t, 2, f.count(webLoginFinishPath), "no login by this client")
	})
}

// A5: a stored entry whose key cannot be used is never sent: one notice, a new login
// replaces it, the old session gets no request and stays live, one key item remains.
func TestAuthenticatorBinding_UnusableKeyLogsInAgain(t *testing.T) {
	key := authenticatorSessionKey("agent-1")
	cases := map[string]func(t *testing.T, f *webLoginFixture, old *sessionRecord){
		"key item missing": func(t *testing.T, f *webLoginFixture, old *sessionRecord) {
			require.NoError(t, deleteDeviceKey(old.KeyThumbprint))
		},
		"entry written before binding": func(t *testing.T, f *webLoginFixture, old *sessionRecord) {
			require.NoError(t, deleteDeviceKey(old.KeyThumbprint))
			stripped := *old
			stripped.KeyThumbprint, stripped.KeyAlgorithm = "", ""
			require.NoError(t, storeSessionRecord(key, &stripped))
		},
		"key item holds another key": func(t *testing.T, f *webLoginFixture, old *sessionRecord) {
			another := newTestDeviceKey(t)
			require.NoError(t, f.sessions.StoreSecret(context.Background(), &interfaces.SecretRequest{
				Key: deviceKeyItem(old.KeyThumbprint), Value: base64.StdEncoding.EncodeToString(another.pkcs8),
			}))
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			f.cfgLogin(t)
			old := f.storedEntry(t)
			arrange(t, f, old)

			out, err := runProbeCommand(t, "")
			require.NoError(t, err, out.all())
			assert.Equal(t, 1, strings.Count(out.warn, keyLostNotice(f.name, "logging in again")), "the notice, once")
			assert.Equal(t, 2, f.count(webLoginFinishPath), "a new login")
			assert.Zero(t, f.count(webLogoutPath), "the old session cannot be logged out")
			for _, c := range f.cookiesOf(&f.commandCookie) {
				assert.False(t, c == old.Token, "no request carried the old session's cookie")
			}
			assert.True(t, f.csrfOfCookie(old.Token) == old.CSRFToken, "the old session is still live on the controller")
			entry := f.storedEntry(t)
			assert.False(t, entry.CSRFToken == old.CSRFToken, "the entry holds the new session")
			assert.Equal(t, []string{deviceKeyItem(entry.KeyThumbprint)}, f.keyItems(), "exactly one key item: the new one")
			assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
			assertNoSecrets(t, f.secrets(), out.all())
		})
	}
}

// A6: another process stores a session whose key item is missing: this client keeps its
// own healthy session and key, and the entry is not overwritten.
func TestAuthenticatorBinding_NeverAdoptsSessionWithoutKey(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	client := f.reuseClient(t)
	own := f.storedEntry(t).KeyThumbprint
	other := f.directSession(t)
	require.NoError(t, deleteDeviceKey(other.KeyThumbprint))
	require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), other))
	stored := f.storedRaw()

	require.NoError(t, probeRequest(io.Discard, client))
	require.NoError(t, probeRequest(io.Discard, client))
	assert.Equal(t, []string{own, own}, f.thumbprintsOf(webLoginCommandPath), "the client's own key")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
	assert.True(t, stored == f.storedRaw(), "the other entry is unchanged")
	assert.Equal(t, 2, f.count(webLoginFinishPath), "no login by this client")
}

// A7: without a keychain the key lives in memory: login, command and the logout at the
// end of the command all prove with that key; nothing is stored.
func TestAuthenticatorBinding_NoKeychainKeyInMemory(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, nil)
	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Contains(t, out.warn, keychainUnavailableNotice(f.name))

	finish := f.thumbprintsOf(webLoginFinishPath)
	require.Equal(t, 1, len(finish))
	assert.Equal(t, finish, f.thumbprintsOf(webLoginCommandPath), "the command proved with the login's key")
	assert.Equal(t, finish, f.thumbprintsOf(webLogoutPath), "the logout at command end proved with it too")
	assert.Equal(t, []bool{true}, f.logoutCSRFs())
	f.sessions.mu.Lock()
	assert.Empty(t, f.sessions.secrets, "nothing stored")
	f.sessions.mu.Unlock()
}

// A8: `cfg disconnect --authenticator` logs out with a proof from the stored key, or,
// when the key cannot be used, sends nothing and removes entry and key item.
func TestAuthenticatorBinding_Disconnect(t *testing.T) {
	disconnect := func(t *testing.T, f *webLoginFixture) (captured, error) {
		t.Helper()
		authenticatorSelection = ""
		return runRoot(t, "disconnect", "--authenticator", f.name)
	}
	t.Run("usable key", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)
		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Equal(t, []string{entry.KeyThumbprint}, f.thumbprintsOf(webLogoutPath))
		assert.True(t, f.isRevoked(entry.Token))
		assert.Nil(t, f.storedEntry(t))
		assert.Empty(t, f.keyItems())
	})
	unusable := map[string]func(t *testing.T, f *webLoginFixture, old *sessionRecord){
		"key item missing": func(t *testing.T, _ *webLoginFixture, old *sessionRecord) {
			require.NoError(t, deleteDeviceKey(old.KeyThumbprint))
		},
		"key item holds another key": func(t *testing.T, f *webLoginFixture, old *sessionRecord) {
			require.NoError(t, f.sessions.StoreSecret(context.Background(), &interfaces.SecretRequest{
				Key: deviceKeyItem(old.KeyThumbprint), Value: base64.StdEncoding.EncodeToString(newTestDeviceKey(t).pkcs8),
			}))
		},
	}
	for name, arrange := range unusable {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			f.cfgLogin(t)
			old := f.storedEntry(t)
			arrange(t, f, old)
			before, _, _ := f.stats()

			out, err := disconnect(t, f)
			require.NoError(t, err, out.all())
			after, _, _ := f.stats()
			assert.Equal(t, before, after, "no request")
			assert.Equal(t, 1, strings.Count(out.warn,
				keyLostNotice(f.name, "it is removed here, and the session on the controller ends at its expiry")))
			assert.Nil(t, f.storedEntry(t))
			assert.Empty(t, f.keyItems())
			assertNoSecrets(t, f.secrets(), out.all())
		})
	}
}

// A9: a controller that accepts only ES256 refuses the ES384 proof at finish; the login
// is repeated with an ES256 key and the entry names it.
func TestAuthenticatorBinding_AlgorithmFallback(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.verifier.setAlgorithms(dpop.AlgES256)
	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	entry := f.storedEntry(t)
	assert.Equal(t, dpop.AlgES256, entry.KeyAlgorithm)
	assert.Equal(t, 1, f.finishesRefused(), "one refused finish")
	assert.Equal(t, 2, f.count(webLoginFinishPath), "and one accepted")
	assert.Equal(t, []string{deviceKeyItem(entry.KeyThumbprint)}, f.keyItems())
	assert.Equal(t, []string{entry.KeyThumbprint}, f.thumbprintsOf(webLoginCommandPath))
}

// A10: a controller clock 10 minutes ahead: the login learns the offset from Date, the
// entry keeps it, and a second process proves on the controller's time at once.
func TestAuthenticatorBinding_ClockOffsetStored(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.verifier.setSkew(10 * time.Minute)
	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	offset := f.storedEntry(t).ClockOffsetMS
	assert.InDelta(t, 600000, offset, 3000, "the stored clock offset")

	commands := f.count(webLoginCommandPath)
	out, err = runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Equal(t, commands+1, f.count(webLoginCommandPath), "no retried request")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
	assert.Equal(t, 1, f.count(webLoginFinishPath))
	assert.InDelta(t, 600000, f.storedEntry(t).ClockOffsetMS, 3000, "write-back keeps the offset")
}
