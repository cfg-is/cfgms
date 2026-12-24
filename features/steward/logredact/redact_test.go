// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/session"
)

func random(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// password has no shape, and characters that every escaping changes.
func password(t testing.TB) string {
	return "p@ss w/rd+?&\"<" + hex.EncodeToString(random(t, 8)) + ">\\é"
}

func TestRegisteredValuesInEveryForm(t *testing.T) {
	secret := password(t)
	r := New()
	r.AddSecret(secret)
	quoted, err := json.Marshal(secret)
	require.NoError(t, err)

	forms := map[string]string{
		"raw":          secret,
		"query":        url.QueryEscape(secret),
		"path":         url.PathEscape(secret),
		"query lower":  percentEscape.ReplaceAllStringFunc(url.QueryEscape(secret), strings.ToLower),
		"json":         string(quoted),
		"go quoted":    strconv.Quote(secret),
		"base64":       base64.StdEncoding.EncodeToString([]byte(secret)),
		"base64 url":   base64.URLEncoding.EncodeToString([]byte(secret)),
		"base64 raw":   base64.RawStdEncoding.EncodeToString([]byte(secret)),
		"base64 rawu":  base64.RawURLEncoding.EncodeToString([]byte(secret)),
		"echoed line":  base64.StdEncoding.EncodeToString([]byte(secret + "\n")),
		"inside 1":     base64.StdEncoding.EncodeToString([]byte("u:" + secret)),
		"inside 2":     base64.StdEncoding.EncodeToString([]byte("user:" + secret + ":tail")),
		"inside 3":     base64.URLEncoding.EncodeToString([]byte("abc" + secret)),
		"inside words": "x" + secret + "y",
	}
	for name, form := range forms {
		got := r.String("before " + form + " after")
		assert.True(t, strings.HasPrefix(got, "before "), "%s: %s", name, got)
		assert.True(t, strings.HasSuffix(got, " after"), "%s: %s", name, got)
		assert.Contains(t, got, Placeholder, name)
		assert.Less(t, len(got), len("before  after")+len(Placeholder)+16, "%s: %s", name, got)
	}
}

func TestMultiLineValueAfterALogSanitizer(t *testing.T) {
	secret := "first-" + hex.EncodeToString(random(t, 8)) + "\nsecond-" + hex.EncodeToString(random(t, 8))
	r := New()
	r.AddSecret(secret)
	assert.Equal(t, "got "+Placeholder, r.String("got "+logging.SanitizeLogValue(secret)))
}

func TestOverlappingValuesLeaveNothing(t *testing.T) {
	r := New()
	r.AddSecret("abcdefgh")
	r.AddSecret("efghijkl")
	r.AddSecret("cdefgh")
	assert.Equal(t, "<"+Placeholder+">", r.String("<abcdefghijkl>"))
	assert.Equal(t, "<"+Placeholder+">", r.String("<abcdefghabcdefgh>"))
}

func TestShortAndOldValues(t *testing.T) {
	r := New()
	r.AddSecret("abcde")
	r.AddSecret("      ")
	r.AddSecret(strings.Repeat("z", maxSecretLength+1))
	assert.Equal(t, "abcde      zzzzzzz", r.String("abcde      zzzzzzz"))

	value := func(i int) string { return fmt.Sprintf("value-number-%04d", i) }
	for i := range MaxSecrets {
		r.AddSecret(value(i))
	}
	r.AddSecret(value(0)) // newest again
	r.AddSecret(value(MaxSecrets))
	assert.Equal(t, Placeholder, r.String(value(0)))
	assert.Equal(t, value(1), r.String(value(1)), "the oldest was dropped")
	assert.Equal(t, Placeholder, r.String(value(MaxSecrets)))
}

func TestShapes(t *testing.T) {
	registrationToken, err := registration.GenerateToken()
	require.NoError(t, err)
	sessionToken, err := session.GenerateToken()
	require.NoError(t, err)
	for !strings.ContainsAny(sessionToken, "0123456789") {
		sessionToken, err = session.GenerateToken()
		require.NoError(t, err)
	}
	apiKey := base64.URLEncoding.EncodeToString(random(t, 32))
	grant := "cfgag_" + hex.EncodeToString(random(t, 8)) + "_" + base64.RawURLEncoding.EncodeToString(random(t, 32))
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(random(t, 64))
	opaque := "Ab1" + hex.EncodeToString(random(t, 12))
	basic := base64.StdEncoding.EncodeToString([]byte("user:" + hex.EncodeToString(random(t, 6))))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	block := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	body := strings.Split(block, "\n")[1]

	cases := map[string]struct{ in, secret string }{
		"pem":             {"loaded " + block + " done", body},
		"pem sanitized":   {"loaded " + logging.SanitizeLogValue(block), body},
		"pem escaped":     {"loaded " + strings.ReplaceAll(block, "\n", `\n`), body},
		"pem unfinished":  {"loaded " + block[:len(block)-40], body[:40]},
		"bearer":          {"header was Bearer " + opaque + " (rejected)", opaque},
		"bearer short":    {"sent bearer a1b2c3", "a1b2c3"},
		"basic":           {"sent Basic " + basic, basic},
		"dpop":            {"sent DPoP " + opaque, opaque},
		"jwt":             {"assertion " + jwt + " expired", jwt[len(jwt)-40:]},
		"url password":    {"dial https://admin:" + opaque + "@host.test:8443/x failed", opaque},
		"url token":       {"clone https://" + opaque + "@host.test/r", opaque},
		"url at password": {"dial postgres://u:a@" + opaque + "@db/x", opaque},
		"registration":    {"using " + registrationToken + " now", registrationToken},
		"regtoken arg":    {"args [--regtoken " + registrationToken + "]", registrationToken},
		"regtoken line":   {"file holds " + registrationToken + "_", registrationToken},
		"session":         {"cookie " + sessionToken + " rejected", sessionToken},
		"session line":    {"got _" + sessionToken + "_", sessionToken},
		"api key":         {"header " + apiKey + " rejected", apiKey},
		"grant":           {"using " + grant, grant[25:]},
		"audit pair":      {"password=" + opaque, opaque},
		"audit header":    {"Authorization: " + opaque, opaque},
		"audit json":      {`body {"client_secret":"` + opaque + `"}`, opaque},
		"audit in error":  {"registration token: read x: password=" + opaque, opaque},
		"audit one word":  {"registration token: " + opaque, opaque},
		"audit words":     {"password: correct horse " + opaque, opaque},
	}
	r := New()
	for name, c := range cases {
		got := r.String(c.in)
		assert.NotContains(t, got, c.secret, "%s: %s", name, got)
		assert.Contains(t, got, Placeholder, name)
	}
}

// Messages from the steward's own code, and the identifiers it logs.
func TestOrdinaryTextStays(t *testing.T) {
	sha := hex.EncodeToString(random(t, 32))
	steward := "steward-" + hex.EncodeToString(random(t, 16))
	r := New()
	r.AddSecret(password(t))
	for _, s := range []string{
		"Broken-trust re-key failed; will retry",
		"Controller has no record of this device; registering with the configured token",
		"Device key is unusable but re-registration is not allowed",
		"Using registration token for auto-registration (gRPC transport mode)",
		"Removed the registration token from the service definition",
		"Failed to create steward secret store; offline-queue key will not persist",
		"authority conflict: two modules own the same kind — kind will be skipped",
		"failed to read registration token: open /etc/cfgms/regtoken: no such file or directory",
		"failed to read registration token: unexpected EOF",
		"reconnect with new credentials: rpc error: code = Unavailable desc = connection refused",
		"failed to initialise offline-queue encryption key: permission denied",
		"failed to decode persisted steward private key: illegal base64 data at input byte 4",
		"parse webauthn credential public key: asn1: structure error",
		"basic configuration applied; bearer authentication is not used",
		"Basic realm not offered",
		"module hash sha256:" + sha + " verified",
		"checksum " + sha,
		"tenant root/msp-a/client-1 steward " + steward + " id 3f2b8c1e-9a4d-4e7b-8c2a-1f0e9d8c7b6a",
		"version v0.9.12-rc1+build.45 on linux/amd64 at /opt/cfgms/bin/cfgms-steward",
		"open C:\\ProgramData\\CFGMS\\logs\\steward-2026-01-01.log: Access is denied.",
		"clone https://git.example.test/acme-corp/repo.git and ssh://git@host.test/r failed",
		"TestSomeVeryLongGoIdentifierNameThatGoesOnAndOnForever",
		"x509: certificate signed by unknown authority",
	} {
		assert.Equal(t, s, r.String(s))
	}
}

type named struct{ text string }

func (n *named) String() string { return n.text }

func TestFieldsAndAny(t *testing.T) {
	secret := password(t)
	other := hex.EncodeToString(random(t, 16))
	r := New()
	r.AddSecret(secret)

	assert.Nil(t, r.Fields(nil))
	assert.Nil(t, r.Any(nil))
	in := map[string]string{"api_key": other, "detail": "x=" + secret, "steward_id": "steward-1"}
	assert.Equal(t, map[string]string{"api_key": Placeholder, "detail": "x=" + Placeholder, "steward_id": "steward-1"}, r.Fields(in))
	assert.Equal(t, other, in["api_key"], "the input is not changed")

	var nilNamed *named
	cycle := map[string]any{}
	cycle["self"] = cycle
	loop := &struct{ Next any }{}
	loop.Next = loop
	got := r.Any(map[string]interface{}{
		"error":    fmt.Errorf("wrap: %w", errors.New("bad "+secret)),
		"stringer": &named{secret},
		"nil ptr":  nilNamed,
		"nil":      nil,
		"count":    3,
		"ok":       true,
		"bytes":    []byte(secret),
		"token":    map[string]any{"a": other},
		"nested":   map[string]any{"password": other, "deep": map[string]string{"note": secret}},
		"list":     []any{secret, errors.New(secret), map[string]any{"secret": other}, 4},
		"errors":   []error{errors.New("first " + secret)},
		"struct":   struct{ Password, Name string }{other, secret},
		"empty":    map[string]any{},
		"cycle":    cycle,
		"loop":     loop,
		"func":     func() {},
		secret:     "as a key",
	})
	for key, value := range got {
		assert.NotContains(t, key+value, secret, key)
		assert.NotContains(t, value, other, key)
	}
	assert.Equal(t, "wrap: bad "+Placeholder, got["error"])
	assert.Equal(t, Placeholder, got["stringer"])
	assert.Equal(t, "<nil>", got["nil ptr"])
	assert.Equal(t, "<nil>", got["nil"])
	assert.Equal(t, "3", got["count"])
	assert.Equal(t, "true", got["ok"])
	assert.Equal(t, Placeholder, got["token"])
	assert.Equal(t, Placeholder, got["nested.password"])
	assert.Equal(t, Placeholder, got["nested.deep.note"])
	assert.JSONEq(t, `["[REDACTED]","[REDACTED]",{"secret":"[REDACTED]"},"4"]`, got["list"])
	assert.JSONEq(t, `["first [REDACTED]"]`, got["errors"])
	assert.Equal(t, Placeholder, got["struct.Password"])
	assert.Equal(t, Placeholder, got["struct.Name"])
	assert.Equal(t, "{}", got["empty"])
	assert.Equal(t, "as a key", got[Placeholder])
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 30 {
				value := fmt.Sprintf("value-%d-%d", g, i)
				r.AddSecret(value)
				assert.Equal(t, Placeholder, r.String(value))
				r.Any(map[string]interface{}{"k": value})
			}
		})
	}
	wg.Wait()
}

func BenchmarkString(b *testing.B) {
	r := New()
	for range 50 {
		r.AddSecret(base64.RawStdEncoding.EncodeToString(random(b, 24)) + "!")
	}
	message := "Failed to apply resource: module package returned exit status 1 while installing vendor-a-agent 4.12.0 on steward-0123456789abcdef; see /var/log/cfgms/steward.log for the full output of this run"
	message = (message + strings.Repeat(" .", 100))[:200]
	require.Equal(b, message, r.String(message))
	b.SetBytes(int64(len(message)))
	b.ReportAllocs()
	var sink bytes.Buffer
	for b.Loop() {
		sink.Reset()
		sink.WriteString(r.String(message))
	}
}

// The quick test ahead of the audit pattern must not hide a match from it.
func TestKeyRulesBehindTheQuickTest(t *testing.T) {
	r := New()
	for _, s := range []string{"PASSWORD=hunter22", "Auth: abc123def", "naïve paſſword=hunter22"} {
		assert.Contains(t, r.String(s), Placeholder, s)
	}
}
