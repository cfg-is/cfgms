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
	mathrand "math/rand/v2"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/audit"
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
		"two schemes":     {"tried Basic Bearer " + opaque, opaque},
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

// inString is s as it stands inside a JSON string.
func inString(t testing.TB, s string) string {
	t.Helper()
	quoted, err := json.Marshal(s)
	require.NoError(t, err)
	return string(quoted[1 : len(quoted)-1])
}

func TestEscapedJSON(t *testing.T) {
	secret := "made up, \"" + hex.EncodeToString(random(t, 8)) + `\` + "\" tail" + hex.EncodeToString(random(t, 4)) + `\`
	body, err := json.Marshal(map[string]string{"api-key": secret, "password": secret, "user": "x"})
	require.NoError(t, err)
	want := `{"api-key":"[REDACTED]","password":"[REDACTED]","user":"x"}`
	r := New()
	text := string(body)
	for level := range 5 {
		assert.Equal(t, `body "`+want+`" refused`, r.String(`body "`+text+`" refused`), "level %d", level)
		text, want = inString(t, text), inString(t, want)
	}

	for in, want := range map[string]string{
		`{\"password\":\"made-up\"}`:                `{\"password\":\"[REDACTED]\"}`,
		`{\"password\" : \"made-up\", \"a\":1}`:     `{\"password\" : \"[REDACTED]\", \"a\":1}`,
		`{\"token\":12345678,\"a\":1}`:              `{\"token\":[REDACTED],\"a\":1}`,
		`{"password":"made-up"} was refused`:        `{"password":"[REDACTED]"} was refused`,
		`{'password': 'made, up'}`:                  `{'password': '[REDACTED]'}`,
		`X-Api-Key: made-up`:                        `X-Api-Key: [REDACTED]`,
		`{\"password\":\"made, up`:                  `{\"password\":\"[REDACTED]`,
		`{\"password\":\"made, up[truncated]`:       `{\"password\":\"[REDACTED]`,
		`{\"user\":\"x\",\"note\":\"no password\"}`: `{\"user\":\"x\",\"note\":\"no password\"}`,
	} {
		assert.Equal(t, want, r.String(in), in)
	}
}

func TestListsAndObjects(t *testing.T) {
	r := New()
	for in, want := range map[string]string{
		`{"token":["made-up","other, one"],"a":1}`:              `{"token":[REDACTED],"a":1}`,
		`{\"token\":[\"made]up\",\"b\"],\"a\":1}`:               `{\"token\":[REDACTED],\"a\":1}`,
		`{"password":{"old":"made}up","new":["b"]},"user":"x"}`: `{"password":[REDACTED],"user":"x"}`,
		`tokens=[made up] sent to 3 hosts, done`:                `tokens=[REDACTED], done`,
		`"token":["made-up","cut[truncated]`:                    `"token":[REDACTED]`,
		`{"token":[\\a,"b"],"c":1}`:                             `{"token":[REDACTED],"c":1}`,
	} {
		got := r.String(in)
		assert.Equal(t, want, got)
		assert.Equal(t, got, r.String(got), "twice")
	}
}

func TestCommasInUnquotedValues(t *testing.T) {
	r := New()
	for in, want := range map[string]string{
		"password=Xy,z9Qw":                 "password=[REDACTED]",
		"password=Xy,z9Qw, user x":         "password=[REDACTED], user x",
		"password=Xy,z9Qw\nnext, line":     "password=[REDACTED]\nnext, line",
		"password=a,user=b":                "password=[REDACTED],user=b",
		"password: a,b,user.name : b":      "password: [REDACTED],user.name : b",
		"password=a,token=b,user=c":        "password=[REDACTED],token=[REDACTED],user=c",
		`{\"token\":123,\"a\":1}`:          `{\"token\":[REDACTED],\"a\":1}`,
		`{"token":123,"a":1}`:              `{"token":[REDACTED],"a":1}`,
		"password=Xy,z9Qw=":                "password=[REDACTED]",
		"password=Xy,z9Qw== done":          "password=[REDACTED]",
		"password=,x":                      "password=[REDACTED]",
		"password=,":                       "password=[REDACTED]",
		"password= , x":                    "password= , x",
		"token: failed at 1,2, password=a": "token: failed at 1,2, password=[REDACTED]",
	} {
		got := r.String(in)
		assert.Equal(t, want, got, in)
		assert.Equal(t, got, r.String(got), "twice")
	}
}

func TestNameValuePairs(t *testing.T) {
	r := New()
	for in, want := range map[string]string{
		`{"Name":"db_password","Value":"made-up"}`:                    `{"Name":"db_password","Value":"[REDACTED]"}`,
		`{"value":"made-up","type":{"a":["}"]},"KEY":"api-key"}`:      `{"value":"[REDACTED]","type":{"a":["}"]},"KEY":"api-key"}`,
		`{"name" : "token", "x":1, "value" : 12345 }`:                 `{"name" : "token", "x":1, "value" : [REDACTED] }`,
		`{"name":"token","value":["a",{"b":"c"}],"x":1}`:              `{"name":"token","value":[REDACTED],"x":1}`,
		`{"name":"token","value":{"name":"token","value":"a"}}`:       `{"name":"token","value":[REDACTED]}`,
		`{"name":"env","value":{"name":"token","value":"a"}}`:         `{"name":"env","value":{"name":"token","value":"[REDACTED]"}}`,
		`{'name': 'token', 'value': 'a'}`:                             `{'name': 'token', 'value': '[REDACTED]'}`,
		`can't use a 5" disk: [{"name":"token","value":"a"}] refused`: `can't use a 5" disk: [{"name":"token","value":"[REDACTED]"}] refused`,
		`{it's 5" [{"name":"token","value":"a"}]}`:                    `{it's 5" [{"name":"token","value":"[REDACTED]"}]}`,
		`{"value":"a","name":"token"`:                                 `{"value":"[REDACTED]","name":"token"`,
		`{"name":"token","value":"a, b[truncated]`:                    `{"name":"token","value":"[REDACTED]`,
		`[{"name":"user","value":"x"},{"name":"token","value":"a"}]`:  `[{"name":"user","value":"x"},{"name":"token","value":"[REDACTED]"}]`,
	} {
		for level := range 4 {
			got := r.String(in)
			assert.Equal(t, want, got, "level %d", level)
			assert.Equal(t, got, r.String(got), "twice")
			in, want = `{"body":"`+inString(t, in)+`"}`, `{"body":"`+inString(t, want)+`"}`
			if strings.Contains(in, cutMark) || strings.Contains(in, "5") {
				break // not JSON: what the outer quotes hold ends elsewhere
			}
		}
	}
	for _, s := range []string{
		`{"name":"user","value":"x"}`,
		`{"name":"author","value":"x"}`,
		`{"name":"token"},{"value":"x"}`,
		`{"name":"token","of":{"value":"x"}}`,
		`{"value":"x","of":{"name":"token"}}`,
		`{"title":"token","value":"x"}`,
		`{"name":"token","values":"x"}`,
		`the token has a "name" and a "value" {}`,
	} {
		assert.Equal(t, s, r.String(s))
	}

	pair := map[string]any{"Name": "db_password", "Value": "made-up", "Type": "x"}
	type entry struct{ Key, Value string }
	got := r.Any(map[string]interface{}{
		"name": "api_key", "value": "made-up", "env": pair, "list": []any{pair, entry{"token", "made-up"}, entry{"user", "x"}},
	})
	assert.Equal(t, map[string]string{
		"name": "api_key", "value": Placeholder,
		"env.Name": "db_password", "env.Value": Placeholder, "env.Type": "x",
		"list": `[{"Name":"db_password","Type":"x","Value":"[REDACTED]"},{"Key":"token","Value":"[REDACTED]"},{"Key":"user","Value":"x"}]`,
	}, got)
	assert.Equal(t, got, r.Fields(got))
	assert.Equal(t, map[string]string{"key": "token", "Value": Placeholder},
		r.Fields(map[string]string{"key": "token", "Value": "made-up"}))
}

func TestCommandLines(t *testing.T) {
	r := New()
	for in, want := range map[string]string{
		`tool --password value`:                       `tool --password [REDACTED]`,
		`--api-key value --user x`:                    `--api-key [REDACTED] --user x`,
		`tool --api-key=value`:                        `tool --api-key=[REDACTED]`,
		`setup.exe -Password value -Name x`:           `setup.exe -Password [REDACTED] -Name x`,
		`setup.exe /password value /quiet`:            `setup.exe /password [REDACTED] /quiet`,
		`tool --password "two words" --user x`:        `tool --password "[REDACTED]" --user x`,
		`tool --password 'two "words' x`:              `tool --password '[REDACTED]' x`,
		`tool --password two\ words x`:                `tool --password [REDACTED] x`,
		`"cmd":"tool --token \"two words\" x"`:        `"cmd":"tool --token \"[REDACTED]\" x"`,
		`tool --password "two words, unfinished`:      `tool --password "[REDACTED]`,
		`args ["--password" "two words" "x"]`:         `args ["--password" "[REDACTED]" "x"]`,
		`["--password","two words","x"]`:              `["--password","[REDACTED]","x"]`,
		`[\"--password\",\"two words\",\"x\"]`:        `[\"--password\",\"[REDACTED]\",\"x\"]`,
		`tool --secret -9f3a2`:                        `tool --secret [REDACTED]`,
		"tool --secret \\\n  value -v":                "tool --secret \\\n  [REDACTED] -v",
		`-Password (ConvertTo-SecureString "x y") -v`: `-Password [REDACTED] -v`,
		`tool --password value, then --token other`:   `tool --password [REDACTED] then --token [REDACTED]`,
		`tool --password --token value`:               `tool --password --token [REDACTED]`,
	} {
		assert.Equal(t, want, r.String(in), in)
	}
	for _, s := range []string{
		"the password was changed",
		"token file missing",
		"password reset - token renewed",
		"tool --password --user x",
		"tool -Password -Name x",
		"setup.exe /password /quiet",
		"tool --password",
		"tool --password ",
		"the --token flag is required",
		"--password is required and --api-key must be set",
		`unknown option "--token" in the service definition`,
		"flag provided but not defined: -token\nUsage of tool",
		"tool --author someone --name x",
		"tool --user x --verbose value",
		"POST /token gave status 400",
		`Get "https://host.test/oauth/token": context deadline exceeded`,
		"open /etc/acme-corp/token now",
		"pre-password phase",
	} {
		assert.Equal(t, s, r.String(s))
	}
}

func TestCutText(t *testing.T) {
	secret := password(t)
	r := New()
	r.AddSecret(secret)
	const limit = 1024
	cutAfter := func(value string, keep int) string {
		return logging.SanitizeLogValue(strings.Repeat(". ", limit)[:limit-keep] + value + strings.Repeat(" .", limit))
	}
	for keep := minCutSecret; keep < len(secret); keep++ {
		got := r.String(cutAfter(secret, keep))
		assert.True(t, strings.HasSuffix(got, " "+Placeholder+cutMark) || strings.HasSuffix(got, "."+Placeholder+cutMark),
			"%d: %s", keep, got[limit-keep-8:])
	}
	quoted := strconv.Quote(secret)[1:]
	assert.NotContains(t, r.String(cutAfter(quoted, 20)), quoted[:4])
	assert.Equal(t, "a "+Placeholder+cutMark+" b", r.String("a "+secret[:9]+cutMark+" b"), "in the middle of a text")
	assert.Equal(t, "a "+secret[:3]+cutMark, r.String("a "+secret[:3]+cutMark), "too little to tell")
	assert.Equal(t, "a "+secret[:9], r.String("a "+secret[:9]), "not a cut text")

	overlapping := New()
	overlapping.AddSecret("abcdefgh")
	overlapping.AddSecret("efghijkl")
	assert.Equal(t, "<"+Placeholder+cutMark, overlapping.String("<abcdefghij"+cutMark))

	jwt := "eyJ" + base64.RawURLEncoding.EncodeToString(random(t, 12)) + ".eyJ" + hex.EncodeToString(random(t, 8))
	for name, token := range map[string]string{
		"session":      "aB3" + base64.RawURLEncoding.EncodeToString(random(t, 24)),
		"no digit":     "qWxZvKjPlMtR",
		"registration": "k7" + strings.ToLower(hex.EncodeToString(random(t, 8))),
		"letters":      strings.Repeat("kqzvx", 4),
		"grant":        "cfgag_" + hex.EncodeToString(random(t, 5)),
		"jwt":          jwt,
		"two words":    "Token12_" + hex.EncodeToString(random(t, 8)),
	} {
		got := r.String("using " + token + cutMark)
		assert.True(t, strings.HasSuffix(got, Placeholder+cutMark), "%s: %s", name, got)
		assert.NotContains(t, got, token[len(token)-8:], name)
	}

	scheme, user := "https://", "admin"
	assert.Equal(t, "dial "+scheme+Placeholder+cutMark, r.String("dial "+scheme+user+":m4de"+cutMark))
	for _, s := range []string{
		"failed to install the package" + cutMark,
		"see docs/steward-registration" + cutMark,
		"registration" + cutMark,
		"open /var/log/acme-corp/steward.log" + cutMark,
		"dial " + scheme + "host.test:84" + cutMark,
		"dial " + scheme + "[fe80::1]:84" + cutMark,
		"dial " + scheme + "host.te" + cutMark,
		"at 2026-01-01" + cutMark,
		"----------------" + cutMark,
		cutMark,
	} {
		assert.Equal(t, s, r.String(s))
	}
}

// Whatever pkg/audit removes from a text is removed here too.
func TestNoLessThanTheAuditRules(t *testing.T) {
	const value = "made-up-value"
	r := New()
	for _, key := range audit.RedactedKeys {
		for _, format := range []string{
			"%s=%s", "%s: %s", "x_%s_y = %s", `{"%s":"%s"}`, `"my_%s" : "a \"%s\""`, "%s:\n%s", "%s=a b %s,c", `%s="a, %s`,
		} {
			for _, name := range []string{key, strings.ToUpper(key)} {
				in := fmt.Sprintf(format, name, value)
				got := r.String(in)
				assert.Contains(t, got, Placeholder, in)
				assert.NotContains(t, got, value, in)
			}
		}
	}
	assert.Equal(t, map[string]string{"X-Api-Key": Placeholder}, r.Fields(map[string]string{"X-Api-Key": value}))
}

func TestPlaceholderIsNotASecret(t *testing.T) {
	r := New()
	r.AddSecret("REDACTED")
	r.AddSecret("truncated")
	assert.Equal(t, "password="+Placeholder, r.String("password=x"))
	assert.Equal(t, "a "+cutMark, r.String("a "+cutMark))
}

// An entry is redacted when it is stored and again when it is sent.
func TestRedactingTwice(t *testing.T) {
	const secret = "kmade-up-0a1b2c3d"
	r := New()
	r.AddSecret(secret)
	r.AddSecret(secret[8:] + "-more")
	parts := []string{
		"password", "Token", "api-key", "auth", "x", "--password", "-Token", "/secret", "--user", "open", "failed", "EOF",
		"=", ":", ": ", " ", " ", ",", "\n", `"`, `\"`, `\\\"`, `'`, `\`, "(", ")", "[", "]", "{", "}", "@", "/", ".", "_", "-",
		"://", "https://", "Bearer ", "Basic ", "eyJhbGci.eyJz.c2ln", "cfgag_ab12_xyz", cutMark, Placeholder,
		"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "aB3dE5fG7hJ9", "abcdefghijklmnopqrstuvwxyz",
		strings.Repeat("aB3-", 11)[:43], secret, secret[:6], secret[8:], "é",
		`{"name":"token",`, `"value":"x"`, `"Key":`, `"value":`, `{\"Value\":\"x\",\"key\":\"`, `,"`, "user=", "Xy,z9Qw=",
	}
	rng := mathrand.New(mathrand.NewPCG(7443, 1)) // #nosec G404 -- picks test inputs, the same in every run
	for range 5000 {
		var in strings.Builder
		for range 2 + rng.IntN(9) {
			in.WriteString(parts[rng.IntN(len(parts))])
		}
		once := r.String(in.String())
		require.Equal(t, once, r.String(once), "input %q", in.String())
	}

	fields := r.Any(map[string]interface{}{
		"list": []any{"password: x", map[string]any{"secret": "x", "b": `{"token":"x"}`}, "--token x", "y"},
		"body": `{"password":"x","a":"b"} refused`,
	})
	assert.Equal(t, fields, r.Fields(fields))
}

// 16 times the text must not take anywhere near 256 times as long. Each unit
// makes one of the scans start over many times.
func TestLinearTime(t *testing.T) {
	r := New()
	r.AddSecret("made-up-registered-value")
	took := func(unit string, size int) time.Duration {
		in := strings.Repeat(unit, size/len(unit)+1)
		start := time.Now()
		r.String(in)
		return time.Since(start)
	}
	const small = 8 << 10
	for _, unit := range []string{
		"token: failed x ", `token=\"`, "--token -a ", "--token (", "a://b:c@", "made-up-" + cutMark,
		`token=[\\`, `token=["`, "token=[a] ",
		"token: failed,x ", "token=a,b=", `{"name":"token","value":`, `{"value":["`, `{"value":"{`, `token{"a{'`, `{"token`, `:{'{\"`,
	} {
		// A pause of the machine makes a run longer, never shorter: the best of
		// several runs counts.
		short, long := took(unit, small), took(unit, 16*small)
		for attempt := 0; attempt < 20 && long >= 50*short; attempt++ {
			long = min(long, took(unit, 16*small))
		}
		assert.Less(t, long, 50*short, "%q", unit)
	}
}
