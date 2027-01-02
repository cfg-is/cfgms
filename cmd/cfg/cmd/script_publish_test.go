// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

const publishTestContent = "#!/bin/bash\necho marker-of-the-content\n"

// publishRun is one run of cfg script publish through the root command.
type publishRun struct{ stdout, stderr string }

// resetScriptPublishFlags puts every flag of cfg script publish back to its default: the
// command is a package-level singleton, so one run's flags would count in the next.
func resetScriptPublishFlags() {
	scriptPublishCmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if list, ok := f.Value.(pflag.SliceValue); ok {
			_ = list.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	})
	output = "text"
}

// runScriptPublishCommand runs `cfg script publish <args...>` and returns the two streams.
func runScriptPublishCommand(t *testing.T, args ...string) (publishRun, error) {
	t.Helper()
	resetScriptPublishFlags()
	t.Cleanup(resetScriptPublishFlags)
	stdout, stderr, err := executeAccountCommandSplit(t, append([]string{"script", "publish"}, args...)...)
	return publishRun{stdout, stderr}, err
}

// scriptPublishServer answers the publish route with status and body and keeps what was sent.
type scriptPublishServer struct {
	*httptest.Server
	apiKeyRequests
}

func newScriptPublishServer(t *testing.T, status int, body string) *scriptPublishServer {
	t.Helper()
	s := &scriptPublishServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.record(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func publishedBody(id, version string, created bool) string {
	return fmt.Sprintf(`{"data":{"script_id":%q,"version":%q,"content_hash":"content-hash-1","approval_hash":"approval-hash-1","created":%t}}`,
		id, version, created)
}

func writePublishFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	return writeScriptFile(t, t.TempDir(), name, string(data))
}

// signPublishFile signs file as 'cfg script sign' does and returns the signature flags of the
// publish and the raw signature.
func signPublishFile(t *testing.T, file, algorithm string) (flags []string, sig []byte) {
	t.Helper()
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P384())
	require.NoError(t, signScript(file, writePrivKeyPEM(t, dir, key), algorithm))
	sig, err := os.ReadFile(file + ".sig")
	require.NoError(t, err)
	return []string{"--signature", file + ".sig", "--public-key", writePubKeyPEM(t, dir, &key.PublicKey), "--algorithm", algorithm}, sig
}

// args is a valid publish of file to the server, with extra appended.
func (s *scriptPublishServer) args(file string, extra ...string) []string {
	return append([]string{file, "--id", "disk-cleanup", "--version", "1.2.0", "--shell", "bash",
		"--platform", "linux", "--url", s.URL, "--tls-insecure"}, extra...)
}

func TestScriptPublish_SendsEveryFieldAndTheFileUnchanged(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	content := "\ufeff#!/bin/bash\r\necho \"<a> & b\"\t\u2028 \u00e9 \U0001F600\nno newline at the end"
	file := writePublishFile(t, "cleanup.sh", []byte(content))
	signature, sig := signPublishFile(t, file, "ecdsa-sha384")
	key, err := os.ReadFile(signature[3])
	require.NoError(t, err)

	run, err := runScriptPublishCommand(t, s.args(file, append(signature, "--platform", "darwin,windows", "--name", "Disk cleanup",
		"--description", "Removes files", "--author", "ops", "--category", "maintenance", "--tags", "disk,temp",
		"--timeout", "10m", "--idempotent",
		"--parameter", `{"name":"level","type":"int","required":true,"description":"How deep","default":12345678901234567890,"allowed_values":["1","2"],"dna_path":"OS.Level"}`,
		"--parameter", `{"name":"dry","type":"bool","default":false}`,
		"--parameter", `{"name":"mode","type":"string, optional","default":"5","allowed_values":["a | b","c"]}`)...)...)
	require.NoError(t, err)

	requests := s.all()
	require.Len(t, requests, 1)
	assert.Equal(t, http.MethodPost, requests[0].method)
	assert.Equal(t, "/api/v1/scripts/disk-cleanup/versions", requests[0].path)
	var sent scriptmodule.PublishInput
	require.NoError(t, decodeStrictJSON(string(requests[0].body), &sent))
	assert.Equal(t, scriptmodule.PublishInput{
		Metadata: scriptmodule.PublishMetadata{
			ID: "disk-cleanup", Name: "Disk cleanup", Description: "Removes files", Version: "1.2.0", Author: "ops",
			Category: "maintenance", Tags: []string{"disk", "temp"}, Platform: []string{"linux", "darwin", "windows"},
			Shell: scriptmodule.ShellBash, Idempotent: true, Timeout: "10m0s",
			Parameters: []scriptmodule.ScriptParameter{
				{Name: "level", Type: "int", Required: true, Description: "How deep", Default: json.Number("12345678901234567890"),
					AllowedValues: []string{"1", "2"}, DNAPath: "OS.Level"},
				{Name: "dry", Type: "bool", Default: false},
				{Name: "mode", Type: "string, optional", Default: "5", AllowedValues: []string{"a | b", "c"}},
			},
		},
		Content: content,
		Signature: &scriptmodule.PublishSignature{Algorithm: "ecdsa-sha384",
			Signature: base64.StdEncoding.EncodeToString(sig), PublicKey: string(key)},
	}, sent)

	for _, want := range []string{
		"  Script id:    disk-cleanup\n", "  Version:      1.2.0\n", "  Name:         Disk cleanup\n",
		"  Description:  Removes files\n", "  Author:       ops\n", "  Category:     maintenance\n", "  Tags:         disk, temp\n",
		"  Shell:        bash\n", "  Platforms:    linux, darwin, windows\n", "  Timeout:      10m0s\n", "  Idempotent:   yes\n",
		"  File:         " + file + "\n",
		`    "level" (type "int", required, default 12345678901234567890, allowed values ["1" "2"], from DNA "OS.Level", description "How deep")` + "\n",
		`    "dry" (type "bool", optional, default false)` + "\n",
		`    "mode" (type "string, optional", optional, default "5", allowed values ["a | b" "c"])` + "\n",
		fmt.Sprintf("  Content size: %d bytes\n", len(content)), "  Signed:       yes, ecdsa-sha384\n",
		"  Request body: sha256:" + sha256Hex(requests[0].body) + "\n",
	} {
		assert.Contains(t, run.stderr, want)
	}
	for _, secret := range []string{"no newline at the end", sent.Signature.Signature} {
		assert.NotContains(t, run.stderr+run.stdout, secret, "the content and the signature are never printed")
	}
}

func TestScriptPublish_NameDefaultsToTheIDAndNoTenantOrHashIsSent(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	run, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "a.sh", []byte("x\n")))...)
	require.NoError(t, err)

	requests := s.all()
	require.Len(t, requests, 1)
	assert.JSONEq(t, `{"metadata":{"id":"disk-cleanup","name":"disk-cleanup","version":"1.2.0","platform":["linux"],"shell":"bash"},"content":"x\n"}`,
		string(requests[0].body))
	assert.Contains(t, run.stderr, "  Parameters:   none\n")
	assert.Contains(t, run.stderr, "  Signed:       no\n")
}

// The file starts with the byte order mark Windows PowerShell 5.1 writes.
func TestScriptPublish_ParametersFile(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	params := writePublishFile(t, "params.json", []byte("\ufeff"+`[{"name":"zone","type":"string","required":true},{"name":"n","type":"int","default":3}]`))
	_, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "a.sh", []byte("x\n")), "--parameters-file", params)...)
	require.NoError(t, err)
	requests := s.all()
	require.Len(t, requests, 1)
	var sent scriptmodule.PublishInput
	require.NoError(t, json.Unmarshal(requests[0].body, &sent))
	assert.Equal(t, []scriptmodule.ScriptParameter{{Name: "zone", Type: "string", Required: true}, {Name: "n", Type: "int", Default: float64(3)}},
		sent.Metadata.Parameters)
}

// What a person confirms is complete before the tap starts, and the digest shown is the
// digest of the body the tap is bound to.
func TestScriptPublish_ConfirmationIsPrintedBeforeTheTapWithItsDigest(t *testing.T) {
	ciReportOnFailure(t)
	// The fixed texts, written out: the web publish form shows the same words.
	const (
		library     = "This version goes into the script library of your own tenant.\n"
		permissions = "This version gets the script basic set only. API permissions are set per version and are not copied from an earlier version.\n" +
			"Set them with: cfg script permissions set disk-cleanup --version 1.2.0\n"
		unsigned = "This version has no signature. A steward that is not locked refuses to run it.\n"
		signed   = "The controller checks the signature against the key you gave. It does not check that your stewards trust that key.\n"
	)
	for name, signs := range map[string]bool{"unsigned": false, "signed": true} {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			var sent []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent, _ = io.ReadAll(r.Body)
				if r.Header.Get("X-Presence-Token") != "tap" {
					w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="script:publish"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, publishedBody("disk-cleanup", "1.2.0", true))
			}))
			t.Cleanup(srv.Close)

			var shown bytes.Buffer
			var before string
			var tapped []byte
			taps := 0
			origFlow := presenceBrowserFlowFn
			t.Cleanup(func() { presenceBrowserFlowFn = origFlow })
			presenceBrowserFlowFn = func(_ *APIClient, method, path string, body []byte, permission string) (string, error) {
				taps++
				before, tapped = shown.String(), body
				assert.Equal(t, "POST /api/v1/scripts/disk-cleanup/versions script:publish", method+" "+path+" "+permission)
				return "tap", nil
			}
			file := writePublishFile(t, "a.sh", []byte(publishTestContent))
			args := []string{"script", "publish", file, "--id", "disk-cleanup", "--version", "1.2.0",
				"--shell", "bash", "--platform", "linux", "--url", srv.URL, "--tls-insecure"}
			want, absent := unsigned, signed
			if signs {
				signature, _ := signPublishFile(t, file, "ecdsa-sha256")
				args = append(args, signature...)
				want, absent = signed, unsigned
			}

			resetScriptPublishFlags()
			t.Cleanup(resetScriptPublishFlags)
			got, err := captureCommand(t, func(out io.Writer) error {
				rootCmd.SetOut(out)
				rootCmd.SetErr(&shown)
				rootCmd.SetArgs(args)
				defer func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetArgs([]string{}) }()
				return rootCmd.Execute()
			})
			require.NoError(t, err)

			assert.Equal(t, 1, taps, "one tap")
			assert.Equal(t, sent, tapped, "the body sent is the body the tap is bound to")
			assert.Contains(t, before, "sha256:"+sha256Hex(tapped)+"\n")
			for where, text := range map[string]string{"before the tap": before, "in the result": got.stdout} {
				assert.Contains(t, text, library, where)
				assert.Contains(t, text, permissions, where)
				assert.Contains(t, text, want, where)
				assert.NotContains(t, text, absent, where)
				assert.NotContains(t, text, "marker-of-the-content", where)
			}
		})
	}
}

func TestScriptPublish_RefusedBeforeAnyRequest(t *testing.T) {
	ciReportOnFailure(t)
	good := writePublishFile(t, "a.sh", []byte("x\n"))
	signature, _ := signPublishFile(t, good, "ecdsa-sha256")
	sig, pub := signature[1], signature[3]
	key := testGenECDSAKey(t, elliptic.P256())
	private := writePrivKeyPEM(t, t.TempDir(), key)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	privateDER := writePublishFile(t, "key.der", der)
	otherPub := writePubKeyPEM(t, t.TempDir(), &key.PublicKey)
	cases := []struct {
		name, file string
		extra      []string
		want       string
	}{
		{"signature only", good, []string{"--signature", sig}, "--signature and --public-key go together"},
		{"public key only", good, []string{"--public-key", pub}, "--signature and --public-key go together"},
		{"both given empty", good, []string{"--signature", "", "--public-key", ""}, "--signature and --public-key go together"},
		{"algorithm without a signature", good, []string{"--algorithm", "rsa-sha256"}, "--algorithm is given without --signature"},
		{"algorithm sign accepts and publish does not", good, []string{"--signature", sig, "--public-key", pub, "--algorithm", "rsa-sha384"},
			`--algorithm "rsa-sha384" is not accepted for a library script: use rsa-sha256, rsa-sha512, ecdsa-sha256, ecdsa-sha384`},
		{"unknown algorithm", good, []string{"--signature", sig, "--public-key", pub, "--algorithm", "none"}, `--algorithm "none" is not accepted`},
		{"private key as public key", good, []string{"--signature", sig, "--public-key", private, "--algorithm", "ecdsa-sha256"}, "--public-key must name a PEM public key or certificate"},
		{"DER private key as public key", good, []string{"--signature", sig, "--public-key", privateDER, "--algorithm", "ecdsa-sha256"}, "--public-key must name a PEM public key or certificate"},
		{"private key as signature", good, []string{"--signature", private, "--public-key", pub, "--algorithm", "ecdsa-sha256"}, "the signature does not verify"},
		{"DER private key as signature", good, []string{"--signature", privateDER, "--public-key", pub, "--algorithm", "ecdsa-sha256"}, "the signature does not verify"},
		{"signature by another key", good, []string{"--signature", sig, "--public-key", otherPub, "--algorithm", "ecdsa-sha256"}, "the signature does not verify"},
		{"signature of another file", writePublishFile(t, "b.sh", []byte("y\n")), []string{"--signature", sig, "--public-key", pub, "--algorithm", "ecdsa-sha256"}, "the signature does not verify"},
		{"signature with the default algorithm of another key type", good, []string{"--signature", sig, "--public-key", pub}, "requires an RSA public key"},
		{"empty signature file", good, []string{"--signature", writePublishFile(t, "e.sig", nil), "--public-key", pub}, "is empty"},
		{"empty file", writePublishFile(t, "empty.sh", nil), nil, "is empty"},
		{"not UTF-8", writePublishFile(t, "latin1.ps1", []byte("Write-Host \xe9\n")), nil, "is not valid UTF-8"},
		{"larger than 1 MiB", writePublishFile(t, "big.sh", bytes.Repeat([]byte("a"), 1<<20+1)), nil, "is larger than 1 MiB"},
		{"no such file", filepath.Join(t.TempDir(), "absent.sh"), nil, "cannot read the script file"},
		{"a directory", t.TempDir(), nil, "cannot read the script file"},
		{"bad id", good, []string{"--id", "../x"}, "--id must be a script id"},
		{"bad version", good, []string{"--version", "v1.2.0"}, "--version must be an exact script version"},
		{"unknown parameter field", good, []string{"--parameter", `{"name":"a","type":"int","secret":true}`}, "--parameter 1 must be one JSON object"},
		{"two parameters in one flag", good, []string{"--parameter", `{"name":"a","type":"int"}{"name":"b"}`}, "--parameter 1 must be one JSON object"},
		{"parameters file is no array", good, []string{"--parameters-file", writePublishFile(t, "p.json", []byte(`{"name":"a"}`))}, "--parameters-file must hold one JSON array"},
		{"parameters file holds null", good, []string{"--parameters-file", writePublishFile(t, "p.json", []byte("null"))}, "not null"},
		{"parameters file given empty", good, []string{"--parameters-file", ""}, "cannot read the parameters file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ciReportOnFailure(t)
			s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
			run, err := runScriptPublishCommand(t, s.args(tc.file, tc.extra...)...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.True(t, strings.HasSuffix(err.Error(), "; nothing was sent"), err.Error())
			assert.Empty(t, s.all(), "no request is made")
			assert.Empty(t, run.stdout)
		})
	}
}

// Of a file that also holds a private key, only the public key block is sent.
func TestScriptPublish_SendsOnlyThePublicKeyBlock(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	file := writePublishFile(t, "a.sh", []byte("x\n"))
	signature, _ := signPublishFile(t, file, "ecdsa-sha256")
	pub, err := os.ReadFile(signature[3])
	require.NoError(t, err)
	private, err := os.ReadFile(writePrivKeyPEM(t, t.TempDir(), testGenECDSAKey(t, elliptic.P256())))
	require.NoError(t, err)
	signature[3] = writePublishFile(t, "both.pem", []byte("a note\n"+string(pub)+string(private)))

	_, err = runScriptPublishCommand(t, s.args(file, signature...)...)
	require.NoError(t, err)
	requests := s.all()
	require.Len(t, requests, 1)
	var sent scriptmodule.PublishInput
	require.NoError(t, json.Unmarshal(requests[0].body, &sent))
	assert.Equal(t, string(pub), sent.Signature.PublicKey)
	assert.NotContains(t, string(requests[0].body), "PRIVATE KEY")
}

func TestScriptPublish_ParameterFlagsExcludeEachOther(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	_, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "a.sh", []byte("x\n")), "--parameter", `{"name":"a","type":"int"}`,
		"--parameters-file", writePublishFile(t, "p.json", []byte("[]")))...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "none of the others can be")
	assert.Empty(t, s.all())
}

// A parameter's name and default are free JSON: whatever they hold, the confirmation line
// shows them as one value and never as further fields.
func TestScriptPublish_NoParameterValueReadsAsAnotherField(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	run, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "cleanup.sh", []byte("echo ok\n")),
		"--parameter", `{"name":"list","type":"string","default":["1, allowed values [\"2\"]","a<b>&c",3,null]}`,
		"--parameter", `{"name":"object","type":"string","default":{"z":{"b":true},"a":"x), from DNA \"OS.Level\"\u009b"}}`,
		"--parameter", `{"name":"level (type \"int\", required)","type":"string"}`)...)
	require.NoError(t, err)
	for _, want := range []string{
		`    "list" (type "string", optional, default ["1, allowed values [\"2\"]","a<b>&c",3,null])` + "\n",
		`    "object" (type "string", optional, default {"a":"x), from DNA \"OS.Level\"` + escapeControl("\u009b") + `","z":{"b":true}})` + "\n",
		`    "level (type \"int\", required)" (type "string", optional)` + "\n",
	} {
		assert.Contains(t, run.stderr, want)
	}
	assert.NotContains(t, run.stderr, "\u009b")
}

func TestScriptPublish_FileOfExactlyOneMiBIsSent(t *testing.T) {
	ciReportOnFailure(t)
	s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
	_, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "big.sh", bytes.Repeat([]byte("a"), 1<<20)))...)
	require.NoError(t, err)
	assert.Len(t, s.all(), 1)
}

func TestScriptPublish_Result(t *testing.T) {
	ciReportOnFailure(t)
	file := writePublishFile(t, "a.sh", []byte("x\n"))
	const stillApply = "API permissions already set on this stored version still apply. See them with: cfg script permissions show disk-cleanup --version 1.2.0\n"

	t.Run("new version", func(t *testing.T) {
		s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
		run, err := runScriptPublishCommand(t, s.args(file)...)
		require.NoError(t, err)
		assert.Contains(t, run.stdout, "Published script disk-cleanup version 1.2.0.\n  Content hash:  content-hash-1\n  Approval hash: approval-hash-1\n")
		assert.NotContains(t, run.stdout, stillApply)
	})
	t.Run("identical version", func(t *testing.T) {
		s := newScriptPublishServer(t, http.StatusOK, publishedBody("disk-cleanup", "1.2.0", false))
		run, err := runScriptPublishCommand(t, s.args(file)...)
		require.NoError(t, err)
		assert.Contains(t, run.stdout, "Script disk-cleanup version 1.2.0 was already published. Nothing changed.\n  Content hash:  content-hash-1\n  Approval hash: approval-hash-1\n")
		assert.Contains(t, run.stdout, scriptPublishPermissionsText)
		assert.Contains(t, run.stdout, stillApply)
	})
	t.Run("json", func(t *testing.T) {
		s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "1.2.0", true))
		run, err := runScriptPublishCommand(t, s.args(file, "--output", "json")...)
		require.NoError(t, err)
		assert.JSONEq(t, `{"script_id":"disk-cleanup","version":"1.2.0","content_hash":"content-hash-1","approval_hash":"approval-hash-1","created":true}`, run.stdout)
		assert.Contains(t, run.stderr, "Published script disk-cleanup version 1.2.0.\n", "the text of the result goes to stderr")
		assert.Equal(t, 2, strings.Count(run.stderr, scriptPublishLibraryText), "before the tap and in the result")
	})
	t.Run("controller text is escaped", func(t *testing.T) {
		const hostile = `{"data":{"script_id":"disk-cleanup","version":"1.2.0","content_hash":"c\u009b2J","approval_hash":"a\u202e\u001b[2J","created":true}}`
		for _, format := range []string{"text", "json"} {
			s := newScriptPublishServer(t, http.StatusCreated, hostile)
			run, err := runScriptPublishCommand(t, s.args(file, "--output", format)...)
			require.NoError(t, err)
			for _, raw := range []string{"\u009b", "\u202e", "\x1b"} {
				assert.NotContains(t, run.stdout+run.stderr, raw, format)
			}
		}
	})
	t.Run("answer for another version", func(t *testing.T) {
		s := newScriptPublishServer(t, http.StatusCreated, publishedBody("disk-cleanup", "9.9.9", true))
		run, err := runScriptPublishCommand(t, s.args(file)...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "answered for script disk-cleanup version 9.9.9, not disk-cleanup 1.2.0")
		assert.Empty(t, run.stdout)
	})
}

func TestScriptPublish_RefusalShowsMessageAndCode(t *testing.T) {
	ciReportOnFailure(t)
	const again = "Run the same command again"
	for code, tc := range map[string]struct {
		status int
		again  bool
	}{
		"VERSION_EXISTS":          {http.StatusConflict, false},
		"INVALID_SIGNATURE":       {http.StatusBadRequest, false},
		"NO_TENANT_SCOPE":         {http.StatusForbidden, false},
		"PUBLISH_INCOMPLETE":      {http.StatusInternalServerError, true},
		"PUBLISH_OUTCOME_UNKNOWN": {http.StatusInternalServerError, true},
	} {
		t.Run(code, func(t *testing.T) {
			ciReportOnFailure(t)
			s := newScriptPublishServer(t, tc.status, fmt.Sprintf(`{"error":{"code":%q,"message":"the reason \u001b[2J here"}}`, code))
			run, err := runScriptPublishCommand(t, s.args(writePublishFile(t, "a.sh", []byte("x\n")))...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "failed to publish script disk-cleanup version 1.2.0: ")
			assert.Contains(t, err.Error(), fmt.Sprintf(`(status %d): the reason \x1b[2J here (%s)`, tc.status, code))
			assert.Equal(t, tc.again, strings.Contains(err.Error(), again), err.Error())
			assert.Empty(t, run.stdout)
		})
	}
}

func TestScriptPublish_RequiredFlags(t *testing.T) {
	ciReportOnFailure(t)
	_, err := runScriptPublishCommand(t, writePublishFile(t, "a.sh", []byte("x\n")))
	require.Error(t, err)
	for _, name := range []string{"id", "version", "shell", "platform"} {
		assert.Contains(t, err.Error(), `"`+name+`"`)
	}
}

// No cfg help sends a person to a web script library that has no publish form.
func TestCfgHelp_NamesNoWebScriptLibrary(t *testing.T) {
	ciReportOnFailure(t)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		assert.NotContains(t, c.Short+c.Long+c.Example, "web script library", c.CommandPath())
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
}
