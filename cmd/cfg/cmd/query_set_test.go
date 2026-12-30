// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// resetQuerySetFlags returns the flags of the query set commands, and the root
// --output, to their defaults, so one cfg run's flags never carry into the next.
func resetQuerySetFlags() {
	reset := func(f *pflag.Flag) {
		if list, ok := f.Value.(pflag.SliceValue); ok {
			_ = list.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	}
	for _, c := range querySetCommands() {
		c.Flags().VisitAll(func(f *pflag.Flag) { reset(f) })
	}
	if f := rootCmd.PersistentFlags().Lookup("output"); f != nil {
		reset(f)
	}
}

func TestPrintQuerySet_SetOfATenantAboveHasNoVersion(t *testing.T) {
	for name, tc := range map[string]struct{ raw, want string }{
		"above": {`{"data":{"id":"s1","tenant_id":"msp","name":"desk","read_only":true}}`, `(?m)^Version: +-$`},
		"own":   {`{"data":{"id":"s1","tenant_id":"client","name":"desk","version":3}}`, `(?m)^Version: +3$`},
	} {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		require.NoError(t, printQuerySet(cmd, []byte(tc.raw)), name)
		assert.Regexp(t, tc.want, out.String(), name)
	}
}

// openTableServer extends the passkey-login test controller with one query set and the
// opening ceremony of features/controller/api/handlers_query_sets.go. The envelope and
// the challenge are the real ones unless tamper changes what begin answers. It is guarded
// by the embedded server's mutex.
type openTableServer struct {
	*webLoginFixture

	// tamper changes the envelope after the challenge was built from it, or, with
	// rechallenge, before, so the challenge matches the changed envelope.
	tamper      func(*operatorpayload.TableOpening, *operatorpayload.Envelope)
	rechallenge bool

	begins, finishes int
}

func newOpenTableServer(t *testing.T) *openTableServer {
	t.Helper()
	f := newWebLoginFixture(t, nil)
	s := &openTableServer{webLoginFixture: f}
	f.srv.Config.Handler = http.HandlerFunc(s.serve)
	t.Cleanup(resetQuerySetFlags)
	resetQuerySetFlags()
	return s
}

func (s *openTableServer) serve(w http.ResponseWriter, r *http.Request) {
	const set = "/api/v1/rbac/query-sets/set-1"
	if !strings.HasPrefix(r.URL.Path, set) {
		s.webLoginServer.serve(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session, live := s.session(r)
	if !live {
		s.fail(w, http.StatusUnauthorized, "Session expired or invalid")
		return
	}
	info := map[string]any{"id": "set-1", "tenant_id": "tenant-a", "name": "desk", "version": 1}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == set:
		s.reply(w, http.StatusOK, map[string]any{"data": info})
	case !s.csrfOK(r, session):
		s.fail(w, http.StatusForbidden, "CSRF token mismatch")
	case strings.HasSuffix(r.URL.Path, "/open/begin"):
		s.begin(w)
	case strings.HasSuffix(r.URL.Path, "/open/finish"):
		s.finishes++
		info["version"] = 2
		info["openings"] = []map[string]any{{"table": "file", "opened_by": "account-1", "usable": true}}
		s.reply(w, http.StatusOK, map[string]any{"data": info})
	default:
		s.fail(w, http.StatusNotFound, "not found")
	}
}

func (s *openTableServer) begin(w http.ResponseWriter) {
	s.begins++
	opening := operatorpayload.TableOpening{TenantID: "tenant-a", QuerySetID: "set-1", Table: "file"}
	expires := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	envelope, err := operatorpayload.TableOpeningEnvelope(opening, "nonce-1", expires)
	if err == nil && s.tamper != nil && s.rechallenge {
		s.tamper(&opening, &envelope)
	}
	var hash [32]byte
	if err == nil {
		hash, err = operatorpayload.ChallengeHash(envelope)
	}
	var assertion *protocol.CredentialAssertion
	if err == nil {
		assertion, _, err = s.wa.BeginLogin(s.user, webauthn.WithChallenge(hash[:]),
			webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "begin failed")
		return
	}
	if s.tamper != nil && !s.rechallenge {
		s.tamper(&opening, &envelope)
	}
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{
		"assertion": assertion, "table": "file",
		"envelope": map[string]any{
			"content": envelope.Content, "shell": envelope.Shell, "targets": envelope.Targets,
			"nonce": envelope.Nonce, "expires_at": envelope.ExpiresAt,
		},
		"risks":     []map[string]any{{"platforms": []string{"linux"}, "reason": "reads any file name"}},
		"closed_on": []string{"windows"},
	}})
}

func (s *openTableServer) counts() (begins, finishes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.begins, s.finishes
}

func openFileTable(t *testing.T, stdin io.Reader, extra ...string) (captured, error) {
	t.Helper()
	resetQuerySetFlags()
	rootCmd.SetIn(stdin)
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	return runRoot(t, append([]string{"query-set", "open-table", "set-1", "file", "--authenticator", "agent-1"}, extra...)...)
}

func withTerminal(t *testing.T, terminal bool) {
	t.Helper()
	original := isTerminalFn
	t.Cleanup(func() { isTerminalFn = original })
	isTerminalFn = func() bool { return terminal }
}

func TestQuerySetOpenTable_AsksThenSigns(t *testing.T) {
	s := newOpenTableServer(t)
	withTerminal(t, true)

	ran, err := openFileTable(t, strings.NewReader("n\n"))
	require.ErrorContains(t, err, "nothing was signed")
	for _, want := range []string{"file", "desk", "linux", "reads any file name", "windows", "Open file for desk? [y/N]"} {
		assert.Contains(t, ran.all(), want)
	}
	_, finishes := s.counts()
	assert.Zero(t, finishes)

	ran, err = openFileTable(t, strings.NewReader("y\n"))
	require.NoError(t, err, ran.all())
	assert.Contains(t, ran.stdout, "file by account-1")
	_, finishes = s.counts()
	assert.Equal(t, 1, finishes)
}

func TestQuerySetOpenTable_YesAndJSONNeedNoTerminal(t *testing.T) {
	s := newOpenTableServer(t)
	withTerminal(t, false)

	_, err := openFileTable(t, strings.NewReader("y\n"))
	require.ErrorContains(t, err, "--yes")
	begins, _ := s.counts()
	assert.Zero(t, begins, "without a terminal and --yes nothing is asked of the controller")

	ran, err := openFileTable(t, strings.NewReader(""), "--yes", "--output", "json")
	require.NoError(t, err, ran.all())
	var set struct {
		Data apiQuerySet `json:"data"`
	}
	// runRoot gives stdout and stderr one buffer: the document follows the notices.
	require.NoError(t, json.Unmarshal([]byte(ran.stdout[strings.Index(ran.stdout, "{"):]), &set), ran.stdout)
	assert.Equal(t, int64(2), set.Data.Version)
	assert.NotContains(t, ran.all(), "[y/N]")
}

func TestQuerySetOpenTable_RefusesToSignAChangedOpening(t *testing.T) {
	other := func(o operatorpayload.TableOpening) func(*operatorpayload.TableOpening, *operatorpayload.Envelope) {
		return func(_ *operatorpayload.TableOpening, e *operatorpayload.Envelope) {
			changed, err := operatorpayload.TableOpeningEnvelope(o, e.Nonce, e.ExpiresAt)
			require.NoError(t, err)
			*e = changed
		}
	}
	for name, tc := range map[string]struct {
		tamper      func(*operatorpayload.TableOpening, *operatorpayload.Envelope)
		rechallenge bool
		want        string
	}{
		"table":  {other(operatorpayload.TableOpening{TenantID: "tenant-a", QuerySetID: "set-1", Table: "process_envs"}), true, "content"},
		"set":    {other(operatorpayload.TableOpening{TenantID: "tenant-a", QuerySetID: "set-2", Table: "file"}), true, "content"},
		"tenant": {other(operatorpayload.TableOpening{TenantID: "tenant-b", QuerySetID: "set-1", Table: "file"}), true, "content"},
		"shell": {func(_ *operatorpayload.TableOpening, e *operatorpayload.Envelope) { e.Shell = "bash" }, true,
			"not the opening of a table"},
		"targets": {func(_ *operatorpayload.TableOpening, e *operatorpayload.Envelope) { e.Targets = []string{"tenant-b"} }, true,
			"targets"},
		"challenge": {func(_ *operatorpayload.TableOpening, e *operatorpayload.Envelope) { e.Nonce = "nonce-2" }, false,
			"challenge does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newOpenTableServer(t)
			s.tamper, s.rechallenge = tc.tamper, tc.rechallenge
			ran, err := openFileTable(t, strings.NewReader(""), "--yes")
			require.ErrorContains(t, err, "refusing to sign", ran.all())
			assert.Contains(t, err.Error(), tc.want)
			_, finishes := s.counts()
			assert.Zero(t, finishes)
		})
	}
}

func TestQuerySetOpenTable_NeedsAnAuthenticator(t *testing.T) {
	newOpenTableServer(t)
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	resetQuerySetFlags()
	_, err := runRoot(t, "query-set", "open-table", "set-1", "file", "--yes")
	require.ErrorIs(t, err, errQuerySetOpenNeedsAuthenticator)
}

func TestPrintQuerySet_Openings(t *testing.T) {
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	require.NoError(t, printQuerySet(cmd, []byte(`{"data":{"id":"s1","name":"desk","openings":[
		{"table":"file","opened_by":"a-1","opened_by_name":"ada","opened_at":"2026-01-02T03:04:05Z","usable":true},
		{"table":"hash","opened_by":"a-2","opened_at":"2026-01-02T03:04:05Z","usable":false,"reason":"the account is disabled"},
		{"table":"registry","usable":false}]}}`)))
	for _, want := range []string{
		"file by ada (a-1) at 2026-01-02T03:04:05Z, usable",
		"hash by a-2 at 2026-01-02T03:04:05Z, not usable: the account is disabled",
		"registry, not usable",
	} {
		assert.Contains(t, out.String(), want)
	}
}
