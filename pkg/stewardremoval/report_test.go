// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package stewardremoval

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
)

func finished() Report { return Report{ExecutionID: "exec-1", Outcome: OutcomeFinished} }

func failed() Report {
	return Report{ExecutionID: "exec-1", Outcome: OutcomeFailed, Reason: "the service did not stop"}
}

func TestBuildReportURL(t *testing.T) {
	got, err := BuildReportURL("https://controller.test:9080/base/?q=1#f")
	require.NoError(t, err)
	assert.Equal(t, "https://controller.test:9080/base"+ReportPath, got)

	for _, base := range []string{"", "http://controller.test", "controller.test:9080", "https://", "://x", "ftp://controller.test"} {
		_, err := BuildReportURL(base)
		assert.Error(t, err, "%q", base)
	}
}

func TestReportValidate(t *testing.T) {
	long := strings.Repeat("a", 301)
	notes := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "note"
		}
		return out
	}
	for name, tc := range map[string]struct {
		mutate func(*Report)
		ok     bool
	}{
		"failed":               {func(*Report) {}, true},
		"finished":             {func(r *Report) { r.Outcome, r.Reason = OutcomeFinished, "" }, true},
		"reason at the limit":  {func(r *Report) { r.Reason = strings.Repeat("a", 1000) }, true},
		"20 notes of 300":      {func(r *Report) { r.Left = notes(20); r.Left[0] = long[:300] }, true},
		"id at the limit":      {func(r *Report) { r.ExecutionID = strings.Repeat("a", 128) }, true},
		"unknown outcome":      {func(r *Report) { r.Outcome = "done" }, false},
		"no outcome":           {func(r *Report) { r.Outcome = "" }, false},
		"failed no reason":     {func(r *Report) { r.Reason = "" }, false},
		"finished with reason": {func(r *Report) { r.Outcome = OutcomeFinished }, false},
		"no id":                {func(r *Report) { r.ExecutionID = "" }, false},
		"id too long":          {func(r *Report) { r.ExecutionID = strings.Repeat("a", 129) }, false},
		"id with slash":        {func(r *Report) { r.ExecutionID = "a/b" }, false},
		"id with newline":      {func(r *Report) { r.ExecutionID = "a\n" }, false},
		"reason too long":      {func(r *Report) { r.Reason = strings.Repeat("a", 1001) }, false},
		"reason control":       {func(r *Report) { r.Reason = "a\nb" }, false},
		"reason C1 control":    {func(r *Report) { r.Reason = "a\u0085b" }, false},
		"reason right-to-left": {func(r *Report) { r.Reason = "a\u202eb" }, false},
		"reason bad UTF-8":     {func(r *Report) { r.Reason = "a\xffb" }, false},
		"21 notes":             {func(r *Report) { r.Left = notes(21) }, false},
		"note too long":        {func(r *Report) { r.Left = []string{long} }, false},
		"note control":         {func(r *Report) { r.Left = []string{"a\x00"} }, false},
		"note bad UTF-8":       {func(r *Report) { r.Left = []string{"\xff"} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := failed()
			tc.mutate(&r)
			if tc.ok {
				assert.NoError(t, r.Validate())
			} else {
				assert.Error(t, r.Validate())
			}
		})
	}
}

func TestCleanText(t *testing.T) {
	for name, tc := range map[string]struct {
		in   string
		max  int
		want string
	}{
		"plain":              {"stop failed", 100, "stop failed"},
		"controls":           {"a\r\nb\tc\x00d\u0085e", 100, "a  b c d e"},
		"format characters":  {"a\u202eb\u200bc", 100, "a b c"},
		"invalid UTF-8":      {"a\xff\xfeb", 100, "ab"},
		"rune boundary":      {"ab€cd", 4, "ab"},
		"exact rune fit":     {"ab€cd", 5, "ab€"},
		"zero":               {"abc", 0, ""},
		"negative":           {"abc", -1, ""},
		"shorter than max":   {"é", 2, "é"},
		"first rune too big": {"€", 2, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := CleanText(tc.in, tc.max)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

// The largest report Validate accepts, with the characters JSON escapes, still decodes.
func TestDecodeAcceptsLargestValidReport(t *testing.T) {
	for _, filler := range []string{`"`, `\`, "<", "&", "\u2028"} {
		r := Report{
			ExecutionID: strings.Repeat("a", 128),
			Outcome:     OutcomeFailed,
			Reason:      CleanText(strings.Repeat(filler, 1000), 1000),
		}
		for range 20 {
			r.Left = append(r.Left, CleanText(strings.Repeat(filler, 300), 300))
		}
		body, err := encode(r)
		require.NoError(t, err)
		got, err := Decode(strings.NewReader(string(body)))
		require.NoError(t, err, "filler %q, %d bytes", filler, len(body))
		assert.Equal(t, r, got)
	}
}

func TestDecode(t *testing.T) {
	got, err := Decode(strings.NewReader(`{"execution_id":"e1","outcome":"failed","reason":"x","left":["a log folder"]}` + "\n  "))
	require.NoError(t, err)
	assert.Equal(t, Report{ExecutionID: "e1", Outcome: OutcomeFailed, Reason: "x", Left: []string{"a log folder"}}, got)

	const good = `{"execution_id":"e1","outcome":"finished"}`
	for name, doc := range map[string]string{
		"empty":             "",
		"not JSON":          "finished",
		"null":              "null",
		"array":             "[" + good + "]",
		"truncated":         good[:len(good)-1],
		"unknown field":     `{"execution_id":"e1","outcome":"finished","steward_id":"s"}`,
		"wrong type":        `{"execution_id":1,"outcome":"finished"}`,
		"left not a list":   `{"execution_id":"e1","outcome":"finished","left":"a"}`,
		"trailing object":   good + good,
		"trailing text":     good + " x",
		"trailing bracket":  good + "]",
		"invalid report":    `{"execution_id":"e1","outcome":"failed"}`,
		"invalid UTF-8":     "{\"execution_id\":\"e1\",\"outcome\":\"failed\",\"reason\":\"a\xff\"}",
		"escaped control":   `{"execution_id":"e1","outcome":"failed","reason":"a\u0007"}`,
		"over 16 KiB":       good + strings.Repeat(" ", maxReportBytes),
		"huge single field": `{"execution_id":"e1","outcome":"failed","reason":"` + strings.Repeat("a", 1<<20) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(strings.NewReader(doc))
			assert.Error(t, err)
		})
	}
}

// mtlsServer is a TLS server that requires a client certificate of a CA made for
// this test, and a client that holds one.
func mtlsServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *http.Client) {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Removal Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	server, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	client, err := ca.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: "steward-test", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)

	serverTLS, err := cert.CreateServerTLSConfig(server.CertificatePEM, server.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.ClientAuth = tls.RequireAndVerifyClientCert
	clientTLS, err := cert.CreateClientTLSConfig(client.CertificatePEM, client.PrivateKeyPEM, caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = serverTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}}
	t.Cleanup(httpClient.CloseIdleConnections)
	return srv, httpClient
}

func TestSendPostsReportWithClientCertificate(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusOK} {
		var got Report
		var peer []*x509.Certificate
		srv, client := mtlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, ReportPath, r.URL.Path)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			peer = r.TLS.PeerCertificates
			var err error
			got, err = Decode(r.Body)
			assert.NoError(t, err)
			w.WriteHeader(status)
		})
		require.NoError(t, Send(context.Background(), client, srv.URL, failed()))
		assert.Equal(t, failed(), got)
		require.NotEmpty(t, peer)
		assert.Equal(t, "steward-test", peer[0].Subject.CommonName)
	}
}

func TestSendRefusesRedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var followed atomic.Bool
		srv, client := mtlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != ReportPath {
				followed.Store(true)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Redirect(w, r, "/elsewhere", status)
		})
		err := Send(context.Background(), client, srv.URL, finished())
		require.Error(t, err, "status %d", status)
		assert.NotErrorIs(t, err, ErrRefused)
		assert.False(t, followed.Load(), "status %d", status)
		assert.Nil(t, client.CheckRedirect, "the caller's client is unchanged")
	}
}

func TestSendStatusClasses(t *testing.T) {
	refused := func(err error) (bool, bool) { return errors.Is(err, ErrRefused), errors.Is(err, ErrDenied) }
	type class struct{ refused, denied bool }
	final, denied, again := class{refused: true}, class{denied: true}, class{}
	for status, want := range map[int]class{
		http.StatusBadRequest: final, http.StatusConflict: final, http.StatusRequestEntityTooLarge: final,
		http.StatusUnprocessableEntity: final, http.StatusGone: final,
		http.StatusUnauthorized: denied, http.StatusForbidden: denied, http.StatusNotFound: denied,
		http.StatusRequestTimeout: again, http.StatusTooEarly: again, http.StatusTooManyRequests: again,
		http.StatusInternalServerError: again, http.StatusServiceUnavailable: again,
		http.StatusCreated: again, http.StatusAccepted: again,
	} {
		srv, client := mtlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "server-body-marker")
		})
		err := Send(context.Background(), client, srv.URL, finished())
		require.Error(t, err, "status %d", status)
		isRefused, isDenied := refused(err)
		assert.Equal(t, want, class{isRefused, isDenied}, "status %d", status)
		assert.NotContains(t, err.Error(), "server-body-marker", "status %d", status)
	}
}

func TestSendRefusesBeforeAnyRequest(t *testing.T) {
	var hits atomic.Int32
	srv, client := mtlsServer(t, func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.Error(t, Send(context.Background(), client, srv.URL, Report{}), "invalid report")
	assert.Error(t, Send(context.Background(), nil, srv.URL, finished()), "no client")
	assert.Error(t, Send(context.Background(), client, "http://controller.test", finished()), "plaintext base")
	assert.ErrorIs(t, Send(ctx, client, srv.URL, finished()), context.Canceled)
	assert.Zero(t, hits.Load())
}

// The report body is JSON with the documented field names.
func TestReportJSONFields(t *testing.T) {
	b, err := json.Marshal(Report{ExecutionID: "e", Outcome: OutcomeFailed, Reason: "r", Left: []string{"l"}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"execution_id":"e","outcome":"failed","reason":"r","left":["l"]}`, string(b))
}
