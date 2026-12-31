// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xunicode "golang.org/x/text/encoding/unicode"

	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
)

// resetQueryFlags returns the flags of the query commands to their defaults, so one cfg
// run's flags never carry into the next.
func resetQueryFlags() {
	reset := func(f *pflag.Flag) {
		if list, ok := f.Value.(pflag.SliceValue); ok {
			_ = list.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	}
	queryCmd.Flags().VisitAll(reset)
	queryKindsCmd.Flags().VisitAll(reset)
}

// runQueryCfg runs cfg with a test bundle against srvURL and returns stdout.
func runQueryCfg(t *testing.T, srvURL string, args ...string) (string, error) {
	t.Helper()
	bundleFile := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFile, "https://placeholder.local:9443")
	origBundle, origNoBundle := bundlePath, noBundle
	resetQueryFlags()
	t.Cleanup(func() { bundlePath, noBundle = origBundle, origNoBundle; resetQueryFlags() })
	noBundle = false
	argv := append([]string{"--bundle", bundleFile}, args...)
	stdout, _, err := executeAccountCommandSplit(t, append(argv, "--url", srvURL, "--tls-insecure")...)
	return stdout, err
}

const queryAnswerData = `{"kind":"services","source":"stored","columns":["name","status"],
"asked_at":"2026-12-30T12:00:00Z",
"summary":{"devices":8,"with_rows":2,"answered":2,"partial":1,"not_reached":1,"not_available":1,"no_data":1,"failed":1,"refused":1,"unknown_ids":1},
"devices":[
 {"device_id":"d-1","hostname":"web","outcome":"answered","observed_at":"2026-12-30T09:00:00Z","rows":[{"status":"running","name":"sshd"},{"status":"stopped","name":"cups\u001b[2J"}]},
 {"device_id":"d-2","hostname":"web","outcome":"answered","observed_at":"2026-12-28T12:00:00Z"},
 {"device_id":"d-3","hostname":"db","outcome":"partial","reason":"cut","rows":[{"name":"db","status":""}]},
 {"device_id":"d-4","hostname":"off","outcome":"not_reached","last_seen":"2026-12-27T12:00:00Z","reason":"no connection"},
 {"device_id":"d-5","hostname":"bsd","outcome":"not_available","reason":"no query for this platform"},
 {"device_id":"d-6","hostname":"new","outcome":"no_data"},
 {"device_id":"d-7","hostname":"busy","outcome":"failed","reason":"busy\u202e"},
 {"device_id":"d-8","hostname":"other","outcome":"refused","reason":"your roles do not allow this"}]}`

const queryAnswerText = `8 devices: 2 answered, 1 partial, 1 not reached, 1 not available, 1 no data, 1 failed, 1 refused; 2 with rows. Source: stored. Asked at 2026-12-30T12:00:00Z. 1 id named no device.

DEVICE  ID   AGE           name         status
web     d-1  3h ago        sshd         running
web     d-1  3h ago        cups\x1b[2J  stopped
db      d-3  time unknown  db           

PARTIAL (1)
  db  d-3  cut

ANSWERED, NO MATCHING ROWS (1)
  web  d-2  2d ago

NOT REACHED (1)
  off  d-4  last seen 2026-12-27T12:00:00Z (3d before the question); no connection

FAILED (1)
  busy  d-7  busy\u202e

NO DATA (1)
  new  d-6

NOT AVAILABLE (1)
  bsd  d-5  no query for this platform

REFUSED (1)
  other  d-8  your roles do not allow this
`

// queryServer answers POST /api/v1/query with data and keeps the request bodies.
func queryServer(t *testing.T, data string, bodies *[]map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/api/v1/query", r.URL.Path)
		var body map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		*bodies = append(*bodies, body)
		_, _ = io.WriteString(w, `{"data":`+data+`}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestQueryCommandText(t *testing.T) {
	var bodies []map[string]any
	srv := queryServer(t, queryAnswerData, &bodies)
	out, err := runQueryCfg(t, srv.URL, "query", "services", "--selector", "tenant:acme",
		"--where", "name  contains  a b", "--where", "status equals")
	require.NoError(t, err)
	assert.Equal(t, queryAnswerText, out)
	require.Len(t, bodies, 1)
	assert.Equal(t, map[string]any{"kind": "services", "selector": "tenant:acme", "filters": []any{
		map[string]any{"column": "name", "op": "contains", "value": "a b"},
		map[string]any{"column": "status", "op": "equals", "value": ""},
	}}, bodies[0])
}

func TestQuerySummaryLine(t *testing.T) {
	a := &FleetAnswer{Source: "stored", Summary: FleetSummary{Devices: 12, Answered: 9, WithRows: 4, NotReached: 3}}
	a.AskedAt = a.AskedAt.UTC()
	assert.Equal(t, "12 devices: 9 answered (4 with rows), 3 not reached. Source: stored. Asked at 0001-01-01T00:00:00Z.",
		querySummaryLine(a))
	a.Summary = FleetSummary{UnknownIDs: 2}
	assert.Equal(t, "0 devices. Source: stored. Asked at 0001-01-01T00:00:00Z. 2 ids named no device.", querySummaryLine(a))
}

func TestQueryCommandJSONAndWithin(t *testing.T) {
	var bodies []map[string]any
	srv := queryServer(t, strings.ReplaceAll(queryAnswerData, `"busy\u202e"`, "\"busy\u202e\u009b\""), &bodies)
	out, err := runQueryCfg(t, srv.URL, "query", "services", "--device", "d-1", "--device", "d-3", "--json")
	require.NoError(t, err)
	assert.Equal(t, []any{"d-1", "d-3"}, bodies[0]["devices"])
	assert.NotContains(t, out, "\u202e", "format characters do not reach the terminal")
	assert.NotContains(t, out, "\u009b")
	assert.Contains(t, out, `busy\u202e\u009b`)
	var saved FleetAnswer
	require.NoError(t, json.Unmarshal([]byte(out), &saved), "stdout is the answer alone: %s", out)
	assert.Equal(t, "busy\u202e\u009b", saved.Devices[6].Reason, "the data is unchanged")

	file := filepath.Join(t.TempDir(), "a.json")
	require.NoError(t, os.WriteFile(file, []byte(out), 0o600))
	_, err = runQueryCfg(t, srv.URL, "query", "os", "--within", file)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"kind": "os", "devices": []any{"d-1", "d-3"}}, bodies[1])

	// Windows PowerShell 5.1 writes UTF-16 or UTF-8 with a byte order mark.
	utf16le, err := xunicode.UTF16(xunicode.LittleEndian, xunicode.UseBOM).NewEncoder().String(out)
	require.NoError(t, err)
	for _, text := range []string{utf16le, "\ufeff" + out} {
		require.NoError(t, os.WriteFile(file, []byte(text), 0o600))
		_, err = runQueryCfg(t, srv.URL, "query", "os", "--within", file)
		require.NoError(t, err)
		assert.Equal(t, []any{"d-1", "d-3"}, bodies[len(bodies)-1]["devices"])
	}

	rootCmd.SetIn(strings.NewReader(out))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	_, err = runQueryCfg(t, srv.URL, "query", "os", "--within", "-")
	require.NoError(t, err)
	assert.Equal(t, []any{"d-1", "d-3"}, bodies[len(bodies)-1]["devices"])
}

func TestQueryCommandRefusals(t *testing.T) {
	var bodies []map[string]any
	srv := queryServer(t, queryAnswerData, &bodies)
	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	const oneTarget = "exactly one of --selector, --device and --within"
	const noAnswer = "this is not an answer that 'cfg query <kind> --json' saved"
	const badWhere = `give "<column> <operator> <value>", with one of the operators equals, not_equals`
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no target":      {nil, oneTarget},
		"two targets":    {[]string{"--selector", "all", "--device", "d-1"}, oneTarget},
		"empty selector": {[]string{"--selector", " "}, "--selector must not be empty"},
		"empty device":   {[]string{"--device", ""}, "--device must not be empty"},
		"where":          {[]string{"--selector", "all", "--where", "name"}, badWhere},
		"empty where":    {[]string{"--selector", "all", "--where", "  "}, badWhere},
		"not JSON":       {[]string{"--within", file("text", "a table")}, noAnswer},
		"other JSON":     {[]string{"--within", file("other", `{"data":[]}`)}, noAnswer},
		"no device id":   {[]string{"--within", file("noid", `{"kind":"os","devices":[{"rows":[{}]}]}`)}, noAnswer},
		"no rows": {[]string{"--within", file("norows", `{"kind":"os","devices":[{"device_id":"d"}]}`)},
			"no device in this answer has rows"},
		"no file": {[]string{"--within", filepath.Join(dir, "absent")}, "cannot read the answer"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runQueryCfg(t, srv.URL, append([]string{"query", "os"}, tc.args...)...)
			require.ErrorContains(t, err, tc.want)
		})
	}
	assert.Empty(t, bodies, "nothing was asked")
}

func TestQueryOperatorsNamedAsTheControllerHasThem(t *testing.T) {
	var names []string
	for _, op := range stewardosquery.Operators() {
		names = append(names, string(op))
	}
	assert.Equal(t, strings.Join(names, ", "), queryOperators)
}

func TestQueryCommandShowsWhenToTryAgain(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "17")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"QUERY_LIMIT_REACHED","message":"Too many questions in a minute; try again later"}}`)
	}))
	t.Cleanup(srv.Close)
	out, err := runQueryCfg(t, srv.URL, "query", "os", "--selector", "all")
	require.ErrorContains(t, err, "Too many questions in a minute; try again later (QUERY_LIMIT_REACHED); try again after 17 seconds")
	assert.Empty(t, out)
}

func TestQueryKindsCommand(t *testing.T) {
	const data = `{"kinds":[{"name":"os","source":"stored","columns":[{"name":"os"},{"name":"version"}]},
{"name":"uptime","source":"live","columns":[{"name":"days"}],"platforms":["darwin","linux"]}],"operators":["equals","contains"]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/query/kinds", r.URL.Path)
		_, _ = io.WriteString(w, `{"data":`+data+`}`)
	}))
	t.Cleanup(srv.Close)

	out, err := runQueryCfg(t, srv.URL, "query", "kinds")
	require.NoError(t, err)
	assert.Equal(t, "NAME    SOURCE  PLATFORMS      COLUMNS\n"+
		"os      stored  -              os, version\n"+
		"uptime  live    darwin, linux  days\n"+
		"Operators: equals, contains\n", out)

	out, err = runQueryCfg(t, srv.URL, "query", "kinds", "--json")
	require.NoError(t, err)
	assert.JSONEq(t, data, out)
}
