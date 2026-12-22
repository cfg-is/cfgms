// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const permsTestPath = "/api/v1/scripts/backup-all/versions/1.2.0/permissions"

// permsServer answers the permission list routes: GET with current, PUT with the
// list it was sent (or with putStatus and putBody when set). It records each request.
type permsServer struct {
	mu        sync.Mutex
	current   scriptVersionPermissions
	putStatus int
	putBody   string
	requests  []string
	sent      map[string]any
}

func (p *permsServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.requests = append(p.requests, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": p.current})
		case http.MethodPut:
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &p.sent))
			if p.putStatus != 0 {
				w.WriteHeader(p.putStatus)
				_, _ = w.Write([]byte(p.putBody))
				return
			}
			out := p.current
			out.State, out.Revision, out.SetBy, out.SetAt = "edited", p.current.Revision+1, "admin-1", "2026-12-14T10:00:00Z"
			out.Items = []string{}
			for _, it := range p.sent["items"].([]any) {
				out.Items = append(out.Items, it.(string))
			}
			out.Effective = out.Items
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": out})
		}
	}
}

func usePermsServer(t *testing.T, p *permsServer) {
	t.Helper()
	server := httptest.NewServer(p.handler(t))
	t.Cleanup(server.Close)
	origURL, origInsecure := scriptLibURL, scriptLibTLSInsecure
	origVersion, origItems, origNone := scriptPermsVersion, scriptPermsItems, scriptPermsNone
	t.Cleanup(func() {
		scriptLibURL, scriptLibTLSInsecure = origURL, origInsecure
		scriptPermsVersion, scriptPermsItems, scriptPermsNone = origVersion, origItems, origNone
	})
	scriptLibURL, scriptLibTLSInsecure = server.URL, true
	scriptPermsVersion, scriptPermsItems, scriptPermsNone = "1.2.0", nil, false
}

func receivedPerms() scriptVersionPermissions {
	return scriptVersionPermissions{ScriptID: "backup-all", versionPermissions: versionPermissions{Version: "1.2.0", State: "received",
		Items: []string{}, BasicSet: []string{}, Effective: []string{}, Revision: 4, ApprovalHash: "hash-1"}}
}

func runPermsCmd(t *testing.T, cmd *cobra.Command, run func() error) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Cleanup(func() { cmd.SetOut(nil) })
	err := run()
	return out.String(), err
}

func TestScriptPermissionsShow_PrintsTheList(t *testing.T) {
	p := &permsServer{current: scriptVersionPermissions{ScriptID: "backup-all", versionPermissions: versionPermissions{Version: "1.2.0", State: "edited",
		Items: []string{"steward:read-scripts"}, BasicSet: []string{}, Effective: []string{"steward:read-scripts"},
		SetBy: "admin-1", SetAt: "2026-12-14T10:00:00Z", Revision: 2, ApprovalHash: "hash-1"}}}
	usePermsServer(t, p)

	out, err := runPermsCmd(t, scriptPermissionsShowCmd, func() error {
		return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + permsTestPath}, p.requests)
	for _, want := range []string{"State:         edited", "Items:         steward:read-scripts",
		"Basic set:     (none)", "Set by:        admin-1 at 2026-12-14T10:00:00Z", "Revision:      2", "Approval hash: hash-1"} {
		assert.Contains(t, out, want)
	}
}

func TestScriptPermissionsShow_ReceivedHasNoSetBy(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	out, err := runPermsCmd(t, scriptPermissionsShowCmd, func() error {
		return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Contains(t, out, "State:         received")
	assert.Contains(t, out, "Items:         (none)")
	assert.NotContains(t, out, "Set by")
}

// set reads the version first and sends its approval hash and revision with the items.
func TestScriptPermissionsSet_SendsHashAndRevisionFromTheRead(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsItems = []string{"steward:read-scripts", "steward:read-dna"}

	out, err := runPermsCmd(t, scriptPermissionsSetCmd, func() error {
		return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + permsTestPath, "PUT " + permsTestPath}, p.requests)
	assert.Equal(t, map[string]any{"items": []any{"steward:read-scripts", "steward:read-dna"},
		"approval_hash": "hash-1", "revision": float64(4)}, p.sent)
	assert.Contains(t, out, "State:         edited")
	assert.Contains(t, out, "Revision:      5")
}

func TestScriptPermissionsSet_NoneSendsAnEmptyList(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsNone = true

	_, err := runPermsCmd(t, scriptPermissionsSetCmd, func() error {
		return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []any{}, p.sent["items"])
}

func TestScriptPermissionsSet_ItemsXorNone(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	for name, set := range map[string]func(){
		"neither": func() {},
		"both":    func() { scriptPermsItems, scriptPermsNone = []string{"steward:read-scripts"}, true },
	} {
		scriptPermsItems, scriptPermsNone = nil, false
		set()
		err := runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "--item")
	}
	assert.Empty(t, p.requests, "nothing is sent")
}

func TestScriptPermissions_VersionRequired(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsVersion = ""
	scriptPermsNone = true
	for _, run := range []func() error{
		func() error { return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"}) },
		func() error { return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"}) },
	} {
		err := run()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--version")
	}
	assert.Empty(t, p.requests)
	for _, c := range []*struct{ name string }{{"show"}, {"set"}} {
		cmd, _, err := scriptPermissionsCmd.Find([]string{c.name})
		require.NoError(t, err)
		assert.NotNil(t, cmd.Flags().Lookup("version"))
		assert.NotNil(t, cmd.Flags().Lookup("server-name"))
	}
}

// A refusal from the controller (an item the caller does not hold) is the error.
func TestScriptPermissionsSet_RefusalIsReturned(t *testing.T) {
	p := &permsServer{current: receivedPerms(), putStatus: http.StatusForbidden,
		putBody: `{"success":false,"error":{"code":"INSUFFICIENT_PERMISSIONS","message":"cannot add permission \"steward:read-dna\": caller does not hold it"}}`}
	usePermsServer(t, p)
	scriptPermsItems = []string{"steward:read-dna"}

	err := runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "INSUFFICIENT_PERMISSIONS") && strings.Contains(err.Error(), "steward:read-dna"), err.Error())
}

// clearScriptFlagsChanged clears pflag's per-flag Changed bit across the script command
// tree: the commands are package-level singletons, so a flag parsed by one Execute
// would otherwise still count as set (and satisfy MarkFlagRequired) for the next.
func clearScriptFlagsChanged() {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(scriptCmd)
}

// executeScriptCommand runs cfg with args through the real root command, so cobra runs
// each command's Args check before RunE, as it does for cfg.
func executeScriptCommand(t *testing.T, args ...string) error {
	t.Helper()
	clearScriptFlagsChanged()
	t.Cleanup(clearScriptFlagsChanged)
	_, err := runRoot(t, args...)
	return err
}

// assertRefusedNothingSent checks a refusal names the input (what), states the rule, does
// not echo the value and says nothing was sent.
func assertRefusedNothingSent(t *testing.T, err error, what, rule, value string) {
	t.Helper()
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, what+" "+rule, msg)
	assert.True(t, strings.HasSuffix(msg, "; nothing was sent"), msg)
	assert.NotContains(t, msg, value, "the value is not echoed")
}

func TestCheckScriptID(t *testing.T) {
	ciReportOnFailure(t)
	refused := map[string]string{
		"dot dot":            "..",
		"dot":                ".",
		"slash":              "a/b",
		"backslash":          `a\b`,
		"empty":              "",
		"129 bytes":          strings.Repeat("a", scriptIDMaxBytes+1),
		"leading space":      " x",
		"trailing space":     "x ",
		"trailing tab":       "x\t",
		"leading dot":        ".x",
		"trailing dot":       "x.",
		"colon":              "a:b",
		"star":               "a*b",
		"question mark":      "a?b",
		"angle bracket":      "a<b",
		"pipe":               "a|b",
		"double quote":       `a"b`,
		"NUL inside":         "a\x00b",
		"device name":        "CON",
		"device name lower":  "con",
		"device name dotted": "con.txt",
		"printer port":       "LPT1",
		"serial port dotted": "Com9.tar.gz",
	}
	for name, id := range refused {
		err := checkScriptID("<id>", id)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "<id> must be a script id", name)
	}
	for _, id := range []string{"ok-id", "a..b", "CONSOLE", "COM10", "LPT", "x.CON",
		strings.Repeat("a", scriptIDMaxBytes), "backup_all.v2"} {
		assert.NoError(t, checkScriptID("<id>", id), "%q is a script id", id)
	}
}

func TestCheckScriptVersion(t *testing.T) {
	ciReportOnFailure(t)
	for _, v := range []string{"..", ".", "", "1.0", "1", "1.0.0+build", "1.0.0-rc.1+b", "latest", "v1.0.0",
		"V1.0.0", "1.0.0/x", "1.0.0-", " 1.0.0", "1.0.0 ", "01.0.0", "1.00.0", "1.0.00",
		"99999999999999999999.0.0"} {
		err := checkScriptVersion("--version", v)
		require.Error(t, err, "%q", v)
		assert.Contains(t, err.Error(), "--version must be an exact script version", "%q", v)
	}
	for _, v := range []string{"1.0.0", "0.0.0", "1.2.3-rc.1", "10.20.30-beta-2"} {
		assert.NoError(t, checkScriptVersion("--version", v), "%q is an exact version", v)
	}
}

// checkScriptRef names the input that failed, checks the id before the version and
// says nothing was sent.
func TestCheckScriptRef(t *testing.T) {
	ciReportOnFailure(t)
	require.NoError(t, checkScriptRef("--script", "ok-id", "--version", "1.0.0"))
	assertRefusedNothingSent(t, checkScriptRef("--script", "../x", "--version", ".."), "--script", "must be a script id", "../x")
	assertRefusedNothingSent(t, checkScriptRef("--script", "ok-id", "--version", ".."), "--version", "must be an exact script version", "..")
}

// show and set check <id> and --version through the real command tree before any
// request is made.
func TestScriptPermissions_BadIDOrVersionRefusedBeforeAnyRequest(t *testing.T) {
	ciReportOnFailure(t)
	inputs := []struct {
		name, id, version, what, rule, value string
	}{
		{"id escapes", "../x", "1.0.0", "<id>", "must be a script id", "../x"},
		{"id is a dot segment", "..", "1.0.0", "<id>", "must be a script id", ".."},
		{"version is a dot segment", "ok-id", "..", "--version", "must be an exact script version", ".."},
		{"version has build metadata", "ok-id", "1.0.0+b", "--version", "must be an exact script version", "1.0.0+b"},
	}
	for _, sub := range []struct {
		name  string
		extra []string
	}{{"show", nil}, {"set", []string{"--item", "steward:read-scripts"}}} {
		for _, in := range inputs {
			t.Run(sub.name+"/"+in.name, func(t *testing.T) {
				ciReportOnFailure(t)
				p := &permsServer{current: receivedPerms()}
				usePermsServer(t, p)
				args := append([]string{"script", "permissions", sub.name, in.id, "--version", in.version}, sub.extra...)

				err := executeScriptCommand(t, args...)

				assertRefusedNothingSent(t, err, in.what, in.rule, in.value)
				assert.Empty(t, p.requests, "nothing is sent")
			})
		}
	}
}

// An id and version that pass the check are the request path, unaltered.
func TestScriptPermissionsShow_CheckedIDAndVersionAreThePath(t *testing.T) {
	ciReportOnFailure(t)
	for id, version := range map[string]string{"ok-id": "1.0.0", "backup_all.v2": "1.2.3-rc.1", "a..b": "0.0.1"} {
		p := &permsServer{current: receivedPerms()}
		usePermsServer(t, p)

		require.NoError(t, executeScriptCommand(t, "script", "permissions", "show", id, "--version", version))
		assert.Equal(t, []string{"GET /api/v1/scripts/" + id + "/versions/" + version + "/permissions"}, p.requests)
	}
}
