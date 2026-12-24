// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// logsGapAnswer is one answer of the logs route for a steward whose log has a gap.
const logsGapAnswer = `{"data":{"events":[
 {"detection":{"timestamp":"2026-12-24T09:00:00Z","level":"ERROR","message":"resource failed","component":"execution","source":"steward",
   "fields":{"resource":"motd","error":"open /etc/motd: permission denied","attempts":3,"log_kind":"entry","log_seq":7,"steward_id":"sw-aaa","service_name":"steward","component":"execution"}}},
 {"detection":{"timestamp":"2026-12-24T09:01:00Z","level":"INFO","message":"launcher started","source":"launcher"}},
 {"correlation_id":"c1","detection":{"timestamp":"2026-12-24T09:02:00Z","level":"WARN","message":"drift detected","source":"event"},
   "outcome":{"timestamp":"2026-12-24T09:02:05Z","level":"INFO","message":"drift corrected","source":"event"}},
 {"correlation_id":"c2","detection":{"timestamp":"2026-12-24T09:03:00Z","level":"WARN","message":"drift detected","source":"event"},
   "pending_outcome":true}
],"completeness":{"last_seen":"2026-12-24T09:30:00Z","window_start":"2026-12-23T10:00:00Z","truncated":true,
 "sources":{"steward":{"through":"2026-12-24T09:29:00Z","gaps":[{"from":"2026-12-24T08:00:00Z","to":"2026-12-24T08:10:00Z","count":12}]},
            "launcher":{"gaps":[]}}}}}`

// setLogsFlags sets flags of `cfg steward logs` for one test and restores the defaults.
func setLogsFlags(t *testing.T, flags map[string]string) {
	t.Helper()
	t.Cleanup(func() {
		for name := range flags {
			if f := stewardLogsCmd.Flags().Lookup(name); f != nil {
				require.NoError(t, f.Value.Set(f.DefValue))
			}
		}
	})
	for name, value := range flags {
		require.NoError(t, stewardLogsCmd.Flags().Set(name, value))
	}
}

// useLogsServer points the command at a test controller that resolves to stewards
// and serves next for every other request.
func useLogsServer(t *testing.T, stewards []StewardInfo, next http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(wrapWithMultiResolve(t, stewards, next))
	origURL, origInsecure := stewardURL, stewardTLSInsecure
	t.Cleanup(func() {
		server.Close()
		stewardURL, stewardTLSInsecure = origURL, origInsecure
	})
	stewardURL, stewardTLSInsecure = server.URL, true
}

func answerWith(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

var oneSteward = []StewardInfo{{ID: "sw-aaa", DNA: &StewardInfoDNA{Hostname: "host-a"}}}

// runLogs runs the command and returns stdout, stderr and the error.
func runLogs(t *testing.T, selector string) (string, string, error) {
	t.Helper()
	var stdout string
	var err error
	stderr := captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = runStewardLogs(stewardLogsCmd, []string{selector}) })
	})
	return stdout, stderr, err
}

func TestStewardLogs_OutputWithGap(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(logsGapAnswer))

	stdout, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)

	assert.Equal(t, `2026-12-24T09:00:00Z ERROR steward execution resource failed attempts=3 error=open /etc/motd: permission denied resource=motd
2026-12-24T09:01:00Z INFO launcher - launcher started
2026-12-24T09:02:00Z WARN event - drift detected
  outcome: 2026-12-24T09:02:05Z INFO event - drift corrected
2026-12-24T09:03:00Z WARN event - drift detected
  outcome: pending
`, stdout)
	assert.Equal(t, `Completeness of host-a#sw-aaa:
  Entries shown start no earlier than 2026-12-23T10:00:00Z.
  steward log: complete up to 2026-12-24T09:29:00Z, except the gaps below.
    gap: 12 entries missing between 2026-12-24T08:00:00Z and 2026-12-24T08:10:00Z.
  launcher log: the controller has not received this log, or only a part of it.
  Steward last seen 2026-12-24T09:30:00Z.
  The list is cut: older entries or gaps are left out. Raise --tail (now 100) or narrow the time range.
`, stderr)
}

func TestStewardLogs_NoEntriesAndNeverSeenSaidInWords(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(`{"data":{"events":[],"completeness":{"window_start":"2026-12-23T10:00:00Z","truncated":false,"sources":{"steward":{"gaps":[]}}}}}`))

	stdout, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "No entries match.")
	assert.Contains(t, stderr, "steward log: the controller has not received this log, or only a part of it.")
	assert.Contains(t, stderr, "launcher log: the controller did not say how complete it is.")
	assert.Contains(t, stderr, "The controller has no record of when this steward was last seen.")
	assert.NotContains(t, stderr, "cut")
}

func TestStewardLogs_AnswerWithoutCompletenessSaysSo(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(`{"data":{"events":[]}}`))

	_, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Contains(t, stderr, "The controller did not say how complete this answer is.")
}

func TestStewardLogs_UndecodableAnswerIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":       "<html>",
		"old line shape": `{"lines":[]}`,
		"no events":      `{"data":{"completeness":{}}}`,
		"null events":    `{"data":{"events":null}}`,
		"wrong type":     `{"data":{"events":"x"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			useLogsServer(t, oneSteward, answerWith(body))
			stdout, _, err := runLogs(t, "host-a")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "cannot read the logs answer")
			assert.Empty(t, stdout)
		})
	}
}

func TestStewardLogs_ControlCharactersNeverReachTheTerminal(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(`{"data":{"events":[{"detection":{"timestamp":"t\u001b[1m","level":"INFO\u009b","message":"a\u202e\u001b]0;x\u0007\nforged","component":"c\r","source":"steward\u007f",
"fields":{"k\u001b":"v\u001b[2J","nested":{"a":"\u009b"}}}}],"completeness":{"last_seen":"x\u001b[31m","window_start":"w\u001b","truncated":false,"sources":{"steward":{"through":"t\u001b","gaps":[{"from":"f\u001b","to":"t\u009b","count":1}]}}}}}`))

	stdout, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	for _, r := range stdout + stderr {
		assert.False(t, r != '\n' && unicode.In(r, unicode.Cc, unicode.Cf), "control character %U reached the terminal", r)
	}
	assert.Equal(t, 1, strings.Count(stdout, "\n"), "a message must not forge a line")
}

func TestStewardLogs_Query(t *testing.T) {
	for name, tc := range map[string]struct {
		flags map[string]string
		want  url.Values
	}{
		"defaults": {nil, url.Values{"tail": {"100"}}},
		"everything": {
			map[string]string{"tail": "5", "since": "24h", "until": "2026-12-24T10:00:00Z", "level": "warn, ERROR", "module": "file", "source": "events,launcher"},
			url.Values{"tail": {"5"}, "since": {"24h"}, "until": {"2026-12-24T10:00:00Z"}, "level": {"WARN,ERROR"}, "module": {"file"}, "source": {"events,launcher"}},
		},
		"log sources": {map[string]string{"source": "steward,launcher"}, url.Values{"tail": {"100"}, "source": {"steward,launcher"}}},
	} {
		t.Run(name, func(t *testing.T) {
			var got url.Values
			useLogsServer(t, oneSteward, func(w http.ResponseWriter, r *http.Request) {
				got = r.URL.Query()
				answerWith(logsGapAnswer)(w, r)
			})
			setLogsFlags(t, tc.flags)
			_, _, err := runLogs(t, "host-a")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestStewardLogs_BadValuesRefusedBeforeAnyRequest(t *testing.T) {
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	for name, flags := range map[string]map[string]string{
		"tail low":          {"tail": "0"},
		"tail high":         {"tail": "1001"},
		"since":             {"since": "yesterday"},
		"since negative":    {"since": "-1h"},
		"until":             {"until": "2026-12-24"},
		"since after until": {"since": future, "until": "1h"},
		"level":             {"level": "INFO,TRACE"},
		"level empty item":  {"level": "INFO,"},
		"source":            {"source": "controller"},
		"source empty":      {"source": ""},
		"module too long":   {"module": strings.Repeat("m", 129)},
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
			defer server.Close()
			origURL, origInsecure := stewardURL, stewardTLSInsecure
			t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
			stewardURL, stewardTLSInsecure = server.URL, true
			setLogsFlags(t, flags)

			_, _, err := runLogs(t, "host-a")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--")
			assert.Zero(t, requests)
		})
	}
}

func TestStewardLogs_JSONPassesTheAnswerThrough(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(logsGapAnswer))
	setLogsFlags(t, map[string]string{"json": "true"})

	stdout, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Empty(t, stderr)
	var entries []KeyedOutputEntry
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries))
	require.Len(t, entries, 1)
	assert.JSONEq(t, logsGapAnswer, string(entries[0].Payload))
}

func TestStewardLogs_JSONEscapesInvisibleCharacters(t *testing.T) {
	message := "del\x7f c1\u009b bidi\u202e tag\U000E0041 text\u00e9"
	answer := `{"data":{"events":[{"detection":{"message":"` + message + `"}}]}}`
	useLogsServer(t, oneSteward, answerWith(answer))
	setLogsFlags(t, map[string]string{"json": "true"})

	stdout, _, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Contains(t, stdout, `del\u007f c1\u009b bidi\u202e tag\udb40\udc41 text`+"\u00e9")
	var entries []KeyedOutputEntry
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries))
	require.Len(t, entries, 1)
	assert.JSONEq(t, answer, string(entries[0].Payload), "the value is unchanged")
}

func TestStewardLogs_SaysWhenTheControllerRemovedEntries(t *testing.T) {
	const answer = `{"data":{"events":[],"completeness":{"window_start":"2026-12-23T10:00:00Z","removed_through":"%s","sources":{}}}}`
	for removed, want := range map[string]bool{
		"2026-12-24T01:00:00Z": true,
		"2026-12-20T01:00:00Z": false,
	} {
		useLogsServer(t, oneSteward, answerWith(strings.Replace(answer, "%s", removed, 1)))
		_, stderr, err := runLogs(t, "host-a")
		require.NoError(t, err)
		assert.Equal(t, want, strings.Contains(stderr, "Entries up to "+removed+" may be missing"), stderr)
	}
}

func TestStewardLogs_SaysThatEntriesAreWithheld(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(`{"data":{"events":[],"completeness":{"withheld_before":"2026-12-24T01:00:00Z","sources":{"steward":{"through":"2026-12-24T09:00:00Z","gaps":[{"from":"2026-12-24T01:00:00Z","to":"2026-12-24T02:00:00Z","count":0}]}}}}}`))
	_, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Contains(t, stderr, "Entries before 2026-12-24T01:00:00Z may not be available to you.")
	assert.Contains(t, stderr, "gap: an unknown number of entries missing between 2026-12-24T01:00:00Z and 2026-12-24T02:00:00Z.")
}

func TestStewardLogs_CompletenessPerStewardAndFailureNamed(t *testing.T) {
	stewards := []StewardInfo{oneSteward[0], {ID: "sw-bbb", DNA: &StewardInfoDNA{Hostname: "host-b"}}}
	useLogsServer(t, stewards, func(w http.ResponseWriter, r *http.Request) {
		if stewardIDFromPath(r.URL.Path) == "sw-bbb" {
			answerWith(`{}`)(w, r)
			return
		}
		answerWith(logsGapAnswer)(w, r)
	})

	stdout, stderr, err := runLogs(t, "os:linux")
	require.Error(t, err)
	assert.Contains(t, stdout, "=== host-a#sw-aaa ===")
	assert.Contains(t, stderr, "Completeness of host-a#sw-aaa:")
	assert.Contains(t, stderr, "error: host-b#sw-bbb: cannot read the logs answer")
}

func TestStewardLogs_EventsOnlyHasNoCompleteness(t *testing.T) {
	useLogsServer(t, oneSteward, answerWith(`{"data":{"events":[],"completeness":{"window_start":"2026-12-23T10:00:00Z","truncated":false,"sources":{}}}}`))
	setLogsFlags(t, map[string]string{"source": "events"})

	_, stderr, err := runLogs(t, "host-a")
	require.NoError(t, err)
	assert.Contains(t, stderr, "Stored events carry no completeness information.")
}
