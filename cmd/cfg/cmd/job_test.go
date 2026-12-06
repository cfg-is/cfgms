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
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunJobSubmit_Success(t *testing.T) {
	wantJobID := "test-job-abc123"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/jobs", r.URL.Path)
		assert.Equal(t, http.MethodPost, r.Method)

		var body map[string]interface{}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, "all", body["selector"])
		assert.InDelta(t, float64(5), body["batch_size"], 0.01)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"job_id":       wantJobID,
				"status":       "pending",
				"target_count": 42,
			},
		})
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	origSelector := jobSelector
	origBatchSize := jobBatchSize
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
		jobSelector = origSelector
		jobBatchSize = origBatchSize
	})

	jobURL = ts.URL
	jobTLSInsecure = true
	jobSelector = "all"
	jobBatchSize = 5

	require.NoError(t, runJobSubmit(jobSubmitCmd, []string{}))
}

func TestRunJobSubmit_ServerError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"service unavailable"}}`))
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	origSelector := jobSelector
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
		jobSelector = origSelector
	})

	jobURL = ts.URL
	jobTLSInsecure = true
	jobSelector = "all"

	err := runJobSubmit(jobSubmitCmd, []string{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "job submission failed")
}

func TestRunJobStatus_Success(t *testing.T) {
	wantJobID := "status-job-xyz"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/jobs/"+wantJobID, r.URL.Path)
		assert.Equal(t, http.MethodGet, r.Method)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"ID":       wantJobID,
				"TenantID": "tenant-a",
				"Selector": "all",
				"Status":   "completed",
				"Steps":    []interface{}{},
			},
		})
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
	})

	jobURL = ts.URL
	jobTLSInsecure = true

	require.NoError(t, runJobStatus(jobStatusCmd, []string{wantJobID}))
}

func TestRunJobStatus_NotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
	})

	jobURL = ts.URL
	jobTLSInsecure = true

	err := runJobStatus(jobStatusCmd, []string{"nonexistent-id"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestRunJobStatus_WithSteps(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"ID":       "job-with-steps",
				"TenantID": "tenant-a",
				"Selector": "os:linux",
				"Status":   "running",
				"Steps": []interface{}{
					map[string]interface{}{
						"Index":      0,
						"StewardIDs": []string{"s1", "s2"},
						"Status":     "completed",
						"FailedIDs":  []string{},
					},
					map[string]interface{}{
						"Index":      1,
						"StewardIDs": []string{"s3"},
						"Status":     "running",
						"FailedIDs":  []string{"s3"},
					},
				},
			},
		})
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
	})

	jobURL = ts.URL
	jobTLSInsecure = true

	require.NoError(t, runJobStatus(jobStatusCmd, []string{"job-with-steps"}))
}

func TestRunJobStatus_ShowsRollbackJobID(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/jobs/job-rb", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"ID":       "job-rb",
				"TenantID": "tenant-a",
				"Selector": "all",
				"Status":   "rolled_back",
				"Steps": []interface{}{
					map[string]interface{}{
						"Index": 0, "StewardIDs": []string{"s-0"}, "Status": "rolled_back",
						"FailedIDs": []string{}, "RollbackJobID": "rb-123",
					},
					map[string]interface{}{
						"Index": 1, "StewardIDs": []string{"s-9"}, "Status": "failed",
						"FailedIDs": []string{"s-9"}, "RollbackJobID": "",
					},
					map[string]interface{}{
						"Index": 2, "StewardIDs": []string{"s-7"}, "Status": "completed",
						"FailedIDs": []string{}, "RollbackJobID": "rb-\x1b[31mevil",
					},
				},
			},
		})
	}))
	defer ts.Close()

	origURL := jobURL
	origInsecure := jobTLSInsecure
	t.Cleanup(func() {
		jobURL = origURL
		jobTLSInsecure = origInsecure
	})
	jobURL = ts.URL
	jobTLSInsecure = true

	out := captureStdout(t, func() {
		require.NoError(t, runJobStatus(jobStatusCmd, []string{"job-rb"}))
	})

	var header, row0, row1 string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "STEP"):
			header = line
		case len(fields) > 0 && fields[0] == "0":
			row0 = line
		case len(fields) > 0 && fields[0] == "1":
			row1 = line
		}
	}
	assert.Contains(t, header, "ROLLBACK JOB")
	assert.Contains(t, row0, "rb-123")
	require.NotEmpty(t, row1)
	fields := strings.Fields(row1)
	assert.Equal(t, "-", fields[len(fields)-1])
	assert.Contains(t, out, "rb-\\x1b[31mevil")
	assert.NotContains(t, out, "\x1b")
}

// jobControlFixture serves one job control route and records every request.
type jobControlFixture struct {
	requests []string
	status   int
	body     string
}

func newJobControlFixture(t *testing.T, status int, body string) *jobControlFixture {
	t.Helper()
	f := &jobControlFixture{status: status, body: body}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests = append(f.requests, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(ts.Close)

	origURL, origInsecure, origYes := jobURL, jobTLSInsecure, jobYes
	t.Cleanup(func() { jobURL, jobTLSInsecure, jobYes = origURL, origInsecure, origYes })
	jobURL, jobTLSInsecure, jobYes = ts.URL, true, false
	return f
}

func jobRecord(status string) string {
	return `{"data":{"ID":"job-1","TenantID":"t","Selector":"all","Status":` + strconvQuote(status) +
		`,"Steps":[],"PauseReason":"operator","ControlActions":null}}`
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func jobVerbCmd(verb string) *cobra.Command {
	switch verb {
	case "pause":
		return jobPauseCmd
	case "resume":
		return jobResumeCmd
	}
	return jobCancelCmd
}

func runJobVerb(t *testing.T, verb, stdin string, args ...string) (string, string, error) {
	t.Helper()
	return runJobVerbFrom(t, verb, strings.NewReader(stdin), args...)
}

func runJobVerbFrom(t *testing.T, verb string, stdin io.Reader, args ...string) (string, string, error) {
	t.Helper()
	c := jobVerbCmd(verb)
	var errOut bytes.Buffer
	c.SetIn(stdin)
	c.SetErr(&errOut)
	t.Cleanup(func() { c.SetIn(nil); c.SetErr(nil) })
	var err error
	out := captureStdout(t, func() { err = c.RunE(c, args) })
	return out, errOut.String(), err
}

func TestJobControl_SendsOnePostAndPrintsNewStatus(t *testing.T) {
	for verb, want := range map[string]string{"pause": "paused", "resume": "running", "cancel": "cancelled"} {
		t.Run(verb, func(t *testing.T) {
			f := newJobControlFixture(t, http.StatusOK, jobRecord(want))
			jobYes = true
			out, _, err := runJobVerb(t, verb, "", "job-1")
			require.NoError(t, err)
			assert.Equal(t, []string{"POST /api/v1/jobs/job-1/" + verb}, f.requests)
			assert.Contains(t, out, "Job ID:  job-1")
			assert.Contains(t, out, "Status:  "+want)
			if want == "paused" {
				assert.Contains(t, out, "Pause reason: operator")
			} else {
				assert.NotContains(t, out, "Pause reason")
			}
		})
	}
}

func TestJobControl_ErrorAnswersCarryServerMessage(t *testing.T) {
	cases := []struct {
		status  int
		body    string
		wantMsg string
	}{
		{http.StatusConflict, `{"error":{"code":"JOB_STATE_CONFLICT","message":"job state does not allow this action"},"timestamp":"x"}`, "job state does not allow this action"},
		{http.StatusNotFound, `{"error":{"code":"NOT_FOUND","message":"Job not found"},"timestamp":"x"}`, "Job not found"},
	}
	for _, verb := range []string{"pause", "resume", "cancel"} {
		for _, tc := range cases {
			t.Run(verb+"_"+http.StatusText(tc.status), func(t *testing.T) {
				newJobControlFixture(t, tc.status, tc.body)
				jobYes = true
				out, _, err := runJobVerb(t, verb, "", "job-1")
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantMsg)
				assert.NotContains(t, err.Error(), `"code"`)
				assert.NotContains(t, out, "Status:")
			})
		}
	}
}

func TestJobControl_NonEnvelopeErrorNamesHTTPStatus(t *testing.T) {
	for _, verb := range []string{"pause", "resume", "cancel"} {
		t.Run(verb, func(t *testing.T) {
			newJobControlFixture(t, http.StatusBadGateway, "<html>upstream</html>")
			jobYes = true
			out, _, err := runJobVerb(t, verb, "", "job-1")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "502 Bad Gateway")
			assert.NotContains(t, err.Error(), "upstream")
			assert.NotContains(t, out, "Status:")
		})
	}
}

func TestJobControl_ErrorMessageIsEscaped(t *testing.T) {
	newJobControlFixture(t, http.StatusConflict, `{"error":{"code":"X","message":"bad \u001b[31mstate"}}`)
	_, _, err := runJobVerb(t, "pause", "", "job-1")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), `\x1b[31mstate`)
}

func TestJobCancel_ConfirmationGate(t *testing.T) {
	for _, answer := range []string{"n\n", "\n", "", "maybe\n"} {
		t.Run("declined_"+strings.TrimSpace(answer), func(t *testing.T) {
			f := newJobControlFixture(t, http.StatusOK, jobRecord("cancelled"))
			out, errOut, err := runJobVerb(t, "cancel", answer, "job-1")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "aborted")
			assert.Empty(t, f.requests)
			assert.Contains(t, errOut, "[y/N]")
			assert.Contains(t, errOut, "Nothing was cancelled")
			assert.NotContains(t, out, "Status:")
		})
	}
	for _, answer := range []string{"y\n", "YES\n"} {
		t.Run("accepted_"+strings.TrimSpace(answer), func(t *testing.T) {
			f := newJobControlFixture(t, http.StatusOK, jobRecord("cancelled"))
			out, _, err := runJobVerb(t, "cancel", answer, "job-1")
			require.NoError(t, err)
			assert.Equal(t, []string{"POST /api/v1/jobs/job-1/cancel"}, f.requests)
			assert.Contains(t, out, "Status:  cancelled")
		})
	}
}

// A terminal stays open after the operator presses Enter: the prompt must take
// the empty line as "no" and not wait for more input.
func TestJobCancel_BareEnterOnOpenInputDeclines(t *testing.T) {
	f := newJobControlFixture(t, http.StatusOK, jobRecord("cancelled"))
	stdin, operator := io.Pipe()
	t.Cleanup(func() { _ = operator.Close() })
	go func() { _, _ = operator.Write([]byte("\n")) }()

	type result struct {
		errOut string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		_, errOut, err := runJobVerbFrom(t, "cancel", stdin, "job-1")
		done <- result{errOut, err}
	}()

	select {
	case r := <-done:
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "aborted")
		assert.Contains(t, r.errOut, "Nothing was cancelled")
		assert.Empty(t, f.requests)
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt kept waiting after a bare Enter")
	}
}

func TestJobPauseResume_AcceptYesFlagWithoutError(t *testing.T) {
	for verb, want := range map[string]string{"pause": "paused", "resume": "running"} {
		t.Run(verb, func(t *testing.T) {
			f := newJobControlFixture(t, http.StatusOK, jobRecord(want))
			c := jobVerbCmd(verb)
			require.NoError(t, c.ParseFlags([]string{"-y"}))
			require.True(t, jobYes)
			_, errOut, err := runJobVerb(t, verb, "", "job-1")
			require.NoError(t, err)
			assert.Len(t, f.requests, 1)
			assert.NotContains(t, errOut, "[y/N]")
		})
	}
}

func TestJobControl_JobIDIsPathEscaped(t *testing.T) {
	f := newJobControlFixture(t, http.StatusOK, jobRecord("paused"))
	_, _, err := runJobVerb(t, "pause", "", "a b/../c")
	require.NoError(t, err)
	assert.Equal(t, []string{"POST /api/v1/jobs/a%20b%2F..%2Fc/pause"}, f.requests)
}

func TestJobControl_ResponseStatusIsEscaped(t *testing.T) {
	newJobControlFixture(t, http.StatusOK, jobRecord("\x1b[31mpaused"))
	out, _, err := runJobVerb(t, "pause", "", "job-1")
	require.NoError(t, err)
	assert.NotContains(t, out, "\x1b")
	assert.Contains(t, out, `\x1b[31mpaused`)
}

func TestJobControl_RequiresExactlyOneArg(t *testing.T) {
	for _, c := range []*cobra.Command{jobPauseCmd, jobResumeCmd, jobCancelCmd} {
		require.Error(t, c.Args(c, nil))
		require.Error(t, c.Args(c, []string{"a", "b"}))
		require.NoError(t, c.Args(c, []string{"a"}))
	}
}

func jobStatusServer(t *testing.T, data string) {
	t.Helper()
	newJobControlFixture(t, http.StatusOK, `{"data":`+data+`}`)
}

func TestRunJobStatus_ShowsPauseReasonAndControlActions(t *testing.T) {
	jobStatusServer(t, `{"ID":"job-p","TenantID":"t","Selector":"all","Status":"paused","Steps":[],
		"PauseReason":"step_failed",
		"ControlActions":[{"Action":"pause","Actor":"alice","At":"2026-12-03T10:00:00+02:00"},
		{"Action":"resume","Actor":"bob\u001b[1m","At":"2026-12-03T09:30:00Z"}]}`)
	out := captureStdout(t, func() { require.NoError(t, runJobStatus(jobStatusCmd, []string{"job-p"})) })
	assert.Contains(t, out, "Pause reason: step_failed")
	assert.Contains(t, out, "No steps yet.")
	assert.Contains(t, out, "ACTION")
	assert.Regexp(t, `pause\s+alice\s+2026-12-03T08:00:00Z`, out)
	assert.Regexp(t, `resume\s+bob\\x1b\[1m\s+2026-12-03T09:30:00Z`, out)
	assert.NotContains(t, out, "\x1b")
}

func TestRunJobStatus_OmitsControlSectionsWhenAbsent(t *testing.T) {
	jobStatusServer(t, `{"ID":"job-r","TenantID":"t","Selector":"all","Status":"running",
		"Steps":[{"Index":0,"StewardIDs":["s"],"Status":"running","FailedIDs":[]}],
		"PauseReason":"","ControlActions":null}`)
	out := captureStdout(t, func() { require.NoError(t, runJobStatus(jobStatusCmd, []string{"job-r"})) })
	assert.NotContains(t, out, "Pause reason")
	assert.NotContains(t, out, "ACTION")
	assert.Contains(t, out, "STEP")
}
