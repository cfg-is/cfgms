// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package stewardremoval is the contract between a steward and its controller for
// the report of a remote removal: the path, the document and its limits, and the
// send over HTTPS.
package stewardremoval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ReportPath is the controller endpoint a removal report is posted to.
const ReportPath = "/api/v1/public/steward-removal-report"

// Outcome says how a removal ended.
type Outcome string

// The known outcomes.
const (
	OutcomeFinished Outcome = "finished"
	OutcomeFailed   Outcome = "failed"
)

// StartTimeout bounds how long a steward takes to start the job of a removal.
const StartTimeout = 3 * time.Minute

// Limits of a report. Text limits are in bytes.
const (
	MaxReasonBytes = 1000
	MaxLeftNotes   = 20
	MaxLeftBytes   = 300
)

// maxReportBytes bounds an encoded report. The largest report Validate accepts
// fits in it when encoded without HTML escaping.
const maxReportBytes = 16 << 10

// maxAnswerBytes bounds how much of an answer's body Send reads.
const maxAnswerBytes = 4 << 10

var executionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ErrUnsupported means a device cannot remove its agent in a job of its own.
var ErrUnsupported = errors.New("remote removal is not supported")

// ErrStillRunning means that a removal cannot be taken back, because it is one
// that another request started.
var ErrStillRunning = errors.New("an earlier removal of this device is still running")

// ErrRefused wraps a 4xx answer that sending the same report again cannot change.
var ErrRefused = errors.New("controller refused the removal report")

// ErrDenied wraps a 401, 403 or 404 answer. A rollout or a proxy can give one,
// so the report is worth sending again for a limited time.
var ErrDenied = errors.New("the removal report was not let through")

// Report is what a removal job tells the controller.
type Report struct {
	ExecutionID string  `json:"execution_id"`
	Outcome     Outcome `json:"outcome"`
	// Reason says why a failed removal failed. A finished one has none.
	Reason string `json:"reason,omitempty"`
	// Left holds short notes of what stays on the device.
	Left []string `json:"left,omitempty"`
}

// ValidExecutionID reports whether id is 1 to 128 characters of [A-Za-z0-9_-].
func ValidExecutionID(id string) bool { return executionIDPattern.MatchString(id) }

// Validate checks the report against the contract. The errors carry no value of
// the report.
func (r Report) Validate() error {
	if !ValidExecutionID(r.ExecutionID) {
		return errors.New("removal report: invalid execution id")
	}
	if err := r.validateOutcome(); err != nil {
		return err
	}
	return r.validateText()
}

func (r Report) validateOutcome() error {
	switch {
	case r.Outcome != OutcomeFinished && r.Outcome != OutcomeFailed:
		return errors.New("removal report: unknown outcome")
	case r.Outcome == OutcomeFailed && r.Reason == "":
		return errors.New("removal report: a failed report needs a reason")
	case r.Outcome == OutcomeFinished && r.Reason != "":
		return errors.New("removal report: a finished report has no reason")
	}
	return nil
}

func (r Report) validateText() error {
	if !validText(r.Reason, MaxReasonBytes) {
		return errors.New("removal report: invalid reason")
	}
	if len(r.Left) > MaxLeftNotes {
		return errors.New("removal report: too many notes")
	}
	for _, note := range r.Left {
		if !validText(note, MaxLeftBytes) {
			return errors.New("removal report: invalid note")
		}
	}
	return nil
}

// unshown reports whether r is a control character or a format character, which has
// no shape of its own and can change the order in which the text around it is shown.
func unshown(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// validText reports whether s is at most limit bytes of UTF-8 with no control or
// format character.
func validText(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && strings.IndexFunc(s, unshown) < 0
}

// CleanText makes any text fit the rules of a report: invalid UTF-8 is dropped,
// each control or format character becomes a space, and the result is cut on a rune
// boundary to at most max bytes.
func CleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unshown(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) <= max {
		return s
	}
	cut := 0
	for i := range s {
		if i > max {
			break
		}
		cut = i
	}
	return s[:cut]
}

// Decode reads one report of at most 16 KiB and validates it. Unknown fields,
// invalid UTF-8 and data after the document are refused.
func Decode(r io.Reader) (Report, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return Report{}, fmt.Errorf("removal report: read: %w", err)
	}
	if len(data) > maxReportBytes {
		return Report{}, errors.New("removal report: document is too large")
	}
	// encoding/json replaces invalid UTF-8 instead of refusing it.
	if !utf8.Valid(data) {
		return Report{}, errors.New("removal report: document is not UTF-8")
	}
	report, err := decodeOne(data)
	if err != nil {
		return Report{}, err
	}
	if err := report.Validate(); err != nil {
		return Report{}, err
	}
	return report, nil
}

// decodeOne decodes data as exactly one report document.
func decodeOne(data []byte) (Report, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var report Report
	if err := dec.Decode(&report); err != nil {
		return Report{}, fmt.Errorf("removal report: decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Report{}, errors.New("removal report: data after the document")
	}
	return report, nil
}

// encode writes r as JSON without HTML escaping, which would let a valid report
// outgrow the size Decode accepts.
func encode(r Report) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("removal report: encode: %w", err)
	}
	return buf.Bytes(), nil
}

// BuildReportURL returns the report URL under the controller's HTTPS REST base.
// An empty, unparsable, host-less or non-https base is refused.
// The rules follow operatorroster.BuildManifestURL, which pkg may not import.
func BuildReportURL(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse controller HTTPS base URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", errors.New("controller HTTPS base URL must be an https URL with a host")
	}
	resolved := *u
	resolved.Path = strings.TrimSuffix(u.Path, "/") + ReportPath
	resolved.RawPath = ""
	resolved.RawQuery = ""
	resolved.Fragment = ""
	return resolved.String(), nil
}

// Send posts r to the controller at base. A 200 or 204 answer is success. A
// redirect is not followed and is an error. client is not changed; it carries the
// TLS identity. An error that wraps ErrRefused cannot be cured by sending again;
// one that wraps ErrDenied may be, soon.
// No error carries the body of an answer.
func Send(ctx context.Context, client *http.Client, base string, r Report) error {
	if client == nil {
		return errors.New("removal report: no HTTP client")
	}
	req, err := newRequest(ctx, base, r)
	if err != nil {
		return err
	}
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := direct.Do(req)
	if err != nil {
		return fmt.Errorf("send removal report: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Reading a short body lets the connection be reused; its content is unused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswerBytes))
	return answerError(resp.StatusCode)
}

// newRequest validates r and builds its POST.
func newRequest(ctx context.Context, base string, r Report) (*http.Request, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	target, err := BuildReportURL(base)
	if err != nil {
		return nil, err
	}
	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("removal report: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

// answerError turns the status of an answer into the result of Send.
func answerError(status int) error {
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return fmt.Errorf("%w: status %d", ErrDenied, status)
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
	default:
		if status >= 400 && status < 500 {
			return fmt.Errorf("%w: status %d", ErrRefused, status)
		}
	}
	return fmt.Errorf("send removal report: unexpected status %d", status)
}
