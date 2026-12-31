// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/steward/operatorroster"
	"github.com/cfgis/cfgms/pkg/logging"
)

// connectReportPath is the controller endpoint that records why a steward cannot
// open its control connection. It is called over HTTPS with the steward's client
// certificate, because the control connection is the thing that fails.
const connectReportPath = "/api/v1/public/steward-connection-report"

const (
	// connectReportInterval is the least time between the starts of two reports.
	connectReportInterval = 15 * time.Second
	// connectReportTimeout bounds one report request.
	connectReportTimeout = 10 * time.Second
	// connectReportStopGrace is how long stop lets a report that is due be sent. A
	// steward whose identity was refused disconnects right after the failed attempt.
	connectReportStopGrace = 2 * time.Second
	// connectReportNotNeededPause is the wait after "recorded": false. The controller needs
	// no report of a steward that has connected, but does of one that an operator restores
	// from another status before it ever connected.
	connectReportNotNeededPause = time.Hour
	// connectReportForbiddenPause and connectReportNoRoutePause are the waits after a
	// controller that answers 403 or 404. The controller counts a 403 towards the
	// failure limit of the source address, which a site shares. A 404 comes from a
	// controller version without the route, which can be one node of a cluster.
	connectReportForbiddenPause = time.Hour
	connectReportNoRoutePause   = 10 * time.Minute
	// connectReportMaxResponse bounds the part of a response that is read.
	connectReportMaxResponse = 4 << 10
)

// connectReport is the body of one report.
type connectReport struct {
	Code    string `json:"code"`
	Address string `json:"address"`
}

// connectReporter sends connection failure reports from one goroutine of its own,
// so that a report never delays or fails a connection. Only the latest report
// waits to be sent. report and stop accept a nil receiver.
type connectReporter struct {
	client   *TransportClient
	interval time.Duration
	// wake holds one token while a report waits.
	wake chan struct{}
	// stopping is closed when stop is called, through stopOnce.
	stopping chan struct{}
	stopOnce sync.Once
	// done is closed when the goroutine has ended.
	done   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	pending *connectReport
	started bool
	// closed is set for good: no further report is taken.
	closed bool

	// lastFailure is the outcome of the last failed report that was logged. Only
	// the goroutine uses it.
	lastFailure string
}

func newConnectReporter(c *TransportClient) *connectReporter {
	ctx, cancel := context.WithCancel(context.Background())
	return &connectReporter{
		client:   c,
		interval: connectReportInterval,
		wake:     make(chan struct{}, 1),
		stopping: make(chan struct{}),
		done:     make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// report takes one failed connection attempt. It does not block.
func (r *connectReporter) report(code, address string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.pending = &connectReport{Code: code, Address: address}
	if !r.started {
		r.started = true
		go r.run()
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// stop takes no further report and returns when the goroutine has ended. A report in
// progress, or one that waits and is due, gets connectReportStopGrace to be sent; one
// that waits for the interval is dropped.
func (r *connectReporter) stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	started := r.started
	r.mu.Unlock()
	r.stopOnce.Do(func() { close(r.stopping) })
	if started {
		select {
		case <-r.done:
		case <-time.After(connectReportStopGrace):
		}
	}
	r.cancel()
	if started {
		<-r.done
	}
}

func (r *connectReporter) run() {
	defer close(r.done)
	var next time.Time
	for {
		select {
		case <-r.stopping:
		case <-r.wake:
		}
		if !r.waitUntil(next) {
			return
		}
		report := r.take()
		if report == nil {
			select {
			case <-r.stopping:
				return
			default:
				continue
			}
		}

		start := time.Now()
		pause, end := r.deliver(*report)
		if end {
			r.mu.Lock()
			r.closed = true
			r.mu.Unlock()
			return
		}
		next = start.Add(pause)
	}
}

// waitUntil waits for at. It returns false when stop is called before that.
func (r *connectReporter) waitUntil(at time.Time) bool {
	wait := time.Until(at)
	if wait <= 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-r.stopping:
		return false
	case <-timer.C:
		return true
	}
}

// take returns the report that waits, or nil.
func (r *connectReporter) take() *connectReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	report := r.pending
	r.pending = nil
	return report
}

// deliver sends one report and logs a failure whose outcome differs from the
// last one. pause is the least time from the start of this report to the next; end is
// true when no further report is to be sent.
func (r *connectReporter) deliver(report connectReport) (pause time.Duration, end bool) {
	url, err := operatorroster.BuildControllerURL(r.client.controllerHTTPSBaseURL, connectReportPath)
	if err != nil {
		r.client.logger.Warn("connection failures are not reported to the controller",
			"error", logging.SanitizeLogValue(err.Error()))
		return 0, true
	}

	outcome, recorded, err := r.send(url, report)
	if r.ctx.Err() != nil {
		return 0, true
	}
	if err == nil {
		r.lastFailure = ""
		if !recorded {
			return connectReportNotNeededPause, false
		}
		return r.interval, false
	}
	if outcome != r.lastFailure {
		r.lastFailure = outcome
		r.client.logger.Warn("could not report the connection failure to the controller",
			"code", logging.SanitizeLogValue(report.Code),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	switch outcome {
	case outcomeForbidden:
		return connectReportForbiddenPause, false
	case outcomeNoRoute:
		return connectReportNoRoutePause, false
	}
	return r.interval, false
}

// Outcomes of send after which the next report waits longer than the interval.
var (
	outcomeForbidden = statusOutcome(http.StatusForbidden)
	outcomeNoRoute   = statusOutcome(http.StatusNotFound)
)

func statusOutcome(code int) string { return fmt.Sprintf("status %d", code) }

// send posts report to url. outcome names the kind of a failure and err describes
// it. recorded is false without an error when the controller needs no report now.
func (r *connectReporter) send(url string, report connectReport) (outcome string, recorded bool, err error) {
	body, err := json.Marshal(report)
	if err != nil {
		return "encode", false, err
	}
	httpClient, err := r.client.buildControllerHTTPClient()
	if err != nil {
		return "client", false, err
	}
	// A redirect is not followed: the report goes to the configured controller.
	once := *httpClient
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer once.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(r.ctx, connectReportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "request", false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := once.Do(req)
	if err != nil {
		return "network", false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		outcome := statusOutcome(resp.StatusCode)
		return outcome, false, fmt.Errorf("controller answered %s", outcome)
	}

	var answer struct {
		Data struct {
			Recorded *bool `json:"recorded"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, connectReportMaxResponse)).Decode(&answer); err != nil {
		return "response", false, fmt.Errorf("read the controller's answer: %w", err)
	}
	if answer.Data.Recorded == nil {
		return "response", false, fmt.Errorf("the controller's answer does not say whether the report was recorded")
	}
	return "", *answer.Data.Recorded, nil
}
