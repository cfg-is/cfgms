// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/health"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
)

// osquerySignalsServer returns a test server with a real health collector, the
// given dispatcher, a fleet of the given steward IDs and a person who may ask them.
func osquerySignalsServer(t *testing.T, disp stewardOsqueryDispatcher, withCollector bool, ids ...string) (*Server, *Principal, *health.Collector) {
	t.Helper()
	devices := make([]fleet.StewardData, len(ids))
	for i, id := range ids {
		devices[i] = fqDevice(id, asMSPA, "linux")
	}
	server, person := fqServer(t, devices...)
	var collector *health.Collector
	if withCollector {
		collector = health.NewCollector(nil, nil, nil, nil)
		server.healthCollector = collector
	}
	server.SetOsqueryDispatcher(disp)
	return server, person, collector
}

func osquerySignalText(t *testing.T, collector *health.Collector) string {
	t.Helper()
	var sb strings.Builder
	require.NoError(t, collector.Signals().WriteText(&sb))
	return sb.String()
}

func TestOsqueryQuerySignalsOk(t *testing.T) {
	disp := &stubOsqueryDispatcher{rows: []map[string]string{{"days": "1"}}}
	server, person, collector := osquerySignalsServer(t, disp, true, "steward-1", "steward-2")

	answered(t, postFleetQuery(t, server, person, uptimeOfAll()))

	text := osquerySignalText(t, collector)
	assert.Contains(t, text, `cfgms_osquery_queries_total{outcome="ok"} 1`)
	assert.NotContains(t, text, `outcome="partial"`)
	assert.NotContains(t, text, `outcome="failed"`)
	assert.Contains(t, text, `cfgms_osquery_steward_results_total{result="steward_ok"} 2`)
	assert.NotContains(t, text, `steward_failed"}`)
	assert.Contains(t, text, "cfgms_osquery_query_duration_seconds_count 1")
	assert.Contains(t, text, "cfgms_osquery_query_duration_seconds_bucket{le=\"+Inf\"} 1")

	for _, forbidden := range []string{"uptime", "steward-1", "steward-2", "SELECT"} {
		assert.NotContains(t, text, forbidden, "no fact kind, query text or steward ID in the exposition")
	}
}

func TestOsqueryQuerySignalsPartial(t *testing.T) {
	disp := &partialOsqueryDispatcher{
		failSteward: "steward-2",
		failErr:     stewardosquery.ErrStewardNotConnected,
		rows:        []map[string]string{{"days": "1"}},
	}
	server, person, collector := osquerySignalsServer(t, disp, true, "steward-1", "steward-2", "steward-3")

	answered(t, postFleetQuery(t, server, person, uptimeOfAll()))

	text := osquerySignalText(t, collector)
	assert.Contains(t, text, `cfgms_osquery_queries_total{outcome="partial"} 1`)
	assert.Contains(t, text, `cfgms_osquery_steward_results_total{result="steward_failed"} 1`)
	assert.Contains(t, text, `cfgms_osquery_steward_results_total{result="steward_ok"} 2`)
	assert.Contains(t, text, "cfgms_osquery_query_duration_seconds_count 1")
	assert.NotContains(t, text, "steward-2")
}

// A steward with a part of its rows did answer.
func TestOsqueryQuerySignalsPartialStewardIsOK(t *testing.T) {
	disp := newRoutedOsqueryDispatcher(nil, nil)
	disp.partial = map[string]string{"steward-1": "the device cut the answer: row limit"}
	server, person, collector := osquerySignalsServer(t, disp, true, "steward-1")

	got := answered(t, postFleetQuery(t, server, person, uptimeOfAll()))
	assert.Equal(t, 1, got.Summary.Partial)

	text := osquerySignalText(t, collector)
	assert.Contains(t, text, `cfgms_osquery_queries_total{outcome="ok"} 1`)
	assert.Contains(t, text, `cfgms_osquery_steward_results_total{result="steward_ok"} 1`)
	assert.NotContains(t, text, `result="steward_failed"`)
}

func TestOsqueryQuerySignalsFailed(t *testing.T) {
	disp := &stubOsqueryDispatcher{err: stewardosquery.ErrStewardNotConnected}
	server, person, collector := osquerySignalsServer(t, disp, true, "steward-1", "steward-2")

	answered(t, postFleetQuery(t, server, person, uptimeOfAll()))

	text := osquerySignalText(t, collector)
	assert.Contains(t, text, `cfgms_osquery_queries_total{outcome="failed"} 1`)
	assert.Contains(t, text, `cfgms_osquery_steward_results_total{result="steward_failed"} 2`)
	assert.NotContains(t, text, `result="steward_ok"`)
	assert.Contains(t, text, "cfgms_osquery_query_duration_seconds_count 1")

	// A request that asks no device records nothing further: one that is refused, one
	// that matches none and one that reads stored facts.
	refusedWith(t, postFleetQuery(t, server, person, byIDs("passwords", []string{"steward-1"})),
		http.StatusBadRequest, "INVALID_QUESTION")
	answered(t, postFleetQuery(t, server, person, byIDs("uptime", []string{"no-such"})))
	fqStored(t, server, nil, nil)
	answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"no-such"})))
	answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"steward-1"})))
	text = osquerySignalText(t, collector)
	assert.Contains(t, text, `cfgms_osquery_queries_total{outcome="failed"} 1`)
	assert.NotContains(t, text, `outcome="ok"`)
	assert.Contains(t, text, "cfgms_osquery_query_duration_seconds_count 1")
}

func TestOsqueryQuerySignalsNilCollector(t *testing.T) {
	disp := &stubOsqueryDispatcher{rows: []map[string]string{{"days": "1"}}}
	server, person, _ := osquerySignalsServer(t, disp, false, "steward-1")
	require.Nil(t, server.healthCollector)

	answered(t, postFleetQuery(t, server, person, uptimeOfAll()))
	assert.Len(t, disp.calls, 1)
}

// docSignalRow returns the cells of the row of the signal document's table whose
// first cell is the backticked metric name.
func docSignalRow(t *testing.T, doc, name string) []string {
	t.Helper()
	prefix := "| `" + name + "` |"
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		require.Len(t, cells, 5, "%s: the row must have metric, type, labels, buckets and meaning", name)
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		return cells
	}
	require.Failf(t, "signal row missing", "%s has no row in %s", name, signalDocPath)
	return nil
}

// TestOsqueryQuerySignalsMatchDoc drives a real live-query fan-out, so the lazily
// registered osquery instruments exist, and compares each one's type, labels,
// buckets and help text with its row in the signal document. The server package's
// doc test cannot reach this endpoint (it needs a strong-assurance principal), so
// this test owns the check for these three signals.
func TestOsqueryQuerySignalsMatchDoc(t *testing.T) {
	disp := &partialOsqueryDispatcher{
		failSteward: "steward-2",
		failErr:     errors.New("steward not connected to osquery stream"),
		rows:        []map[string]string{{"days": "1"}},
	}
	server, person, collector := osquerySignalsServer(t, disp, true, "steward-1", "steward-2")
	answered(t, postFleetQuery(t, server, person, uptimeOfAll()))

	text := osquerySignalText(t, collector)
	b, err := os.ReadFile(filepath.FromSlash(signalDocPath))
	require.NoError(t, err, "the signal document must exist")
	doc := string(b)

	labelName := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="`)
	leValue := regexp.MustCompile(`le="([^"]+)"`)

	for _, name := range []string{
		"cfgms_osquery_query_duration_seconds",
		"cfgms_osquery_queries_total",
		"cfgms_osquery_steward_results_total",
	} {
		var kind, help string
		labels := map[string]bool{}
		var buckets []string
		for _, line := range strings.Split(text, "\n") {
			switch {
			case strings.HasPrefix(line, "# HELP "+name+" "):
				help = strings.TrimPrefix(line, "# HELP "+name+" ")
			case strings.HasPrefix(line, "# TYPE "+name+" "):
				kind = strings.TrimPrefix(line, "# TYPE "+name+" ")
			case strings.HasPrefix(line, name+"{") || strings.HasPrefix(line, name+"_bucket{"):
				pairs := line[strings.Index(line, "{"):strings.Index(line, "}")]
				for _, m := range labelName.FindAllStringSubmatch(pairs, -1) {
					if m[1] != "le" {
						labels[m[1]] = true
					}
				}
				if le := leValue.FindStringSubmatch(pairs); le != nil && le[1] != "+Inf" {
					buckets = append(buckets, le[1])
				}
			}
		}
		require.NotEmpty(t, kind, "%s must be registered once a fan-out ran", name)

		wantLabels := make([]string, 0, len(labels))
		for l := range labels {
			wantLabels = append(wantLabels, l)
		}
		sort.Strings(wantLabels)

		cells := docSignalRow(t, doc, name)
		var docLabels, docBuckets []string
		for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cells[2], -1) {
			docLabels = append(docLabels, m[1])
		}
		sort.Strings(docLabels)
		if cells[3] != "—" {
			for _, v := range strings.Split(cells[3], ",") {
				docBuckets = append(docBuckets, strings.TrimSpace(v))
			}
		}

		assert.Equal(t, kind, cells[1], "%s: type", name)
		assert.Equal(t, help, cells[4], "%s: meaning must be the registry's help text", name)
		assert.Equal(t, wantLabels, append([]string{}, docLabels...), "%s: labels", name)
		assert.Equal(t, buckets, docBuckets, "%s: buckets", name)
	}

	// Both result and outcome values the fan-out produced are listed with their metric.
	for _, v := range []string{"steward_ok", "steward_failed", "partial"} {
		assert.Contains(t, text, v)
		assert.Contains(t, doc, "`"+v+"`", "label value %s must be documented", v)
	}
}
