// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The fact kind software (Issue #6542): Windows devices are answered from the stored
// DNA, the others are asked over real query streams.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cfgis/cfgms/api/proto/common"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/fleet"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// fqFragmentServer is a server with a person who may ask kinds, and a real DNA store
// that holds one fragment for each of the devices named in fragments.
func fqFragmentServer(t *testing.T, name string, kinds []string, fragments map[string]*common.Fragment, devices ...fleet.StewardData) (*Server, *Principal) {
	t.Helper()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(devices...)
	askingKinds(t, server, asMSPA, "fq-"+name, 200, kinds...)
	person := fqPerson(t, server, "fq-"+name+"-person", asMSPA, "fq-"+name)
	storage := fqStored(t, server, nil, nil)
	for id, fragment := range fragments {
		require.NoError(t, storage.Store(context.Background(), id, &common.DNA{
			Id: id, Fragments: []*common.Fragment{fragment},
			LastUpdated: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)),
		}, nil))
	}
	return server, person
}

// fqSoftwareServer is a server with a person who may ask software and os, and a real
// DNA store that holds the programs of the devices named in programs.
func fqSoftwareServer(t *testing.T, name string, programs map[string][]string, devices ...fleet.StewardData) (*Server, *Principal) {
	t.Helper()
	fragments := map[string]*common.Fragment{}
	for id, names := range programs {
		inventory := pkgdna.SoftwareInventory{Total: len(names), Complete: true}
		for _, program := range names {
			inventory.Programs = append(inventory.Programs, pkgdna.SoftwareProgram{Name: program, Version: "2.0", Publisher: "acme-corp"})
		}
		fragment, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", inventory.State())
		require.NoError(t, err)
		fragments[id] = fragment
	}
	return fqFragmentServer(t, name, []string{"software", "os"}, fragments, devices...)
}

func softwareAnswer(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
	return &transportpb.OsqueryQueryResponse{
		Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
		TableJson: []byte(`{"columns":["name","version","publisher"],"rows":[["editor","1.0",""]]}`),
	}
}

func (a fqAnswer) sources() map[string]string {
	sources := map[string]string{}
	for _, d := range a.Devices {
		sources[d.DeviceID] = d.Source
	}
	return sources
}

func TestFleetQuery_SoftwareOfWindowsAndLinux(t *testing.T) {
	t.Parallel()
	streams := newOsqueryStreams(t)
	server, person := fqSoftwareServer(t, "sw-mixed", map[string][]string{"w-1": {"editor", "viewer"}},
		fqDevice("w-1", asMSPA, "windows"), fqDevice("w-none", asMSPA, "windows"), fqDevice("x-1", asMSPA, "linux"),
		fqDevice("x-unknown", asMSPA, ""))
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "x-1", softwareAnswer)

	got := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "software", Selector: "all"}))
	assert.Equal(t, "mixed", got.Source)
	assert.Equal(t, map[string]string{"w-1": "answered", "w-none": "no_data", "x-1": "answered",
		"x-unknown": "not_available"}, got.outcomes())
	assert.Equal(t, map[string]string{"w-1": "stored", "w-none": "stored", "x-1": "live", "x-unknown": "live"}, got.sources())
	assert.Equal(t, []string{"Windows: the list holds the programs installed for the whole machine. " +
		"Store apps and programs installed for one user only are not included."}, got.Notes)
	require.Len(t, got.Devices[0].Rows, 2)
	assert.Equal(t, map[string]string{"name": "editor", "version": "2.0", "publisher": "acme-corp"}, got.Devices[0].Rows[0])
	require.NotNil(t, got.Devices[0].ObservedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), *got.Devices[0].ObservedAt)
	assert.Zero(t, server.osqueryQuestions.Load())
	assert.Zero(t, server.storedQuestions.Load())

	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 1)
	assert.Equal(t, "mixed", entries[0].Details["source"])
}

func TestFleetQuery_SoftwareOfWindowsOnlyNeedsNoDispatcher(t *testing.T) {
	t.Parallel()
	server, person := fqSoftwareServer(t, "sw-windows", map[string][]string{"w-1": {"editor"}},
		fqDevice("w-1", asMSPA, "windows"))
	server.osqueryDispatcher = nil
	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)

	got := answered(t, postFleetQuery(t, server, person, byIDs("software", []string{"w-1"})))
	assert.Equal(t, "stored", got.Source)
	assert.Equal(t, map[string]string{"w-1": "answered"}, got.outcomes())
	assert.Equal(t, map[string]string{"w-1": "stored"}, got.sources())
	assert.Len(t, got.Notes, 1)
	assert.Zero(t, server.storedQuestions.Load())
	assert.EqualValues(t, maxLiveOsqueryQuestions, server.osqueryQuestions.Load(), "no live place was touched")
	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 1)
	assert.Equal(t, "stored", entries[0].Details["source"])

	// Without a device nothing is asked: no dispatcher and no place is needed.
	got = answered(t, postFleetQuery(t, server, person, byIDs("software", []string{"no-such"})))
	assert.Empty(t, got.outcomes())
}

func TestFleetQuery_SoftwareOfLinuxOnlyNeedsNoStore(t *testing.T) {
	t.Parallel()
	streams := newOsqueryStreams(t)
	server, person := fqSoftwareServer(t, "sw-linux", nil, fqDevice("x-1", asMSPA, "linux"))
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "x-1", softwareAnswer)
	server.controllerService = nil
	server.storedQuestions.Store(maxStoredQuestions)

	got := answered(t, postFleetQuery(t, server, person, byIDs("software", []string{"x-1"})))
	assert.Equal(t, "live", got.Source)
	assert.Equal(t, map[string]string{"x-1": "answered"}, got.outcomes())
	assert.Empty(t, got.Notes)

	got = answered(t, postFleetQuery(t, server, person, byIDs("software", []string{"no-such"})))
	assert.Equal(t, "mixed", got.Source, "with no device it is the source of the kind")
	assert.Zero(t, server.osqueryQuestions.Load())
}

func TestFleetQuery_SoftwareNeedsBothPlacesOrTakesNone(t *testing.T) {
	t.Parallel()
	server, person := fqSoftwareServer(t, "sw-places", map[string][]string{"w-1": {"editor"}},
		fqDevice("w-1", asMSPA, "windows"), fqDevice("x-1", asMSPA, "linux"))
	server.SetOsqueryDispatcher(silentDispatcher{t})
	both := byIDs("software", []string{"w-1", "x-1"})

	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)
	refusedWith(t, postFleetQuery(t, server, person, both), http.StatusServiceUnavailable, "QUERY_BUSY")
	assert.Zero(t, server.storedQuestions.Load())
	assert.EqualValues(t, maxLiveOsqueryQuestions, server.osqueryQuestions.Load())

	server.osqueryQuestions.Store(0)
	server.storedQuestions.Store(maxStoredQuestions)
	refusedWith(t, postFleetQuery(t, server, person, both), http.StatusServiceUnavailable, "QUERY_BUSY")
	assert.Zero(t, server.osqueryQuestions.Load())
	assert.EqualValues(t, maxStoredQuestions, server.storedQuestions.Load())
}

func TestFleetQuery_SoftwareStoredAndLivePartShareOneRowBudget(t *testing.T) {
	// The JSON of one device's rows is about 2.8 MiB, so 14 devices have more than
	// the 32 MiB of a question.
	program := strings.Repeat("<", pkgdna.MaxSoftwareValueBytes)
	names := make([]string, 900)
	for i := range names {
		names[i] = program
	}
	programs := map[string][]string{}
	devices := []fleet.StewardResult{{ID: "x-1", Hostname: "x-1", TenantID: asMSPA, OS: "linux"}}
	for i := range 14 {
		id := fmt.Sprintf("w-%02d", i)
		programs[id] = names
		devices = append(devices, fleet.StewardResult{ID: id, Hostname: id, TenantID: asMSPA, OS: "windows"})
	}
	streams := newOsqueryStreams(t)
	server, person := fqSoftwareServer(t, "sw-budget", programs)
	server.SetOsqueryDispatcher(streams.handler)
	// The live rows are more than what the last stored row leaves free.
	liveRows := strings.TrimSuffix(strings.Repeat(`["editor","1.0",""],`, 200), ",")
	streams.connect(t, "x-1", &transportpb.OsqueryQueryResponse{
		Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
		TableJson: []byte(`{"columns":["name","version","publisher"],"rows":[` + liveRows + `]}`),
	})
	question, err := stewardosquery.NewQuestion("software", nil)
	require.NoError(t, err)

	answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
		devices: devices, started: time.Now(),
	})
	require.NoError(t, err)
	release()

	const allDevices = "the limit of 32 MiB for all devices of the whole question is reached"
	var total int
	entries := map[string]stewardosquery.DeviceAnswer{}
	for _, d := range answer.Devices {
		entries[d.DeviceID] = d
		for _, values := range d.Rows.Rows {
			row := map[string]string{}
			for i, column := range d.Rows.Columns {
				row[column] = values[i]
			}
			data, err := json.Marshal(row)
			require.NoError(t, err)
			total += len(data) + 2
		}
	}
	require.Len(t, entries, 15)
	assert.LessOrEqual(t, total, 32<<20)
	assert.Equal(t, stewardosquery.DeviceAnswered, entries["w-00"].Outcome, "the stored part is read first")
	assert.Equal(t, stewardosquery.DevicePartial, entries["w-13"].Outcome)
	assert.Contains(t, entries["w-13"].Reason, allDevices)
	assert.Equal(t, stewardosquery.DevicePartial, entries["x-1"].Outcome)
	assert.Contains(t, entries["x-1"].Reason, allDevices)
	assert.Less(t, len(entries["x-1"].Rows.Rows), 200)
}

func TestFleetQuery_SoftwareStoredPartIsReadBeforeASlowLivePart(t *testing.T) {
	t.Parallel()
	streams := newOsqueryStreams(t)
	server, person := fqSoftwareServer(t, "sw-slow", map[string][]string{"w-1": {"editor"}})
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "x-slow", func(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse { return nil })
	question, err := stewardosquery.NewQuestion("software", nil)
	require.NoError(t, err)

	// The live part uses all of the time that is left.
	answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
		devices: []fleet.StewardResult{{ID: "x-slow", TenantID: asMSPA, OS: "linux"}, {ID: "w-1", TenantID: asMSPA, OS: "windows"}},
		started: time.Now().Add(-questionTime + 5*time.Second),
	})
	require.NoError(t, err)
	release()
	outcomes := map[string]string{}
	for _, d := range answer.Devices {
		outcomes[d.DeviceID] = d.Outcome
	}
	assert.Equal(t, map[string]string{"w-1": stewardosquery.DeviceAnswered, "x-slow": stewardosquery.DeviceFailed}, outcomes)
}

func TestFleetQuery_SoftwareOfARefusedTenantKeepsItsSource(t *testing.T) {
	t.Parallel()
	server, person := fqSoftwareServer(t, "sw-refused", map[string][]string{"w-1": {"editor"}})
	question, err := stewardosquery.NewQuestion("software", nil)
	require.NoError(t, err)
	answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
		devices: []fleet.StewardResult{{ID: "w-1", TenantID: asMSPA, OS: "windows"},
			{ID: "x-gone", TenantID: "no-such-tenant", OS: "linux"}},
		started: time.Now(),
	})
	require.NoError(t, err)
	release()
	assert.Equal(t, stewardosquery.FactMixed, answer.Source, "all devices of the question count")
	at := slices.IndexFunc(answer.Devices, func(d stewardosquery.DeviceAnswer) bool { return d.DeviceID == "x-gone" })
	require.GreaterOrEqual(t, at, 0, "a refused device has an entry")
	assert.Equal(t, stewardosquery.DeviceRefused, answer.Devices[at].Outcome)
	assert.Equal(t, stewardosquery.FactLive, answer.Devices[at].Source)
}

func TestFleetQuery_KindsListTheSoftwarePlatforms(t *testing.T) {
	t.Parallel()
	server, person := fqSoftwareServer(t, "sw-kinds", nil)
	kinds := fleetKindsOf(t, server, person)
	assert.Equal(t, "mixed", kinds["software"].Source)
	assert.ElementsMatch(t, []string{"linux", "darwin", "windows"}, kinds["software"].Platforms)
	assert.Nil(t, kinds["os"].Platforms)
}
