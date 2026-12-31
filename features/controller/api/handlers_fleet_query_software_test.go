// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The fact kind software (Issue #6542): Windows devices are answered from the stored
// DNA, the others are asked over real query streams.
package api

import (
	"context"
	"net/http"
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

// fqSoftwareServer is a server with a person who may ask software and os, and a real
// DNA store that holds the programs of the devices named in programs.
func fqSoftwareServer(t *testing.T, name string, programs map[string][]string, devices ...fleet.StewardData) (*Server, *Principal) {
	t.Helper()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(devices...)
	askingKinds(t, server, asMSPA, "fq-"+name, 200, "software", "os")
	person := fqPerson(t, server, "fq-"+name+"-person", asMSPA, "fq-"+name)
	storage := fqStored(t, server, nil, nil)
	for id, names := range programs {
		inventory := pkgdna.SoftwareInventory{Total: len(names), Complete: true}
		for _, program := range names {
			inventory.Programs = append(inventory.Programs, pkgdna.SoftwareProgram{Name: program, Version: "2.0", Publisher: "acme-corp"})
		}
		fragment, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", inventory.State())
		require.NoError(t, err)
		require.NoError(t, storage.Store(context.Background(), id, &common.DNA{
			Id: id, Fragments: []*common.Fragment{fragment},
			Envelopes: map[string]*common.FragmentEnvelope{
				pkgdna.SoftwareFragmentKind: {ObservedAt: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))},
			},
		}, nil))
	}
	return server, person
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
	streams := newOsqueryStreams(t)
	server, person := fqSoftwareServer(t, "sw-mixed", map[string][]string{"w-1": {"editor", "viewer"}},
		fqDevice("w-1", asMSPA, "windows"), fqDevice("w-none", asMSPA, "windows"), fqDevice("x-1", asMSPA, "linux"),
		fqDevice("x-unknown", asMSPA, ""))
	server.SetOsqueryDispatcher(streams.handler)
	// The Windows devices have a stream too: none of them may get a query on it.
	for _, id := range []string{"w-1", "w-none"} {
		streams.connectFunc(t, id, func(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
			// connectFunc itself asks for os_version until the stream is there.
			if !strings.Contains(req.GetSql(), "os_version") {
				t.Errorf("a Windows device was asked: %s", id)
			}
			return softwareAnswer(req)
		})
	}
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

	// Without a device the kind is a live one: it needs the dispatcher.
	refusedWith(t, postFleetQuery(t, server, person, byIDs("software", []string{"no-such"})),
		http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
}

func TestFleetQuery_SoftwareOfLinuxOnlyNeedsNoStore(t *testing.T) {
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

func TestFleetQuery_SoftwareStoredPartIsReadWhileTheLivePartIsSlow(t *testing.T) {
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
	for _, d := range answer.Devices {
		if d.DeviceID == "x-gone" {
			assert.Equal(t, stewardosquery.DeviceRefused, d.Outcome)
			assert.Equal(t, stewardosquery.FactLive, d.Source)
		}
	}
}

func TestFleetQuery_KindsListTheSoftwarePlatforms(t *testing.T) {
	server, person := fqSoftwareServer(t, "sw-kinds", nil)
	kinds := fleetKindsOf(t, server, person)
	assert.Equal(t, "mixed", kinds["software"].Source)
	assert.ElementsMatch(t, []string{"linux", "darwin", "windows"}, kinds["software"].Platforms)
	assert.Nil(t, kinds["os"].Platforms)
}
