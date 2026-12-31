// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	revSubject = "steward-subject"
	revOld     = "steward-old"
	revPending = "pending-subject"
	// revQueued is the steward ID addPending gives the entry revPending.
	revQueued = "steward-queued-" + revPending
)

// revocationCluster is a stewardCertCluster whose nodes can also run a ban and a repair.
type revocationCluster struct {
	*stewardCertCluster
	repair    repairSteward // the device keys and repair request of the repair case
	companion string        // the serial of the companion's certificate, empty without one
	onRequest func(*http.Request) *http.Request
}

func newRevocationCluster(t *testing.T) *revocationCluster {
	t.Helper()
	f := &revocationCluster{stewardCertCluster: newStewardCertCluster(t)}
	for _, n := range []signingCertNode{f.first, f.second} {
		lockdown := fleet.NewLockdown(f.storage.GetStewardStore(), logging.NewNoopLogger())
		lockdown.SetSender(&recordingTamperSender{})
		n.server.SetTamperStateNotifier(lockdown)
		n.server.SetRepairDelivery(&recordingRepairSender{},
			signature.NewDynamicSigner(service.NewSigningResolver(n.certMgr)), signerchain.NewSignerChainBuilder(n.certMgr))
	}
	return f
}

// env lets the single-node helpers act on node n.
func (f *revocationCluster) env(n signingCertNode) *repairEnv {
	return &repairEnv{tamperEnv: &tamperEnv{cloneEnv: &cloneEnv{
		server: n.server, steward: f.storage.GetStewardStore(), certMgr: n.certMgr, tokenSt: f.tokens,
		deviceKey: []byte("device-key-of-the-queued-machine"), onRequest: f.onRequest,
	}}}
}

func (f *revocationCluster) record(t *testing.T, id string) *business.StewardRecord {
	t.Helper()
	rec, err := f.storage.GetStewardStore().GetSteward(context.Background(), id)
	require.NoError(t, err)
	return rec
}

// requireRevocation checks on both nodes whether each serial is revoked.
func (f *revocationCluster) requireRevocation(t *testing.T, want bool, serials ...string) {
	t.Helper()
	for _, n := range []signingCertNode{f.first, f.second} {
		for _, serial := range serials {
			revoked, err := n.certMgr.IsRevoked(serial)
			require.NoError(t, err)
			assert.Equal(t, want, revoked, "serial %s", serial)
		}
	}
}

func rotateOn(n signingCertNode, tenant, stewardID string) *httptest.ResponseRecorder {
	return callClone(n.server.handleRotateCredentials, http.MethodPost, "/", map[string]string{"id": stewardID}, tenant, nil)
}

func rotated(t *testing.T, rec *httptest.ResponseRecorder) rotateCredentialsResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp rotateCredentialsResponse
	decodeCloneData(t, rec, &resp)
	require.NotNil(t, resp.CurrentCertificate)
	return resp
}

func requireNotFoundAnswer(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), stewardCertificatesNotFoundCode)
}

// revocationCaller is one of the actions that end a steward's certificates.
type revocationCaller struct {
	name      string
	subject   string // the steward whose certificates the case is about
	companion string // another identity whose certificate is known, so that the action reaches subject
	bound     string // the record whose device binding the action can change
	prepare   func(*testing.T, *revocationCluster)
	call      func(*testing.T, *revocationCluster, signingCertNode) *httptest.ResponseRecorder
	// The outcome when subject's current certificate is not known.
	refused      int
	statusAfter  business.StewardStatus
	deviceMoves  bool
	failureAudit string
}

func addActive(t *testing.T, f *revocationCluster) {
	t.Helper()
	f.env(f.first).addSteward(t, revSubject, cloneTenant, cloneDeviceA, business.StewardStatusActive)
}

func addTamperedSubject(t *testing.T, f *revocationCluster) {
	t.Helper()
	f.env(f.first).addTampered(t, revSubject, cloneTenant, cloneDeviceA, -1)
}

// addLockedCopy seeds an old identity, a locked copy of it and the copy's queued entry.
func addLockedCopy(oldID string) func(*testing.T, *revocationCluster) {
	return func(t *testing.T, f *revocationCluster) {
		t.Helper()
		env := f.env(f.first)
		env.addTampered(t, oldID, cloneTenant, cloneDeviceA, -1)
		env.addTampered(t, revQueued, cloneTenant, cloneDeviceB, -1)
		env.addPending(t, revPending, cloneTenant, oldID, cloneDeviceB)
	}
}

func addRepair(t *testing.T, f *revocationCluster) {
	t.Helper()
	env := f.env(f.first)
	f.repair = repairSteward{id: revSubject, oldKS: newDeviceKey(t), newKS: newDeviceKey(t)}
	env.addTamperedWithKey(t, revSubject, f.repair.oldKS, "file")
	_, _, err := f.repair.newKS.GenerateOrLoad(context.Background())
	require.NoError(t, err)
	f.repair.repairID = env.requestRepair(t, revSubject, nil).RepairID
}

func callRotate(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	return callClone(f.env(n).handler(n.server.handleRotateCredentials), http.MethodPost, "/",
		map[string]string{"id": revSubject}, cloneTenant, nil)
}

func callMove(oldID string) func(*testing.T, *revocationCluster, signingCertNode) *httptest.ResponseRecorder {
	return func(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
		return f.env(n).link(oldID, revPending, false)
	}
}

func callBan(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	env := f.env(n)
	return env.post(env.handler(env.server.handleBanTamperedSteward), "ban", revSubject, cloneTenant, nil)
}

func callRepair(t *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	t.Helper()
	rs := f.repair
	rs.env = f.env(n)
	return rs.complete(rs.request(t, rs.newKS, nil))
}

func revocationCallers() []revocationCaller {
	const conflict, failed = http.StatusConflict, http.StatusInternalServerError
	const active, locked, revoked = business.StewardStatusActive, business.StewardStatusTampered, business.StewardStatusRevoked
	return []revocationCaller{
		{"rotate", revSubject, "", revSubject, addActive, callRotate, conflict, active, false, auditActionCredentialsRotated},
		{"move", revSubject, "", revSubject, func(t *testing.T, f *revocationCluster) {
			addActive(t, f)
			f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
		}, callMove(revSubject), conflict, active, true, auditActionIdentityMoved},
		{"link: old identity", revSubject, revQueued, revSubject, addLockedCopy(revSubject), callMove(revSubject),
			conflict, locked, false, auditActionLinkFailed},
		{"link: locked copy", revQueued, revOld, revOld, addLockedCopy(revOld), callMove(revOld),
			conflict, locked, false, auditActionLinkFailed},
		{"ban", revSubject, "", revSubject, addTamperedSubject, callBan, conflict, revoked, false, auditActionTamperBanned},
		{"repair completion", revSubject, "", revSubject, addRepair, callRepair, failed, locked, false, auditActionTamperRepairFailed},
	}
}

// eachRevocationCaller runs test for every caller on a new cluster with the caller's state.
func eachRevocationCaller(t *testing.T, test func(*testing.T, *revocationCluster, revocationCaller)) {
	t.Helper()
	for _, caller := range revocationCallers() {
		t.Run(caller.name, func(t *testing.T) {
			f := newRevocationCluster(t)
			caller.prepare(t, f)
			if caller.companion != "" {
				f.companion = provisionedSerial(t, f.first, caller.companion)
			}
			test(t, f, caller)
		})
	}
}

// requireIssuedByRepairKept checks that the certificate a repair completion answers is not revoked.
func (f *revocationCluster) requireIssuedByRepairKept(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	leaf, err := cert.ParseCertificateFromPEM([]byte(resp.ClientCert))
	require.NoError(t, err)
	f.requireRevocation(t, false, leaf.SerialNumber.String())
}

func TestStewardRevocation_RegisteredOnOneNodeRotatedOnTheOther(t *testing.T) {
	f := newRevocationCluster(t)
	issued := f.register(t, f.first)
	require.Equal(t, http.StatusOK, issued.rec.Code, issued.rec.Body.String())
	serial := currentOf(t, f.first, issued.stewardID).LastIssued
	require.NotEmpty(t, serial)

	resp := rotated(t, rotateOn(f.second, stewardCertTenant, issued.stewardID))
	assert.Contains(t, resp.RevokedSerials, serial)
	assert.Equal(t, certificateRevokedNow, resp.CurrentCertificate.State)
	f.requireRevocation(t, true, serial)
}

func TestStewardRevocation_CertificatesOfBothNodes(t *testing.T) {
	for name, pick := range rotatingNodes() {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serials := []string{provisionedSerial(t, f.first, revSubject), provisionedSerial(t, f.second, revSubject)}

			resp := rotated(t, rotateOn(pick(f), cloneTenant, revSubject))
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			f.requireRevocation(t, true, serials...)
		})
	}
}

func rotatingNodes() map[string]func(*revocationCluster) signingCertNode {
	return map[string]func(*revocationCluster) signingCertNode{
		"rotate on the first node":  func(f *revocationCluster) signingCertNode { return f.first },
		"rotate on the second node": func(f *revocationCluster) signingCertNode { return f.second },
	}
}

func TestStewardRevocation_EveryCallerEndsACertificateOfTheOtherNode(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		serial := provisionedSerial(t, f.first, caller.subject)

		rec := caller.call(t, f, f.second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, serial)
		if caller.failureAudit == auditActionTamperRepairFailed {
			f.requireIssuedByRepairKept(t, rec)
		}
	})
}

func TestStewardRevocation_CertificateKnownOnlyFromADirectory(t *testing.T) {
	tests := []struct {
		name                        string
		beforeRestart, afterRestart bool // when the steward connects with the certificate
		state                       string
	}{
		{"connected before the node started again", true, false, certificateRevokedNow},
		{"connected after the node started again", false, true, certificateRevokedNow},
		{"connects after the refusal", false, false, certificateRevokedBefore},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := generateClient(t, f.first, revSubject, 1, nil)
			observe := func(when bool, n signingCertNode) {
				if when {
					n.server.ObserveAcceptedPeer(context.Background(), revSubject, serial)
				}
			}
			observe(tt.beforeRestart, f.first)
			f.first = f.restart(t, f.first)
			observe(tt.afterRestart, f.second)

			if !tt.beforeRestart && !tt.afterRestart {
				requireNotFoundAnswer(t, rotateOn(f.second, cloneTenant, revSubject))
				f.requireRevocation(t, true, serial)
				assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
				observe(true, f.second)
			}
			resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
			assert.Equal(t, []string{serial}, resp.CurrentCertificate.Serials)
			assert.Equal(t, tt.state, resp.CurrentCertificate.State)
			f.requireRevocation(t, true, serial)
		})
	}
}

// The steward gets the new certificate the way it does in the field: with its device key.
func TestStewardRevocation_RepeatAfterTheStewardRefreshed(t *testing.T) {
	f := newRevocationCluster(t)
	deviceKey := f.addRefreshSteward(t)
	first := generateClient(t, f.first, refreshSteward, 1, nil)
	f.first = f.restart(t, f.first)
	refusal := rotateOn(f.second, stewardCertTenant, refreshSteward)
	requireNotFoundAnswer(t, refusal)
	assert.Contains(t, refusal.Body.String(), "refresh")

	refreshed := refreshWith(t, f.first, deviceKey)
	require.Equal(t, http.StatusOK, refreshed.Code, refreshed.Body.String())
	renewed := currentOf(t, f.first, refreshSteward).LastIssued
	require.NotEmpty(t, renewed)

	resp := rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
	assert.Equal(t, []string{renewed}, resp.RevokedSerials)
	assert.Equal(t, []string{first}, resp.PreviouslyRevokedSerials)
	assert.Equal(t, []string{renewed}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, first, renewed)
}

// An action on the other node overtakes a refresh that has recorded its certificate and has not
// answered yet.
func TestStewardRevocation_OvertakenRefreshIsWithheld(t *testing.T) {
	rotate := func(f *revocationCluster) *httptest.ResponseRecorder {
		return rotateOn(f.second, stewardCertTenant, refreshSteward)
	}
	tests := map[string]struct {
		known    bool // a node knows the certificate the steward uses
		overtake func(*testing.T, *revocationCluster)
		status   business.StewardStatus
	}{
		"rotated": {true, func(t *testing.T, f *revocationCluster) {
			rotated(t, rotate(f))
		}, business.StewardStatusArchived},
		"certificate in use not known": {false, func(t *testing.T, f *revocationCluster) {
			requireNotFoundAnswer(t, rotate(f))
		}, business.StewardStatusRegistered},
		"bound to another device": {true, func(t *testing.T, f *revocationCluster) {
			require.NoError(t, f.storage.GetStewardStore().RebindStewardIdentity(context.Background(),
				refreshSteward, cloneDeviceB, []byte("another key"), "file", ""))
		}, business.StewardStatusActive},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			deviceKey := f.addRefreshSteward(t)
			current := ""
			if tt.known {
				current = provisionedSerial(t, f.second, refreshSteward)
				f.first.server.ObserveAcceptedPeer(context.Background(), refreshSteward, current)
			}
			store := f.first.failRecords()
			store.prefixes = []string{}
			store.afterStore = func() { tt.overtake(t, f) }

			rec := refreshWith(t, f.first, deviceKey)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
			assert.Equal(t, tt.status, f.record(t, refreshSteward).Status)
			assert.Equal(t, current, currentOf(t, f.second, refreshSteward).LastIssued, "the withheld certificate is not current")
			requireStewardCertificatesRevoked(t, f.first)
		})
	}
}

// The queued machine can claim only after the revocation, so its certificate is neither revoked
// nor taken for the one of the previous machine.
func TestStewardRevocation_MoveRevokesBeforeItApproves(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
	entryStatus := func() string {
		entry, err := f.first.server.pendingStore.GetPendingByID(context.Background(), revPending)
		require.NoError(t, err)
		return entry.Status
	}
	store := f.second.failRecords()
	store.prefixes = []string{}
	reads := 0
	store.beforeEntryRead = func() {
		reads++
		assert.Equal(t, business.PendingRegistrationStatusPending, entryStatus())
	}

	requireNotFoundAnswer(t, callMove(revSubject)(t, f, f.second))
	assert.Positive(t, reads)
	assert.Equal(t, business.PendingRegistrationStatusApproved, entryStatus())
}

// Another action changes the status of the steward while a rotation runs.
func TestStewardRevocation_StatusChangesDuringARotation(t *testing.T) {
	set := func(t *testing.T, f *revocationCluster, status business.StewardStatus) {
		require.NoError(t, f.storage.GetStewardStore().UpdateStewardStatus(context.Background(), revSubject, status))
	}
	t.Run("changed between the read and the first step", func(t *testing.T) {
		f := newRevocationCluster(t)
		addActive(t, f)
		set(t, f, business.StewardStatusArchived)
		f.second.server.stewardStore = &hookedStewardStore{
			StewardStore: f.storage.GetStewardStore(),
			onRead:       func() { set(t, f, business.StewardStatusActive) },
		}

		requireNotFoundAnswer(t, rotateOn(f.second, cloneTenant, revSubject))
		assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
	})
	for status, code := range map[business.StewardStatus]int{
		business.StewardStatusRegistered: http.StatusOK,
		business.StewardStatusRevoked:    http.StatusConflict,
	} {
		t.Run("changed to "+string(status)+" during the revocation", func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			store := f.second.failRecords()
			store.prefixes = []string{}
			store.beforeEntryRead = func() { set(t, f, status) }

			rec := rotateOn(f.second, cloneTenant, revSubject)
			require.Equal(t, code, rec.Code, rec.Body.String())
			f.requireRevocation(t, true, serial)
			want, result := business.StewardStatusArchived, business.AuditResultSuccess
			if code != http.StatusOK {
				want, result = status, business.AuditResultFailure
			}
			assert.Equal(t, want, f.record(t, revSubject).Status)
			events := f.env(f.second).auditActions(t, auditActionCredentialsRotated)
			require.Len(t, events, 1)
			assert.Equal(t, result, events[0].Result)
			assert.Contains(t, events[0].Details["revoked_serials"], serial)
		})
	}
}

func TestStewardRevocation_CertificateRecordedFromAConnection(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	ctx, leaf := connectionContext(t, f.first, revSubject)
	serial := leaf.SerialNumber.String()
	f.first.server.ObserveAcceptedPeer(ctx, revSubject, serial)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.Equal(t, []string{serial}, resp.RevokedSerials)
	f.requireRevocation(t, true, serial)
}

func TestStewardRevocation_UnknownCurrentCertificateIsNeverASuccess(t *testing.T) {
	for name, older := range map[string]bool{"no certificate": false, "an older revoked certificate": true} {
		t.Run(name, func(t *testing.T) {
			eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
				if older {
					require.NoError(t, f.second.certMgr.Revoke(generateClient(t, f.second, caller.subject, 1, nil)))
				}
				device := f.record(t, caller.bound).DeviceID
				if caller.deviceMoves {
					device = cloneDeviceB
				}

				rec := caller.call(t, f, f.second)
				require.Equal(t, caller.refused, rec.Code, rec.Body.String())
				if caller.refused == http.StatusConflict {
					assert.Contains(t, rec.Body.String(), stewardCertificatesNotFoundCode)
				}
				assert.Equal(t, caller.statusAfter, f.record(t, caller.subject).Status)
				assert.Equal(t, device, f.record(t, caller.bound).DeviceID)
				if caller.companion != "" {
					assert.Equal(t, business.StewardStatusTampered, f.record(t, caller.companion).Status)
					f.requireRevocation(t, false, f.companion)
				}
				events := f.env(f.second).auditActions(t, caller.failureAudit)
				require.Len(t, events, 1)
				assert.Equal(t, business.AuditResultFailure, events[0].Result)
			})
		})
	}
}

func TestStewardRevocation_EarlierRevokedCertificateIsListedApart(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	earlier := generateClient(t, f.second, revSubject, 1, nil)
	require.NoError(t, f.second.certMgr.Revoke(earlier))
	current := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.Equal(t, []string{current}, resp.RevokedSerials)
	assert.Equal(t, []string{earlier}, resp.PreviouslyRevokedSerials)
	assert.Equal(t, certificateRevokedNow, resp.CurrentCertificate.State)
	f.requireRevocation(t, true, current)
}

func TestStewardRevocation_SecondRotate(t *testing.T) {
	for name, pick := range rotatingNodes() {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			rotated(t, rotateOn(f.second, cloneTenant, revSubject))

			rec := rotateOn(pick(f), cloneTenant, revSubject)
			resp := rotated(t, rec)
			var raw map[string]json.RawMessage
			decodeCloneData(t, rec, &raw)
			assert.JSONEq(t, `[]`, string(raw["revoked_serials"]))
			assert.Equal(t, certificateRevokedBefore, resp.CurrentCertificate.State)
			assert.Equal(t, []string{serial}, resp.CurrentCertificate.Serials)
		})
	}
}

func TestStewardRevocation_StoreFailureIsNeverASuccess(t *testing.T) {
	failReads := func(prefix string) func(*revocationCluster, string) {
		return func(f *revocationCluster, stewardID string) {
			f.second.failRecords().prefixes = []string{prefix + stewardID}
		}
	}
	faults := map[string]func(*revocationCluster, string){
		"entry unreadable":     failReads(currentStewardCertificateKeyPrefix),
		"records unreadable":   failReads(stewardCertificateKeyPrefix),
		"revocation not saved": func(f *revocationCluster, _ string) { f.revocations.failing = true },
	}
	for name, fail := range faults {
		t.Run(name, func(t *testing.T) {
			eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
				serial := provisionedSerial(t, f.first, caller.subject)
				status := f.record(t, caller.subject).Status
				fail(f, caller.subject)

				rec := caller.call(t, f, f.second)
				assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
				assert.Equal(t, status, f.record(t, caller.subject).Status)
				f.requireRevocation(t, false, serial)
				events := f.env(f.second).auditActions(t, caller.failureAudit)
				require.Len(t, events, 1)
				assert.Equal(t, business.AuditResultFailure, events[0].Result)
			})
		})
	}
}

func TestStewardRevocation_RenewalAfterTheOtherNodeReadTheEntry(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	first := provisionedSerial(t, f.first, revSubject)
	require.Equal(t, first, currentOf(t, f.second, revSubject).LastIssued)
	second := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.ElementsMatch(t, []string{first, second}, resp.RevokedSerials)
	assert.Equal(t, []string{second}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, first, second)
}

func TestStewardRevocation_RenewedCertificateNotYetUsed(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	used := provisionedSerial(t, f.first, revSubject)
	f.first.server.ObserveAcceptedPeer(context.Background(), revSubject, used)
	renewed := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.ElementsMatch(t, []string{used, renewed}, resp.RevokedSerials)
	assert.ElementsMatch(t, []string{used, renewed}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, used, renewed)
}

func TestStewardRevocation_SingleNodeTakesTheNewestOfItsDirectory(t *testing.T) {
	for name, ha := range map[string]*config.HAConfig{"no HA settings": nil, "single mode": {Mode: "single"}} {
		t.Run(name, func(t *testing.T) {
			env := newCloneEnv(t)
			env.server.cfg.HA = ha
			node := signingCertNode{server: env.server, certMgr: env.certMgr}
			env.addSteward(t, revSubject, cloneTenant, cloneDeviceA, business.StewardStatusActive)
			env.addSteward(t, revOld, cloneTenant, cloneDeviceB, business.StewardStatusActive)
			serials := env.issueClientCerts(t, revSubject, 2)

			resp := rotated(t, rotateOn(node, cloneTenant, revSubject))
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			assert.Equal(t, serials[1:], resp.CurrentCertificate.Serials)
			assert.Empty(t, env.liveSerials(t, revSubject))

			requireNotFoundAnswer(t, rotateOn(node, cloneTenant, revOld))
		})
	}
}

func TestStewardRevocation_PendingStartStepChangesNothing(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		serial := provisionedSerial(t, f.first, caller.subject)
		subject, bound := f.record(t, caller.subject), f.record(t, caller.bound)
		pending, err := f.second.server.pendingStore.ListPending(context.Background(), cloneTenant)
		require.NoError(t, err)
		f.second.server.stewardCertificatesPending.Store(true)

		rec := caller.call(t, f, f.second)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, subject.Status, f.record(t, caller.subject).Status)
		assert.Equal(t, bound.Status, f.record(t, caller.bound).Status)
		assert.Equal(t, bound.DeviceID, f.record(t, caller.bound).DeviceID)
		after, err := f.second.server.pendingStore.ListPending(context.Background(), cloneTenant)
		require.NoError(t, err)
		assert.Equal(t, pending, after)
		f.requireRevocation(t, false, serial)

		// The same request, with the same repair nonce, succeeds once the step is done.
		f.second.server.stewardCertificatesPending.Store(false)
		rec = caller.call(t, f, f.second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, serial)
	})
}

func TestStewardRevocation_CertificateIssuedDuringTheCall(t *testing.T) {
	for name, at := range map[string]int{"before the entry is first read": 1, "after the known certificates are revoked": 2} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serials := []string{provisionedSerial(t, f.first, revSubject)}
			store := f.second.failRecords()
			store.prefixes = []string{}
			reads := 0
			store.beforeEntryRead = func() {
				if reads++; reads == at {
					serials = append(serials, provisionedSerial(t, f.first, revSubject))
				}
			}

			resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
			require.Len(t, serials, 2, "a certificate was issued during the call")
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			assert.Equal(t, serials[1:], resp.CurrentCertificate.Serials)
			f.requireRevocation(t, true, serials...)
		})
	}
}

func TestStewardRevocation_FinishesWhenTheCallerGoesAway(t *testing.T) {
	f := newRevocationCluster(t)
	serial := provisionedSerial(t, f.first, revSubject)
	f.second.failRecords().prefixes = []string{} // nothing fails but an ended context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	revocation, err := f.second.server.revokeStewardCertificates(ctx, revSubject)
	require.NoError(t, err)
	assert.Equal(t, []string{serial}, revocation.RevokedSerials)
	f.requireRevocation(t, true, serial)
}

// contextStewardStore is the steward store with writes that fail once their context has ended, as
// they do on a database.
type contextStewardStore struct{ business.StewardStore }

func (s contextStewardStore) TransitionStewardStatus(ctx context.Context, id string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.StewardStore.TransitionStewardStatus(ctx, id, status, from...)
}

func (s contextStewardStore) RebindStewardIdentityIf(ctx context.Context, id string, expected []byte, deviceID string, key []byte, level, alg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.StewardStore.RebindStewardIdentityIf(ctx, id, expected, deviceID, key, level, alg)
}

// The request ends while the records are read; the steps after it still run.
func TestStewardRevocation_ActionFinishesWhenTheRequestEnds(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		device := f.record(t, caller.bound).DeviceID
		if caller.deviceMoves {
			device = cloneDeviceB
		}
		f.second.server.stewardStore = contextStewardStore{f.storage.GetStewardStore()}
		store := f.second.failRecords()
		store.prefixes = []string{}
		var request context.Context
		f.onRequest = func(r *http.Request) *http.Request {
			request, store.beforeEntryRead = context.WithCancel(r.Context())
			return r.WithContext(request)
		}

		rec := caller.call(t, f, f.second)
		require.Error(t, request.Err(), "the request ended during the call")
		assert.Equal(t, caller.refused, rec.Code, rec.Body.String())
		assert.Equal(t, caller.statusAfter, f.record(t, caller.subject).Status)
		assert.Equal(t, device, f.record(t, caller.bound).DeviceID, "the rollback ran")
		assert.Len(t, f.env(f.second).auditActions(t, caller.failureAudit), 1)
	})
}

// approvalFaultStore is the pending store with changes of a status that fail.
type approvalFaultStore struct {
	business.PendingRegistrationStore
}

func (approvalFaultStore) UpdateStatus(context.Context, string, string) error {
	return errRecordFault
}

func TestStewardRevocation_MoveWithoutAnApprovalIsPutBack(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
	serial := provisionedSerial(t, f.first, revSubject)
	f.second.server.pendingStore = approvalFaultStore{f.second.server.pendingStore}

	rec := callMove(revSubject)(t, f, f.second)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "revoked")
	assert.Equal(t, cloneDeviceA, f.record(t, revSubject).DeviceID)
	events := f.env(f.second).auditActions(t, auditActionIdentityMoved)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultFailure, events[0].Result)
	assert.Contains(t, events[0].Details["revoked_serials"], serial)
}
