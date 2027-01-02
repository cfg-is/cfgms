// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

func TestStewardRemoval_Open(t *testing.T) {
	var none *StewardRemoval
	assert.False(t, none.Open())
	for state, open := range map[StewardRemovalState]bool{
		StewardRemovalPending: true, StewardRemovalSigning: true, StewardRemovalSent: true,
		StewardRemovalStarted: true, StewardRemovalFinished: false, StewardRemovalFailed: false,
		StewardRemovalCancelled: false, "unknown": false,
	} {
		assert.Equal(t, open, (&StewardRemoval{State: state}).Open(), state)
	}
}

func TestStewardRemoval_Clone(t *testing.T) {
	var none *StewardRemoval
	assert.Nil(t, none.Clone())
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	sent, started, ended := at, at, at
	original := &StewardRemoval{SentAt: &sent, StartedAt: &started, EndedAt: &ended, Left: []string{"a"}}
	clone := original.Clone()
	assert.Equal(t, original, clone)
	*clone.SentAt, *clone.StartedAt, *clone.EndedAt = time.Time{}, time.Time{}, time.Time{}
	clone.Left[0] = "b"
	assert.Equal(t, []time.Time{at, at, at}, []time.Time{sent, started, ended})
	assert.Equal(t, "a", original.Left[0])
}

func TestStewardRemoval_Validate(t *testing.T) {
	valid := func() *StewardRemoval {
		notes := make([]string, stewardremoval.MaxLeftNotes)
		for i := range notes {
			notes[i] = strings.Repeat("n", stewardremoval.MaxLeftBytes)
		}
		return &StewardRemoval{ID: strings.Repeat("a", 128), State: StewardRemovalFailed,
			Reason: strings.Repeat("r", stewardremoval.MaxReasonBytes), Left: notes}
	}
	require.NoError(t, valid().Validate())
	var none *StewardRemoval
	assert.Error(t, none.Validate())
	for name, spoil := range map[string]func(r *StewardRemoval){
		"state":            func(r *StewardRemoval) { r.State = "" },
		"empty id":         func(r *StewardRemoval) { r.ID = "" },
		"long id":          func(r *StewardRemoval) { r.ID += "a" },
		"id characters":    func(r *StewardRemoval) { r.ID = "a/b" },
		"long reason":      func(r *StewardRemoval) { r.Reason += "r" },
		"reason control":   func(r *StewardRemoval) { r.Reason = "a\nb" },
		"reason not UTF-8": func(r *StewardRemoval) { r.Reason = "\xff" },
		"too many notes":   func(r *StewardRemoval) { r.Left = append(r.Left, "x") },
		"long note":        func(r *StewardRemoval) { r.Left[0] += "n" },
	} {
		r := valid()
		spoil(r)
		assert.Error(t, r.Validate(), name)
	}
}

// A controller version that does not know removals can move a steward without
// touching the stored value.
func TestDecodeStewardRemoval_OfAnotherTenant(t *testing.T) {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	encoded, err := EncodeStewardRemoval(&StewardRemoval{ID: "exec-1", State: StewardRemovalPending,
		Revision: 3, RequestedBy: "admin-1", UpdatedAt: at, Left: []string{"x"}, TenantID: "tenant-a"})
	require.NoError(t, err)

	assert.Equal(t, &StewardRemoval{ID: "exec-1", State: StewardRemovalCancelled, Revision: 3, UpdatedAt: at,
		EndedAt: &at, Reason: "the steward was moved to another tenant", TenantID: "tenant-b"},
		DecodeStewardRemoval(encoded, "tenant-b"))
	assert.Equal(t, "admin-1", DecodeStewardRemoval(encoded, "tenant-a").RequestedBy)
}

func TestMovedStewardRemoval_Absent(t *testing.T) {
	moved, err := MovedStewardRemoval("", "tenant-b", time.Now())
	require.NoError(t, err)
	assert.Empty(t, moved)
}

func TestStewardRemoval_Interrupted(t *testing.T) {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	var none *StewardRemoval
	assert.False(t, none.CommandSent())
	assert.Nil(t, none.Interrupted("x", at))

	ended := &StewardRemoval{State: StewardRemovalFinished, SentAt: &at}
	assert.Equal(t, ended, ended.Interrupted("x", at), "an ended removal stays")

	unsent := (&StewardRemoval{State: StewardRemovalPending}).Interrupted("banned\nnow", at)
	assert.Equal(t, StewardRemovalCancelled, unsent.State)
	assert.Equal(t, "banned now", unsent.Reason)
	assert.Equal(t, &at, unsent.EndedAt)

	for _, state := range []StewardRemovalState{StewardRemovalPending, StewardRemovalSigning, StewardRemovalSent, StewardRemovalStarted} {
		got := (&StewardRemoval{ID: "exec-1", State: state, SentAt: &at}).Interrupted(strings.Repeat("c", 2000), at)
		assert.Equal(t, StewardRemovalFailed, got.State, state)
		assert.True(t, strings.HasSuffix(got.Reason, "; what happened on the device is not known"), state)
		assert.NoError(t, got.Validate(), "the reason stays within its limit")
	}
}

func TestStewardRemoval_Rebound(t *testing.T) {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	var none *StewardRemoval
	assert.Nil(t, none.Rebound(at))
	assert.Nil(t, (&StewardRemoval{State: StewardRemovalFinished}).Rebound(at))
	failed := (&StewardRemoval{State: StewardRemovalFailed, Reason: "disk full"}).Rebound(at)
	assert.Equal(t, StewardRemovalCancelled, failed.State)
	assert.True(t, failed.EndedByIdentityOrTenant())
	kept := (&StewardRemoval{State: StewardRemovalCancelled, Reason: "decommissioned"}).Rebound(at)
	assert.Equal(t, "decommissioned", kept.Reason)
	assert.False(t, kept.EndedByIdentityOrTenant())
	got := (&StewardRemoval{State: StewardRemovalStarted, SentAt: &at, Revision: 4}).Rebound(at)
	assert.Equal(t, StewardRemovalCancelled, got.State)
	assert.Equal(t, int64(5), got.Revision)
	encoded, err := ReboundStewardRemoval("", "tenant-a", at)
	require.NoError(t, err)
	assert.Empty(t, encoded)
}
