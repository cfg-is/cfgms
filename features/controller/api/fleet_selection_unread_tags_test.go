// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// Issue #7477: a steward that only its unread tags keep out of a selection is named on the
// response.

const unreadTagsStewardReport = `{"count":1,"reason":"tags_unreadable","steward_ids":["` + selectionSteward + `"]}`

// taggedSelectionSteward gives node a tag store that holds the tag env-prod of the steward.
func taggedSelectionSteward(t *testing.T, node *Server) *tagstore.Store {
	t.Helper()
	tags, err := tagstore.NewFromDSN("file:"+filepath.Join(t.TempDir(), "tags.db"), logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tags.Close() })
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, tags.Initialize(ctx))
	require.NoError(t, tags.Set(ctx, selectionSteward, []string{"env-prod"}))
	node.controllerService.SetTagStore(tags)
	return tags
}

// setupUnreadTagsNode returns a node whose tag store selected the steward and cannot be read
// any more.
func setupUnreadTagsNode(t *testing.T) *Server {
	t.Helper()
	_, node, _ := setupSelectionPeerNodes(t)
	tags := taggedSelectionSteward(t, node)
	rec, matched := resolveOn(t, node, "client-1", "tag:env-prod")
	require.Len(t, matched, 1)
	require.Empty(t, rec.Header().Get(stewardsUndecidedByTagsHeader))
	require.NoError(t, tags.Close())
	return node
}

func TestFleetSelection_UnreadTagsAreReportedWhenTheyDecide(t *testing.T) {
	t.Parallel()
	node := setupUnreadTagsNode(t)

	for _, test := range []struct {
		tenantID, selector string
		matches            int
		report             string
	}{
		{"client-1", "tag:env-prod", 0, unreadTagsStewardReport},
		{"msp-a", "tag:env-prod", 0, unreadTagsStewardReport},
		{"client-1", "dna.tags:env-prod", 0, unreadTagsStewardReport},
		{"client-1", "os:linux tag:env-prod", 0, unreadTagsStewardReport},
		{"client-1", "os:windows tag:env-prod", 0, ""},
		{"client-1", "os:linux", 1, ""},
		{"msp-b", "tag:env-prod", 0, ""},
	} {
		t.Run(test.tenantID+" "+test.selector, func(t *testing.T) {
			rec, matched := resolveOn(t, node, test.tenantID, test.selector)
			assert.Len(t, matched, test.matches)
			assert.Equal(t, test.report, rec.Header().Get(stewardsUndecidedByTagsHeader))
			assert.Empty(t, rec.Header().Get(stewardsUndecidedHeader))
		})
	}
}

// An action does not reach the steward, and its response names it.
func TestFleetSelection_ConfigPushNamesTheStewardWithUnreadTags(t *testing.T) {
	t.Parallel()
	node := setupUnreadTagsNode(t)
	payload := validPushPayload()
	payload.Selector, payload.TenantID = "tag:env-prod", "client-1"

	rec := httptest.NewRecorder()
	node.handleConfigPush(rec, withAdminPrincipal(newPushRequest(t, payload)))

	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var pushed ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pushed))
	assert.Empty(t, pushed.Deliveries)
	assert.Equal(t, unreadTagsStewardReport, rec.Header().Get(stewardsUndecidedByTagsHeader))
}

// A steward of which neither the DNA nor the tags can be read is named once, for its DNA.
func TestFleetSelection_UnreadDNAAndTagsAreOneReport(t *testing.T) {
	t.Parallel()
	_, node, dataDir := setupSelectionPeerNodes(t)
	require.NoError(t, taggedSelectionSteward(t, node).Close())
	breakStoredDNA(t, dataDir, selectionSteward)

	rec, matched := resolveOn(t, node, "client-1", "tag:env-prod")
	assert.Empty(t, matched)
	assert.JSONEq(t, selectionStewardReport, rec.Header().Get(stewardsUndecidedHeader))
	assert.Empty(t, rec.Header().Get(stewardsUndecidedByTagsHeader))
}
