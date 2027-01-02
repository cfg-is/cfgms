// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Tests of what the openings of risky tables cost a question, and of the size of the roster
// that goes with them.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// accountReadCounter is a real SecretStore that counts the account listings.
type accountReadCounter struct {
	secretsif.SecretStore
	mu   sync.Mutex
	byID map[string]int // "" for a listing of every account
}

func (c *accountReadCounter) ListSecrets(ctx context.Context, filter *secretsif.SecretFilter) ([]*secretsif.SecretMetadata, error) {
	other := false // a listing by another key, such as the username
	if filter != nil && filter.Metadata[secretsif.MetadataKeySecretType] == accountSecretType {
		c.mu.Lock()
		for key := range filter.Metadata {
			if key != secretsif.MetadataKeySecretType && key != "id" {
				other = true
			}
		}
		if !other {
			c.byID[filter.Metadata["id"]]++
		}
		c.mu.Unlock()
	}
	return c.SecretStore.ListSecrets(ctx, filter)
}

// during returns how often ask read the account id, and every account.
func (c *accountReadCounter) during(id string, ask func()) (one, all int) {
	c.mu.Lock()
	c.byID = map[string]int{}
	c.mu.Unlock()
	ask()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byID[id], c.byID[""]
}

func TestRawQuery_ReadsTheOpenerOnceAndNoOtherAccount(t *testing.T) {
	f := newOpeningFixture(t)
	f.server.fleetQuery = seededFleetQuery(fqDevice("o-msp", "msp-a", "linux"), fqDevice("o-client", "client-1", "linux"))
	_, pub := generateSyntheticCredential(t)
	injectSignCredential(t, f.server, "opener", []byte("second-passkey"), pub, 0)
	asker := f.asker(t)
	devices := f.connectDevices(t, "o-msp", "o-client")
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	require.Equal(t, http.StatusOK, f.open(t, "shell_history").Code)
	opener := accountIDOf(t, f.server, "opener")
	counter := &accountReadCounter{SecretStore: f.server.secretStore}
	f.server.secretStore = counter

	one, all := counter.during(opener, func() {
		answered(t, postFleetQuery(t, f.server, asker, fleetQueryRequest{Kind: "uptime", Selector: "all"}))
	})
	assert.Zero(t, one, "a question over a fact kind uses no opening")
	assert.Zero(t, all)

	one, all = counter.during(opener, func() {
		got := answered(t, postRawQuery(t, f.server, asker, rawBySelector(rawFile)))
		assert.Equal(t, map[string]string{"o-msp": "answered", "o-client": "answered"}, got.outcomes())
	})
	assert.Equal(t, 1, one, "two openings of one person")
	assert.Zero(t, all, "no other account matters")
	assert.Equal(t, []error{nil}, devices.verified["o-client"])

	// Of the two passkeys of the person the steward gets the one that signed.
	var roster SignedRevocationManifest
	require.NoError(t, json.Unmarshal([]byte(devices.last(t, "o-client").GetSignerManifest()), &roster))
	require.Len(t, roster.Manifest.AuthorizedWebAuthnCredentials, 1)
	assert.Equal(t, f.credID, roster.Manifest.AuthorizedWebAuthnCredentials[0].CredentialID)

	one, all = counter.during(opener, func() {
		rec := routeCall(t, f.server, asker, http.MethodGet, "/api/v1/query/kinds", nil, "")
		assert.Contains(t, rec.Body.String(), `"shell_history"`)
	})
	assert.Equal(t, 1, one)
	assert.Zero(t, all)
}

// A steward refuses a roster over its limit, so the controller says so and asks nobody.
func TestRawQuery_ARosterOverTheLimitOfTheSteward(t *testing.T) {
	f := newOpeningFixture(t)
	f.server.fleetQuery = seededFleetQuery(fqDevice("o-client", "client-1", "linux"))
	asker := f.asker(t)
	devices := f.connectDevices(t, "o-client")
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin, "https://" + strings.Repeat("a", 1<<20) + ".example"})
	require.NoError(t, err)
	f.server.SetWebAuthn(wa)

	refusedWith(t, postRawQuery(t, f.server, asker, rawBySelector(rawFile)), http.StatusInternalServerError, "OPENING_ROSTER_TOO_LONG")
	assert.Zero(t, devices.count("o-client"))
	assertNothingAsked(t, f.server)
	answered(t, postRawQuery(t, f.server, asker, rawBySelector(rawUptime)))
}
