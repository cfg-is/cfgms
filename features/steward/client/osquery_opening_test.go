// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const (
	openingRPID   = "controller.test"
	openingOrigin = "https://controller.test"
	// riskyTable is risky on every platform of the steward.
	riskyTable = "chrome_extensions"
	riskyQuery = "SELECT name FROM " + riskyTable
)

// openingSigner is a person with a passkey, and the controller that signs the roster.
type openingSigner struct {
	key    *ecdsa.PrivateKey
	pub    []byte
	roster signature.Signer
	cert   *cert.Certificate
}

func newOpeningSigner(t *testing.T, mgr *cert.Manager) *openingSigner {
	t.Helper()
	signing, err := mgr.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "roster-signer", Organization: "Test", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{CertificatePEM: signing.CertificatePEM, PrivateKeyPEM: signing.PrivateKeyPEM})
	require.NoError(t, err)
	key, pub := webauthntest.NewKey(t)
	return &openingSigner{key: key, pub: pub, roster: signer, cert: signing}
}

// manifest returns the signed roster with the person as the only entry.
func (p *openingSigner) manifest(t *testing.T, tenantID string, grants ...string) string {
	t.Helper()
	type credential struct {
		Kind         string   `json:"kind"`
		CredentialID []byte   `json:"credential_id"`
		PublicKey    []byte   `json:"public_key"`
		TenantID     string   `json:"tenant_id"`
		RootScope    bool     `json:"root_scope"`
		Grants       []string `json:"grants"`
	}
	type relyingParty struct {
		ID      string   `json:"id"`
		Origins []string `json:"origins"`
	}
	manifest := struct {
		Kind           string       `json:"kind"`
		Version        int64        `json:"version"`
		IssuedAt       time.Time    `json:"issued_at"`
		RevokedSerials []string     `json:"revoked_serials"`
		Credentials    []credential `json:"authorized_webauthn_credentials,omitempty"`
		RelyingParty   relyingParty `json:"webauthn_relying_party"`
	}{
		Kind: "operator-cert-revocation", IssuedAt: time.Now().UTC().Truncate(time.Second), RevokedSerials: []string{},
		Credentials:  []credential{{Kind: "webauthn-credential", CredentialID: []byte("person"), PublicKey: p.pub, TenantID: tenantID, Grants: grants}},
		RelyingParty: relyingParty{ID: openingRPID, Origins: []string{openingOrigin}},
	}
	data, err := json.Marshal(manifest)
	require.NoError(t, err)
	sig, err := p.roster.Sign(data)
	require.NoError(t, err)
	out, err := json.Marshal(map[string]any{"manifest": manifest, "signature": sig, "signer_certificate_pem": string(p.cert.CertificatePEM)})
	require.NoError(t, err)
	return string(out)
}

// trustSigners gives a client that is not connected the signing certificates that its
// steward trusts for commands.
func trustSigners(c *TransportClient, signers ...*openingSigner) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range signers {
		c.signingCertPEMs = append(c.signingCertPEMs, string(s.cert.CertificatePEM))
	}
}

// open returns the opening of table that the person signed.
func (p *openingSigner) open(t *testing.T, tenantID, table string) *transportpb.OsqueryTableOpening {
	t.Helper()
	expires := time.Now().Add(-24 * time.Hour) // the ceremony was yesterday
	env, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{TenantID: tenantID, QuerySetID: "set-1", Table: table}, "nonce-"+table, expires)
	require.NoError(t, err)
	challenge, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	a := webauthntest.Assert(t, p.key, []byte("person"), openingRPID, openingOrigin, base64.RawURLEncoding.EncodeToString(challenge[:]))
	return &transportpb.OsqueryTableOpening{
		Table: table, QuerySetId: "set-1", TenantId: tenantID, Nonce: env.Nonce, ExpiresAt: expires.UTC().Format(time.RFC3339),
		CredentialId: []byte("person"), AuthenticatorData: a.AuthenticatorData, ClientDataJson: a.ClientDataJSON, Signature: a.Signature,
	}
}

// TestLiveQuery_RiskyTableNeedsAnOpening has a controller that sends what it wants to a
// connected steward, whose own command handler verifies the openings.
func TestLiveQuery_RiskyTableNeedsAnOpening(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	var runs atomic.Int64
	client := ctl.newClient(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		runs.Add(1)
		return oneRow("ran")
	})
	const tenantID = "client-1"
	client.SetTenantID(tenantID)
	person := newOpeningSigner(t, ctl.mgr)
	otherCA := newOpeningSigner(t, newLiveController(t).mgr)
	otherCA.key, otherCA.pub = person.key, person.pub
	trustSigners(client, person, otherCA) // so only its chain refuses the other CA
	require.NoError(t, client.Connect(context.Background()))
	stream := receive(t, "the stream", streams)

	stranger := newOpeningSigner(t, ctl.mgr)
	manifest := person.manifest(t, tenantID, "rbac:open-risky-table")
	good := person.open(t, tenantID, riskyTable)
	another := person.open(t, tenantID, "chrome_search_engines")
	wrongSet := person.open(t, tenantID, riskyTable)
	wrongSet.QuerySetId = "set-2"
	wrongTable := person.open(t, tenantID, "chrome_search_engines")
	wrongTable.Table = riskyTable
	altered := person.open(t, tenantID, riskyTable)
	altered.Signature[len(altered.Signature)-1] ^= 1
	retired := newOpeningSigner(t, ctl.mgr) // of the same CA, but not trusted for commands
	retired.key, retired.pub = person.key, person.pub
	many := make([]*transportpb.OsqueryTableOpening, osquerymodule.MaxTableOpenings+1)
	for i := range many {
		many[i] = good
	}
	const invalid = "the opening of the table " + riskyTable + " is not valid on this device"

	tests := []struct {
		name     string
		sql      string
		openings []*transportpb.OsqueryTableOpening
		manifest string
		reason   string // empty: the query runs
	}{
		{"opened", riskyQuery, []*transportpb.OsqueryTableOpening{good}, manifest, ""},
		{"opened, asked again", riskyQuery, []*transportpb.OsqueryTableOpening{good}, manifest, ""},
		{"opened with another table", riskyQuery, []*transportpb.OsqueryTableOpening{another, good}, manifest, ""},
		{"safe table from an older controller", versionQuery, nil, "", ""},
		{"no opening", riskyQuery, nil, manifest, "was not opened"},
		{"opening of another table", riskyQuery, []*transportpb.OsqueryTableOpening{another}, manifest, "was not opened"},
		{"opening signed for another table", riskyQuery, []*transportpb.OsqueryTableOpening{wrongTable}, manifest, invalid},
		{"altered signature", riskyQuery, []*transportpb.OsqueryTableOpening{altered}, manifest, invalid},
		{"opening for another set", riskyQuery, []*transportpb.OsqueryTableOpening{wrongSet}, manifest, invalid},
		{"opening by a stranger", riskyQuery, []*transportpb.OsqueryTableOpening{stranger.open(t, tenantID, riskyTable)}, manifest, invalid},
		{"no roster", riskyQuery, []*transportpb.OsqueryTableOpening{good}, "", invalid},
		{"roster of another CA", riskyQuery, []*transportpb.OsqueryTableOpening{good}, otherCA.manifest(t, tenantID, "rbac:open-risky-table"), invalid},
		{"roster of a retired certificate", riskyQuery, []*transportpb.OsqueryTableOpening{good}, retired.manifest(t, tenantID, "rbac:open-risky-table"), invalid},
		{"person without the grant", riskyQuery, []*transportpb.OsqueryTableOpening{good}, person.manifest(t, tenantID, "operator-payload:sign"), invalid},
		{"person of another tenant", riskyQuery, []*transportpb.OsqueryTableOpening{good}, person.manifest(t, "client-2", "rbac:open-risky-table"), invalid},
		{"one bad opening refuses a safe query", versionQuery, []*transportpb.OsqueryTableOpening{another, wrongSet}, manifest, invalid},
		{"two openings for one table", riskyQuery, []*transportpb.OsqueryTableOpening{good, good}, manifest, "more than one opening"},
		{"too many openings", riskyQuery, many, manifest, "at most 4 table openings"},
		{"closed table", "SELECT result FROM curl", []*transportpb.OsqueryTableOpening{person.open(t, tenantID, "curl")}, manifest, "the table curl cannot be opened on this device"},
		{"closed table beside a safe query", versionQuery, []*transportpb.OsqueryTableOpening{person.open(t, tenantID, "curl")}, manifest, "the table curl cannot be opened on this device"},
		{"unknown table", versionQuery, []*transportpb.OsqueryTableOpening{person.open(t, tenantID, "no_such_table")}, manifest, "the table no_such_table cannot be opened on this device"},
		{"table outside tables", versionQuery, []*transportpb.OsqueryTableOpening{person.open(t, tenantID, "shell_history")}, manifest, "the table shell_history has an opening, but is not in your set"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := runs.Load()
			require.NoError(t, stream.Send(&transportpb.OsqueryQueryRequest{
				StewardId: "steward-1", RequestId: fmt.Sprintf("r%d", i), Sql: tt.sql,
				Tables: []string{riskyTable, "chrome_search_engines", "os_version", "curl", "no_such_table"}, Openings: tt.openings, SignerManifest: tt.manifest,
			}))
			resp, err := stream.Recv()
			require.NoError(t, err)
			if tt.reason == "" {
				assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, resp.GetOutcome(), resp.GetReason())
				assert.Equal(t, before+1, runs.Load())
				return
			}
			assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, resp.GetOutcome())
			assert.Contains(t, resp.GetReason(), tt.reason)
			assert.Equal(t, before, runs.Load(), "a refused query must not start a process")
		})
	}
}

// TestTransportClient_VerifyTableOpeningUsesTheHandlerOfNow covers a client before its
// first connection, and one whose connection brought a new command handler.
func TestTransportClient_VerifyTableOpeningUsesTheHandlerOfNow(t *testing.T) {
	ctl := newLiveController(t)
	client := ctl.newClient(t, "steward-1", nil)
	person := newOpeningSigner(t, ctl.mgr)
	trustSigners(client, person)
	manifest := person.manifest(t, "client-1", "rbac:open-risky-table")
	opening := person.open(t, "client-1", riskyTable)
	assert.ErrorContains(t, client.verifyTableOpening(opening, manifest), "no command handler")

	client.SetTenantID("client-2")
	require.NoError(t, client.Connect(context.Background()))
	assert.ErrorIs(t, client.verifyTableOpening(opening, manifest), commands.ErrUnauthenticatedCommand)

	client.SetTenantID("client-1")
	handler, err := client.setupCommandHandler(context.Background(), "steward-1")
	require.NoError(t, err)
	client.mu.Lock()
	client.commandHandler = handler
	client.mu.Unlock()
	assert.NoError(t, client.verifyTableOpening(opening, manifest))
}

// openingAnswer sends one request to an answering side with verify and returns its answer
// and its log.
func openingAnswer(t *testing.T, verify func(*transportpb.OsqueryTableOpening, string) error, req *transportpb.OsqueryQueryRequest) (*transportpb.OsqueryQueryResponse, *recordingLogger) {
	t.Helper()
	log := newRecordingLogger()
	var resp *transportpb.OsqueryQueryResponse
	a := answersOn(func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return oneRow("x")
	}, log, func(r *transportpb.OsqueryQueryResponse) error {
		resp = r
		return nil
	})
	a.s.verifyOpening = verify
	a.handle(context.Background(), req)
	a.queries.Wait()
	require.NotNil(t, resp)
	return resp, log
}

func TestOsqueryStream_OpeningWithoutAVerifierIsRefused(t *testing.T) {
	req := versionRequest("r1")
	req.Tables = append(req.Tables, riskyTable)
	req.Openings = []*transportpb.OsqueryTableOpening{{Table: riskyTable}}
	resp, _ := openingAnswer(t, nil, req)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, resp.GetOutcome())
	assert.Contains(t, resp.GetReason(), "is not valid on this device")
}

func TestOsqueryStream_OpeningLog(t *testing.T) {
	req := versionRequest("r1")
	req.Tables = append(req.Tables, riskyTable)
	req.Sql = riskyQuery
	req.SignerManifest = "the roster"
	req.Openings = []*transportpb.OsqueryTableOpening{{Table: riskyTable, Nonce: "private nonce"}}
	resp, log := openingAnswer(t, func(_ *transportpb.OsqueryTableOpening, manifest string) error {
		assert.Equal(t, "the roster", manifest)
		return nil
	}, req)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, resp.GetOutcome(), resp.GetReason())
	require.Len(t, log.with("INFO Live query"), 1)
	assert.Contains(t, log.with("INFO Live query")[0], "opened "+riskyTable+" opened_count 1 ")
	assert.Empty(t, log.with("private"))
	assert.Empty(t, log.with("the roster"))

	resp, log = openingAnswer(t, func(*transportpb.OsqueryTableOpening, string) error {
		return errors.New("local cause\nwith a new line")
	}, req)
	assert.NotContains(t, resp.GetReason(), "local cause", "the cause stays on the device")
	require.Len(t, log.with("local cause_with a new line"), 1)
	assert.Contains(t, log.with("INFO Live query")[0], "opened_count 0 ")
}

func TestShownTable(t *testing.T) {
	assert.Equal(t, "file", shownTable("file"))
	assert.Equal(t, "a_b", shownTable("a\nb"))
	assert.Equal(t, strings.Repeat("x", maxShownTable), shownTable(strings.Repeat("x", 100_000)))
	// The cut lies in the middle of a character.
	for _, name := range []string{strings.Repeat("ö", 1000), "x" + strings.Repeat("ö", 1000), "xx" + strings.Repeat("€", 1000)} {
		assert.True(t, utf8.ValidString(shownTable(name)))
		assert.Equal(t, maxShownTable, utf8.RuneCountInString(shownTable(name)))
	}
}
