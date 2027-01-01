// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	configsignature "github.com/cfgis/cfgms/features/config/signature"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/pkg/cert"
	dataplaneTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

const retiredUploadMessage = "Uploaded configuration has a retired setting; it is not stored"

func retiredYAML(id, keyLine string) string {
	return "steward:\n  id: " + id + "\n" + keyLine + "  converge_interval: 17m\n  logging:\n    level: debug\n" +
		"resources:\n  - name: motd\n    module: file\n    config:\n      path: /tmp/motd\n      content: hello\n"
}

func uploadAsAdmin(t *testing.T, s *Server, method, path, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := makeAdminRequest(t, method, path, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func storedDocument(t *testing.T, s *Server, namespace, name string) string {
	t.Helper()
	entry, err := s.configService.GetConfigStore().GetConfig(context.Background(),
		&cfgconfig.ConfigKey{TenantID: testRootTenantID, Namespace: namespace, Name: name})
	require.NoError(t, err)
	return string(entry.Data)
}

// requireRetiredLogged checks that exactly n uploads were noted, each with the
// key name and without its value.
func requireRetiredLogged(t *testing.T, logger *logging.CapturingLogger, n int, value string) {
	t.Helper()
	found := 0
	for i, msg := range logger.InfoMessages {
		if msg != retiredUploadMessage {
			continue
		}
		found++
		assert.Equal(t, stewardtypes.RetiredKeys()[0].String(), logger.InfoEntries[i]["key"])
		assert.NotContains(t, fmt.Sprint(logger.InfoEntries[i]), value)
	}
	assert.Equal(t, n, found)
}

func TestUploadWithRetiredKey_AcceptedAndNotStored(t *testing.T) {
	t.Parallel()
	const value = "whenever-it-suits"
	name := stewardtypes.RetiredKeys()[0].Name
	jsonBody := func(id, field string) string {
		return `{"steward":{"id":"` + id + `",` + field + `"converge_interval":"17m","logging":{"level":"debug"}},` +
			`"resources":[{"name":"motd","module":"file","config":{"path":"/tmp/motd","content":"hello"}}]}`
	}
	for label, tc := range map[string]struct{ contentType, body, value string }{
		"yaml":          {"application/yaml", retiredYAML("s-yaml", "  "+name+": 30m\n"), "30m"},
		"yaml bad":      {"application/yaml", retiredYAML("s-yaml-bad", "  "+name+": "+value+"\n"), value},
		"yaml merge":    {"application/yaml", retiredYAML("s-merge", "  <<: {"+name+": "+value+"}\n"), value},
		"json":          {"application/json", jsonBody("s-json", `"`+name+`":"`+value+`",`), value},
		"json a number": {"application/json", jsonBody("s-num", `"`+name+`":987654,`), "987654"},
	} {
		t.Run(label, func(t *testing.T) {
			logger := logging.NewCapturingLogger()
			server := setupTestServerWithLogger(t, logger)
			id := "steward-" + strings.ReplaceAll(label, " ", "-")

			rec := uploadAsAdmin(t, server, http.MethodPut, "/api/v1/stewards/"+id+"/config", tc.contentType, tc.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			doc := storedDocument(t, server, "stewards", id)
			assert.NotContains(t, doc, name)
			assert.Contains(t, doc, "17m")
			requireRetiredLogged(t, logger, 1, tc.value)
		})
	}
}

func TestUploadWithoutRetiredKey_NotNoted(t *testing.T) {
	t.Parallel()
	logger := logging.NewCapturingLogger()
	server := setupTestServerWithLogger(t, logger)

	rec := uploadAsAdmin(t, server, http.MethodPut, "/api/v1/stewards/steward-plain/config", "application/yaml", retiredYAML("steward-plain", ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	requireRetiredLogged(t, logger, 0, "")
}

func TestRoleUploadWithRetiredKey_AcceptedAndNotStored(t *testing.T) {
	t.Parallel()
	logger := logging.NewCapturingLogger()
	server := setupTestServerWithLogger(t, logger)
	server.SetRoleConfigStore(server.configService.GetConfigStore())
	name := stewardtypes.RetiredKeys()[0].Name

	body := `{"name":"web","selector":"os:linux","fragment":{"steward":{"` + name + `":"987654","converge_interval":"17m"}}}`
	req := makeAdminRequestWithPresence(t, server, http.MethodPost, "/api/v1/roles?tenant="+testRootTenantID,
		strings.NewReader(body), "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Less(t, rec.Code, http.StatusMultipleChoices, rec.Body.String())

	doc := storedDocument(t, server, "role-policies", "web")
	assert.NotContains(t, doc, name)
	assert.Contains(t, doc, "17m")
	requireRetiredLogged(t, logger, 1, "987654")
}

// configSyncServer serves the SyncConfig RPC with the controller's handler.
type configSyncServer struct {
	transportpb.UnimplementedStewardTransportServer
	handler *controllerTransport.ConfigHandler
}

func (s configSyncServer) SyncConfig(req *transportpb.ConfigSyncRequest, stream grpc.ServerStreamingServer[transportpb.ConfigChunk]) error {
	return s.handler.HandleGRPC(stream.Context(), req, stream)
}

// pullAsSteward asks the controller for the configuration of stewardID over mTLS
// with the certificate of that steward, and returns what the steward receives.
func pullAsSteward(t *testing.T, s *Server, stewardID string) *controllerpb.StewardConfig {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "retired key test", Country: "US", ValidityDays: 1})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	serverCert, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1})
	require.NoError(t, err)
	clientCert := issueTestClientCert(t, ca, &cert.ClientCertConfig{CommonName: stewardID, ValidityDays: 1})
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	clientTLS, err := cert.CreateClientTLSConfig(clientCert.CertificatePEM, clientCert.PrivateKeyPEM, caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{
		PrivateKeyPEM: serverCert.PrivateKeyPEM, CertificatePEM: serverCert.CertificatePEM,
	})
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	transportpb.RegisterStewardTransportServer(server, configSyncServer{
		handler: controllerTransport.NewConfigHandler(s.configService, logging.NewNoopLogger(), signer).
			WithControllerService(s.controllerService),
	})
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := transportpb.NewStewardTransportClient(conn).SyncConfig(ctx, &transportpb.ConfigSyncRequest{StewardId: stewardID})
	require.NoError(t, err)
	var data []byte
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		data = append(data, chunk.GetData()...)
	}
	var transfer dataplaneTypes.ConfigTransfer
	require.NoError(t, json.Unmarshal(data, &transfer))
	var signed controllerpb.SignedConfig
	require.NoError(t, proto.Unmarshal(transfer.Data, &signed))
	require.NotNil(t, signed.GetConfig())
	return signed.GetConfig()
}

func TestDocumentStoredWithRetiredKey_DeliveredWithItsOtherSettings(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	store := server.configService.GetConfigStore()
	name := stewardtypes.RetiredKeys()[0].Name
	const value = "whenever-it-suits"

	delivered := func(id, keyLine string) *controllerpb.StewardConfig {
		require.NoError(t, server.controllerService.RegisterSteward(id, testRootTenantID, "", "active"))
		require.NoError(t, store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key:    &cfgconfig.ConfigKey{TenantID: testRootTenantID, Namespace: "stewards", Name: id},
			Data:   []byte(retiredYAML("steward-old", keyLine)),
			Format: cfgconfig.ConfigFormatYAML,
		}))
		return pullAsSteward(t, server, id)
	}

	without := delivered("steward-old-clean", "")
	with := delivered("steward-old-key", "  "+name+": "+value+"\n")
	assert.True(t, proto.Equal(without, with), "the key changes nothing that is delivered")

	wire, err := proto.Marshal(with)
	require.NoError(t, err)
	assert.NotContains(t, string(wire), name)
	assert.NotContains(t, string(wire), value)

	got, err := stewardtypes.FromProto(with)
	require.NoError(t, err)
	assert.Equal(t, "steward-old", got.Steward.ID)
	assert.Equal(t, 17*time.Minute, stewardtypes.GetConvergeInterval(*got))
	assert.Equal(t, "debug", got.Steward.Logging.Level)
	require.Len(t, got.Resources, 1)
	assert.Equal(t, "motd", got.Resources[0].Name)
	assert.Equal(t, "file", got.Resources[0].Module)
	assert.Equal(t, "/tmp/motd", got.Resources[0].Config["path"])
	assert.Equal(t, "hello", got.Resources[0].Config["content"])
}
