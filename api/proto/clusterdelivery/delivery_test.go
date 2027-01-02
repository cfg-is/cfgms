// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 CFGMS Contributors

package clusterdelivery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/cfgis/cfgms/api/proto/transport"
)

func TestRunLiveQueryRequest_OpeningsRoundTrip(t *testing.T) {
	req := &RunLiveQueryRequest{
		StewardId: "steward-1", Platform: "linux", Sql: "SELECT uid FROM shell_history", Tables: []string{"shell_history"},
		OperatorOrigin: true, OperatorPrincipal: "operator-1",
		Openings: []*transport.OsqueryTableOpening{{
			Table: "shell_history", QuerySetId: "set-1", TenantId: "msp-a", Nonce: "nonce", ExpiresAt: "2026-12-30T09:00:00Z",
			CredentialId: []byte("credential"), AuthenticatorData: []byte("authenticator"),
			ClientDataJson: []byte("client"), Signature: []byte("signature"),
		}},
		SignerManifest: "roster",
	}
	data, err := proto.Marshal(req)
	require.NoError(t, err)
	var got RunLiveQueryRequest
	require.NoError(t, proto.Unmarshal(data, &got))
	assert.True(t, proto.Equal(req, &got))

	// The numbers of the fields are what nodes of two versions agree on.
	fields := req.ProtoReflect().Descriptor().Fields()
	require.Equal(t, 8, fields.Len())
	for i, name := range []protoreflect.Name{"steward_id", "platform", "sql", "tables",
		"operator_origin", "operator_principal", "openings", "signer_manifest"} {
		assert.Equal(t, name, fields.ByNumber(protoreflect.FieldNumber(i+1)).Name())
	}
	openings := fields.ByName("openings")
	assert.True(t, openings.IsList())
	assert.Equal(t, protoreflect.FullName("cfgms.transport.OsqueryTableOpening"), openings.Message().FullName())
}
