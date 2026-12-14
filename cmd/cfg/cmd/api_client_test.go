// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCACert creates a valid self-signed CA certificate for testing
func generateTestCACert(t *testing.T) []byte {
	t.Helper()

	// Generate private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test CA"},
			CommonName:   "Test CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// Create self-signed certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	// Encode to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return certPEM
}

func TestNewAPIClient(t *testing.T) {
	t.Run("nil config returns error", func(t *testing.T) {
		client, err := NewAPIClient(nil)
		assert.Nil(t, client)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "config cannot be nil")
	})

	t.Run("default config creates client with system CA", func(t *testing.T) {
		cfg := &APIClientConfig{
			BaseURL:     "https://example.com",
			BearerToken: "test-key",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		assert.Equal(t, "https://example.com", client.baseURL)
		assert.Equal(t, "test-key", client.bearerToken)
		assert.NotNil(t, client.httpClient)
	})

	t.Run("TLS insecure mode sets InsecureSkipVerify", func(t *testing.T) {
		cfg := &APIClientConfig{
			BaseURL:     "https://example.com",
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
		assert.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)
	})

	t.Run("custom CA cert creates proper TLS config", func(t *testing.T) {
		// Generate a valid test CA certificate
		testCACert := generateTestCACert(t)

		cfg := &APIClientConfig{
			BaseURL:    "https://example.com",
			CACertPEM:  testCACert,
			ServerName: "example.com",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
		assert.NotNil(t, transport.TLSClientConfig.RootCAs)
	})

	t.Run("invalid CA cert returns error", func(t *testing.T) {
		cfg := &APIClientConfig{
			BaseURL:   "https://example.com",
			CACertPEM: []byte("not a valid certificate"),
		}

		client, err := NewAPIClient(cfg)
		assert.Nil(t, client)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to create TLS config")
	})

	t.Run("server name is set in TLS config", func(t *testing.T) {
		cfg := &APIClientConfig{
			BaseURL:    "https://example.com",
			ServerName: "custom-server-name",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.Equal(t, "custom-server-name", transport.TLSClientConfig.ServerName)
	})

	t.Run("minimum TLS version is 1.2", func(t *testing.T) {
		cfg := &APIClientConfig{
			BaseURL: "https://example.com",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)
	})

	t.Run("TLS insecure with client certs includes cert and sets InsecureSkipVerify", func(t *testing.T) {
		certPEM, keyPEM := generateTestClientCert(t)

		var buf strings.Builder
		orig := tlsInsecureWriter
		tlsInsecureWriter = &buf
		t.Cleanup(func() { tlsInsecureWriter = orig })

		cfg := &APIClientConfig{
			BaseURL:       "https://example.com",
			ClientCertPEM: certPEM,
			ClientKeyPEM:  keyPEM,
			TLSInsecure:   true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
		assert.Len(t, transport.TLSClientConfig.Certificates, 1, "client cert must be present even when InsecureSkipVerify is set")
		assert.Contains(t, buf.String(), "mTLS client credential cannot be stolen or replayed")
	})

	t.Run("TLS insecure without client certs does not print mTLS warning", func(t *testing.T) {
		var buf strings.Builder
		orig := tlsInsecureWriter
		tlsInsecureWriter = &buf
		t.Cleanup(func() { tlsInsecureWriter = orig })

		cfg := &APIClientConfig{
			BaseURL:     "https://example.com",
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
		assert.Empty(t, transport.TLSClientConfig.Certificates)
		assert.Empty(t, buf.String())
	})

	t.Run("TLS insecure mode sets ServerName when provided", func(t *testing.T) {
		orig := tlsInsecureWriter
		tlsInsecureWriter = io.Discard
		t.Cleanup(func() { tlsInsecureWriter = orig })

		cfg := &APIClientConfig{
			BaseURL:     "https://example.com",
			TLSInsecure: true,
			ServerName:  "controller.internal",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
		assert.Equal(t, "controller.internal", transport.TLSClientConfig.ServerName)
	})
}

// generateTestClientCert creates a self-signed client certificate for testing mTLS.
func generateTestClientCert(t *testing.T) (certPEM []byte, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test-admin"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

func TestAPIClientCreateToken(t *testing.T) {
	t.Run("successful token creation", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens", r.URL.Path)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			assert.Equal(t, "Bearer test-api-key", r.Header.Get("Authorization"))

			// Parse request body
			var req APITokenCreateRequest
			err := json.NewDecoder(r.Body).Decode(&req)
			require.NoError(t, err)

			assert.Equal(t, "test-tenant", req.TenantID)
			assert.Equal(t, "controller:4433", req.ControllerURL)

			// Return created token
			resp := APITokenResponse{
				Token:         "test123",
				TenantID:      req.TenantID,
				ControllerURL: req.ControllerURL,
				CreatedAt:     "2025-01-01T00:00:00Z",
				Revoked:       false,
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			BearerToken: "test-api-key",
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		req := &APITokenCreateRequest{
			TenantID:      "test-tenant",
			ControllerURL: "controller:4433",
		}

		resp, err := client.CreateToken(context.Background(), req)
		require.NoError(t, err)

		assert.Equal(t, "test123", resp.Token)
		assert.Equal(t, "test-tenant", resp.TenantID)
	})

	t.Run("handles error response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("tenant_id is required"))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		req := &APITokenCreateRequest{
			ControllerURL: "controller:4433",
		}

		resp, err := client.CreateToken(context.Background(), req)
		assert.Nil(t, resp)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "tenant_id is required")
	})
}

func TestAPIClientListTokens(t *testing.T) {
	t.Run("list all tokens", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens", r.URL.Path)

			resp := APITokenListResponse{
				Tokens: []APITokenResponse{
					{Token: "token1", TenantID: "tenant1"},
					{Token: "token2", TenantID: "tenant2"},
				},
				Total: 2,
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.ListTokens(context.Background(), "")
		require.NoError(t, err)

		assert.Equal(t, 2, resp.Total)
		assert.Len(t, resp.Tokens, 2)
	})

	t.Run("list with tenant filter", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "tenant1", r.URL.Query().Get("tenant_id"))

			resp := APITokenListResponse{
				Tokens: []APITokenResponse{
					{Token: "token1", TenantID: "tenant1"},
				},
				Total: 1,
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.ListTokens(context.Background(), "tenant1")
		require.NoError(t, err)

		assert.Equal(t, 1, resp.Total)
	})
}

func TestAPIClientGetToken(t *testing.T) {
	t.Run("get existing token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens/test-token", r.URL.Path)

			resp := APITokenResponse{
				Token:         "test-token",
				TenantID:      "test-tenant",
				ControllerURL: "controller:4433",
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.GetToken(context.Background(), "test-token")
		require.NoError(t, err)

		assert.Equal(t, "test-token", resp.Token)
	})

	t.Run("get non-existent token returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Token not found"))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.GetToken(context.Background(), "nonexistent")
		assert.Nil(t, resp)
		assert.Error(t, err)
	})
}

func TestAPIClientDeleteToken(t *testing.T) {
	t.Run("delete existing token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens/test-token", r.URL.Path)

			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.DeleteToken(context.Background(), "test-token")
		assert.NoError(t, err)
	})

	t.Run("delete non-existent token returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Token not found"))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.DeleteToken(context.Background(), "nonexistent")
		assert.Error(t, err)
	})
}

func TestAPIClientRevokeToken(t *testing.T) {
	t.Run("revoke existing token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens/test-token/revoke", r.URL.Path)

			revokedAt := "2025-01-01T12:00:00Z"
			resp := APITokenResponse{
				Token:     "test-token",
				Revoked:   true,
				RevokedAt: &revokedAt,
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.RevokeToken(context.Background(), "test-token")
		require.NoError(t, err)

		assert.True(t, resp.Revoked)
		assert.NotNil(t, resp.RevokedAt)
	})
}

func TestAPIClientRotateToken(t *testing.T) {
	t.Run("rotate returns new token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/tokens/test-tenant/rotate", r.URL.Path)

			var body APIRotateTokenRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "production", body.Group)

			resp := APITokenResponse{
				Token:         "newtoken123",
				TenantID:      "test-tenant",
				ControllerURL: "controller:4433",
				Group:         "production",
				CreatedAt:     "2025-01-01T00:00:00Z",
				Revoked:       false,
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, BearerToken: "test-key", TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.RotateToken(context.Background(), "test-tenant", "production")
		require.NoError(t, err)

		assert.Equal(t, "newtoken123", resp.Token)
		assert.Equal(t, "test-tenant", resp.TenantID)
		assert.Equal(t, "production", resp.Group)
	})

	t.Run("no active tokens returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no active tokens found for tenant"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.RotateToken(context.Background(), "empty-tenant", "")
		assert.Nil(t, resp)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no active tokens found")
	})
}

func TestAPIClientErrorParsing(t *testing.T) {
	t.Run("parses JSON error response with error field", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "Invalid request"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.GetToken(context.Background(), "test")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "Invalid request")
	})

	t.Run("parses JSON error response with message field", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message": "Something went wrong"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.GetToken(context.Background(), "test")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "Something went wrong")
	})

	t.Run("handles plain text error response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Internal server error"))
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.GetToken(context.Background(), "test")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "Internal server error")
		assert.Contains(t, err.Error(), "500")
	})
}

func TestAPIClientAuthentication(t *testing.T) {
	t.Run("sends Bearer token when API key is set", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Bearer my-secret-key", r.Header.Get("Authorization"))

			resp := APITokenListResponse{Tokens: []APITokenResponse{}, Total: 0}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			BearerToken: "my-secret-key",
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.ListTokens(context.Background(), "")
		require.NoError(t, err)
	})

	t.Run("no Authorization header when API key is empty", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Empty(t, r.Header.Get("Authorization"))

			resp := APITokenListResponse{Tokens: []APITokenResponse{}, Total: 0}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.ListTokens(context.Background(), "")
		require.NoError(t, err)
	})
}

func TestAPIClientRequestHeaders(t *testing.T) {
	t.Run("sets correct content type and accept headers", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			assert.Equal(t, "application/json", r.Header.Get("Accept"))

			w.WriteHeader(http.StatusCreated)
			resp := APITokenResponse{Token: "test"}
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer server.Close()

		cfg := &APIClientConfig{
			BaseURL:     server.URL,
			TLSInsecure: true,
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		req := &APITokenCreateRequest{
			TenantID:      "test",
			ControllerURL: "test:4433",
		}

		_, err = client.CreateToken(context.Background(), req)
		require.NoError(t, err)
	})
}

func TestNewAPIClient_MTLSConfig(t *testing.T) {
	t.Run("client cert and key populate TLS config with certificate", func(t *testing.T) {
		manager, err := cert.NewManager(&cert.ManagerConfig{
			CAConfig: &cert.CAConfig{
				Organization: "Test CA",
				Country:      "US",
				ValidityDays: 365,
			},
			StoragePath: t.TempDir(),
		})
		require.NoError(t, err)

		caCertPEM, err := manager.GetCACertificate()
		require.NoError(t, err)

		clientCert, err := manager.GenerateClientCertificate(&cert.ClientCertConfig{
			CommonName:   "test-admin",
			Organization: "Test Admin",
			ValidityDays: 1,
		})
		require.NoError(t, err)

		cfg := &APIClientConfig{
			BaseURL:       "https://controller.example.com:9443",
			ClientCertPEM: clientCert.CertificatePEM,
			ClientKeyPEM:  clientCert.PrivateKeyPEM,
			CACertPEM:     caCertPEM,
			ServerName:    "controller.example.com",
		}

		client, err := NewAPIClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)

		transport := client.httpClient.Transport.(*http.Transport)
		assert.NotEmpty(t, transport.TLSClientConfig.Certificates)
		assert.NotNil(t, transport.TLSClientConfig.RootCAs)
		assert.Equal(t, "controller.example.com", transport.TLSClientConfig.ServerName)
	})
}

func TestAPIClientGet(t *testing.T) {
	t.Run("returns response for successful GET", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "/api/v1/test", r.URL.Path)
			assert.Equal(t, "Bearer test-key", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, BearerToken: "test-key", TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.Get(context.Background(), "/api/v1/test")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("returns error on connection failure", func(t *testing.T) {
		cfg := &APIClientConfig{BaseURL: "http://127.0.0.1:0", TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		resp, err := client.Get(context.Background(), "/api/v1/test")
		assert.Nil(t, resp)
		assert.Error(t, err)
	})
}

func TestAPIClientApproveAllRegistrations(t *testing.T) {
	t.Run("returns count of approved registrations", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/approve-all", r.URL.Path)

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"approved":3}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		count, err := client.ApproveAllRegistrations(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 3, count)
	})

	t.Run("returns 0 on second call (idempotent)", func(t *testing.T) {
		callCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callCount++
			w.Header().Set("Content-Type", "application/json")
			if callCount == 1 {
				_, _ = w.Write([]byte(`{"approved":2}`))
			} else {
				_, _ = w.Write([]byte(`{"approved":0}`))
			}
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		count1, err := client.ApproveAllRegistrations(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 2, count1)

		count2, err := client.ApproveAllRegistrations(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 0, count2)
	})

	t.Run("API error is returned", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"store unavailable"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.ApproveAllRegistrations(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "store unavailable")
	})
}

func TestAPIClientApproveByCIDR(t *testing.T) {
	t.Run("sends CIDR in request body and returns count", func(t *testing.T) {
		var capturedBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/approve-by-cidr", r.URL.Path)

			buf := make([]byte, 256)
			n, _ := r.Body.Read(buf)
			capturedBody = string(buf[:n])

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"approved":2}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		count, err := client.ApproveByCIDR(context.Background(), "192.168.1.0/24")
		require.NoError(t, err)
		assert.Equal(t, 2, count)
		assert.Contains(t, capturedBody, "192.168.1.0/24")
	})

	t.Run("API error is returned", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid CIDR"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		_, err = client.ApproveByCIDR(context.Background(), "not-a-cidr")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid CIDR")
	})
}

func TestAPIClientAddIPTrust(t *testing.T) {
	t.Run("sends tenant_id, cidr and pre_seeded=true", func(t *testing.T) {
		var capturedBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "/api/v1/registration/ip-trust", r.URL.Path)

			buf := make([]byte, 256)
			n, _ := r.Body.Read(buf)
			capturedBody = string(buf[:n])

			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.AddIPTrust(context.Background(), "acme", "10.0.0.0/8")
		require.NoError(t, err)
		assert.Contains(t, capturedBody, "acme")
		assert.Contains(t, capturedBody, "10.0.0.0/8")
		assert.Contains(t, capturedBody, `"pre_seeded":true`)
	})

	t.Run("API error is returned", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"ip-trust store unavailable"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.AddIPTrust(context.Background(), "acme", "10.0.0.0/8")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ip-trust store unavailable")
	})
}

func TestAPIClientRevokeIPTrust(t *testing.T) {
	t.Run("sends DELETE to correct path with encoded CIDR", func(t *testing.T) {
		var capturedMethod, capturedRawPath string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedMethod = r.Method
			capturedRawPath = r.URL.RawPath
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.RevokeIPTrust(context.Background(), "acme", "10.0.0.0/8")
		require.NoError(t, err)
		assert.Equal(t, "DELETE", capturedMethod)
		// The CIDR slash should be percent-encoded to preserve it as a single path segment.
		assert.Contains(t, capturedRawPath, "10.0.0.0%2F8")
		assert.Contains(t, capturedRawPath, "acme")
	})

	t.Run("not found returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"ip trust entry not found"}`))
		}))
		defer server.Close()

		cfg := &APIClientConfig{BaseURL: server.URL, TLSInsecure: true}
		client, err := NewAPIClient(cfg)
		require.NoError(t, err)

		err = client.RevokeIPTrust(context.Background(), "acme", "10.0.0.0/8")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ip trust entry not found")
	})
}

// ── Enrolment tokens and headless credential enrolment (Issue #3720) ─────────────

func TestAPIClientMintEnrolmentToken(t *testing.T) {
	t.Run("sends tenant_id and returns the one-time token", func(t *testing.T) {
		var capturedMethod, capturedPath, capturedBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedMethod = r.Method
			capturedPath = r.URL.Path
			buf := make([]byte, 256)
			n, _ := r.Body.Read(buf)
			capturedBody = string(buf[:n])

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"id":           "et-test-1",
					"token":        "raw-token-value",
					"token_prefix": "raw-to",
					"tenant_id":    "root/msp-a",
					"created_at":   time.Now().UTC().Format(time.RFC3339),
					"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					"revoked":      false,
				},
			})
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
		require.NoError(t, err)

		resp, err := client.MintEnrolmentToken(context.Background(), "root/msp-a")
		require.NoError(t, err)
		assert.Equal(t, "POST", capturedMethod)
		assert.Equal(t, "/api/v1/enrolment-tokens", capturedPath)
		assert.Contains(t, capturedBody, "root/msp-a")
		assert.Equal(t, "et-test-1", resp.ID)
		assert.Equal(t, "raw-token-value", resp.Token)
		assert.Equal(t, "root/msp-a", resp.TenantID)
	})

	t.Run("API error is returned", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"target tenant is outside caller's tenant subtree"}`))
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
		require.NoError(t, err)

		_, err = client.MintEnrolmentToken(context.Background(), "root/other")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "outside caller's tenant subtree")
	})
}

func TestAPIClientRevokeEnrolmentToken(t *testing.T) {
	t.Run("sends POST to the revoke path and returns the redacted token", func(t *testing.T) {
		var capturedMethod, capturedPath string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedMethod = r.Method
			capturedPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"id":           "et-test-1",
					"token_prefix": "raw-to",
					"tenant_id":    "root/msp-a",
					"revoked":      true,
				},
			})
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
		require.NoError(t, err)

		resp, err := client.RevokeEnrolmentToken(context.Background(), "et-test-1")
		require.NoError(t, err)
		assert.Equal(t, "POST", capturedMethod)
		assert.Equal(t, "/api/v1/enrolment-tokens/et-test-1/revoke", capturedPath)
		assert.True(t, resp.Revoked)
		assert.Empty(t, resp.Token, "revoke response must never carry the raw token value")
	})

	t.Run("already-spent token returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"Enrolment token has already been spent"}`))
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
		require.NoError(t, err)

		_, err = client.RevokeEnrolmentToken(context.Background(), "et-test-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "already been spent")
	})
}

func TestAPIClientLodgeCredentialRequest(t *testing.T) {
	t.Run("sends the bearer enrolment token and CSR-only body", func(t *testing.T) {
		var capturedAuth, capturedBody string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedAuth = r.Header.Get("Authorization")
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			capturedBody = string(buf[:n])

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"request_id":                   "cr-test-1",
					"public_key_fingerprint":       "full-fp",
					"public_key_fingerprint_short": "AB12-CD34",
					"collect_secret":               "collect-secret-value",
					"expires_at":                   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				},
			})
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{
			BaseURL:     server.URL,
			BearerToken: "the-enrolment-token",
			TLSInsecure: true,
		})
		require.NoError(t, err)

		resp, err := client.LodgeCredentialRequest(context.Background(), LodgeCredentialRequestBody{
			CSRPEM:   "-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----\n",
			Hostname: "laptop-01",
			Platform: "linux",
		})
		require.NoError(t, err)
		assert.Equal(t, "Bearer the-enrolment-token", capturedAuth)
		assert.Contains(t, capturedBody, "CERTIFICATE REQUEST")
		assert.Contains(t, capturedBody, "laptop-01")
		assert.NotContains(t, capturedBody, "PRIVATE KEY")
		assert.Equal(t, "cr-test-1", resp.RequestID)
		assert.Equal(t, "AB12-CD34", resp.PublicKeyFingerprintShort)
		assert.Equal(t, "collect-secret-value", resp.CollectSecret)
	})

	t.Run("unauthorized token returns error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cfgms-credential-requests"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer server.Close()

		client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, BearerToken: "bad-token", TLSInsecure: true})
		require.NoError(t, err)

		_, err = client.LodgeCredentialRequest(context.Background(), LodgeCredentialRequestBody{CSRPEM: "x"})
		require.Error(t, err)
	})
}

func TestAPIClientCollectCredentialRequest(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		body       string
		assertFn   func(t *testing.T, result *CollectCredentialRequestResult, err error)
	}{
		{
			name:       "pending",
			statusCode: http.StatusOK,
			body:       `{"data":{"status":"pending"}}`,
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				assert.Equal(t, "pending", result.Status)
				assert.Nil(t, result.Certificate)
				assert.False(t, result.AlreadyGone)
			},
		},
		{
			name:       "denied",
			statusCode: http.StatusOK,
			body:       `{"data":{"status":"denied"}}`,
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				assert.Equal(t, "denied", result.Status)
			},
		},
		{
			name:       "expired",
			statusCode: http.StatusOK,
			body:       `{"data":{"status":"expired"}}`,
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				assert.Equal(t, "expired", result.Status)
			},
		},
		{
			name:       "already collected (410 Gone)",
			statusCode: http.StatusGone,
			body:       "",
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				assert.True(t, result.AlreadyGone)
			},
		},
		{
			name:       "not the authoritative node (503) is a retryable status, not an error",
			statusCode: http.StatusServiceUnavailable,
			body:       "service unavailable",
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				assert.Equal(t, "retry", result.Status)
			},
		},
		{
			name:       "unknown id or wrong secret (404) is an error",
			statusCode: http.StatusNotFound,
			body:       `{"error":"Credential request not found"}`,
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.Error(t, err)
				assert.Nil(t, result)
			},
		},
		{
			name:       "success returns the certificate",
			statusCode: http.StatusOK,
			body: `{"data":{"certificate_pem":"CERT","ca_certificate_pem":"CA","serial_number":"42",` +
				`"account_id":"acct-1","granted_markers":["admin"],"expires_at":"2027-01-01T00:00:00Z"}}`,
			assertFn: func(t *testing.T, result *CollectCredentialRequestResult, err error) {
				require.NoError(t, err)
				require.NotNil(t, result.Certificate)
				assert.Equal(t, "CERT", result.Certificate.CertificatePEM)
				assert.Equal(t, "CA", result.Certificate.CACertificatePEM)
				assert.Equal(t, "42", result.Certificate.SerialNumber)
				assert.Equal(t, "acct-1", result.Certificate.AccountID)
				assert.Equal(t, []string{"admin"}, result.Certificate.GrantedMarkers)
				assert.Empty(t, result.Status)
				assert.False(t, result.AlreadyGone)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var capturedAuth string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedAuth = r.Header.Get("Authorization")
				assert.Equal(t, "POST", r.Method)
				assert.Equal(t, "/api/v1/credential-requests/cr-test-1/collect", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.statusCode)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer server.Close()

			client, err := NewAPIClient(&APIClientConfig{
				BaseURL:     server.URL,
				BearerToken: "the-collect-secret",
				TLSInsecure: true,
			})
			require.NoError(t, err)

			result, err := client.CollectCredentialRequest(context.Background(), "cr-test-1")
			tc.assertFn(t, result, err)
			assert.Equal(t, "Bearer the-collect-secret", capturedAuth)
		})
	}
}

// webSessionTestClient returns a web-session client for srv, trusting its certificate.
func webSessionTestClient(t *testing.T, srv *httptest.Server) *APIClient {
	t.Helper()
	client, err := NewAPIClient(&APIClientConfig{
		BaseURL:    srv.URL,
		CACertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		WebSession: true,
		DeviceKey:  newTestDeviceKey(t),
	})
	require.NoError(t, err)
	return client
}

func TestNewAPIClient_WebSessionRefusesWeakeningConfig(t *testing.T) {
	cases := map[string]*APIClientConfig{
		"bearer token":   {BaseURL: "https://c.example.test", WebSession: true, BearerToken: "t"},
		"client cert":    {BaseURL: "https://c.example.test", WebSession: true, ClientCertPEM: []byte("c"), ClientKeyPEM: []byte("k")},
		"tls insecure":   {BaseURL: "https://c.example.test", WebSession: true, TLSInsecure: true},
		"http url":       {BaseURL: "http://c.example.test", WebSession: true},
		"no scheme":      {BaseURL: "c.example.test", WebSession: true},
		"empty base url": {WebSession: true},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := NewAPIClient(cfg)
			require.Error(t, err)
			assert.Nil(t, client)
		})
	}
}

// The CSRF header goes on unsafe methods only, and only in web-session mode.
func TestAPIClient_WebSessionSendsCSRFOnUnsafeMethodsOnly(t *testing.T) {
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+":"+r.Header.Get("X-CSRF-Token"))
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)

	client := webSessionTestClient(t, srv)
	client.csrfToken = "csrf-value"
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		resp, err := client.doRequest(context.Background(), m, "/x", nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}
	assert.Equal(t, []string{"GET:", "HEAD:", "POST:csrf-value", "PUT:csrf-value", "PATCH:csrf-value", "DELETE:csrf-value"}, seen)

	// Bearer and bundle clients never carry it.
	seen = nil
	bearer, err := NewAPIClient(&APIClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "tok",
		CACertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	})
	require.NoError(t, err)
	bearer.csrfToken = "must-not-be-sent"
	resp, err := bearer.doRequest(context.Background(), http.MethodPost, "/x", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, []string{"POST:"}, seen)
}

// A redirect is not followed, so neither the session cookies nor the CSRF header can
// reach another host.
func TestAPIClient_WebSessionDoesNotFollowRedirects(t *testing.T) {
	var otherHits int
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits++
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)

	client := webSessionTestClient(t, srv)
	client.csrfToken = "csrf-value"
	resp, err := client.doRequest(context.Background(), http.MethodPost, "/x", strings.NewReader("{}"))
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	assert.Zero(t, otherHits)
}

// Cookies the controller sets are held in the client's in-memory jar and returned on
// later requests; a client that is not in web-session mode has no jar.
func TestAPIClient_WebSessionHoldsCookiesInMemory(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "k", Value: "v", Path: "/", Secure: true})
			return
		}
		if c, err := r.Cookie("k"); err == nil {
			_, _ = w.Write([]byte(c.Value))
		}
	}))
	t.Cleanup(srv.Close)

	client := webSessionTestClient(t, srv)
	resp, err := client.doRequest(context.Background(), http.MethodGet, "/set", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, "v", client.cookieValue("k"))
	resp, err = client.doRequest(context.Background(), http.MethodGet, "/get", nil)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, "v", string(body))

	client.forgetWebSession()
	assert.Empty(t, client.cookieValue("k"))
	assert.Empty(t, client.csrfToken)

	plain, err := NewAPIClient(&APIClientConfig{BaseURL: srv.URL})
	require.NoError(t, err)
	assert.Nil(t, plain.httpClient.Jar)
}

func TestAPIClientErrorParsing_EscapesControlCharacters(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		escaped string
		want    []string
	}{
		{"error field", http.StatusBadRequest, `{"error": "bad\u001b[2Jrequest"}`, `\x1b`, []string{"bad", "request"}},
		{"message field", http.StatusBadRequest, `{"message": "bad\u009b2Jmessage"}`, `\x9b`, []string{"bad", "message"}},
		{"raw body", http.StatusInternalServerError, "plain\x1b[31mbody", `\x1b`, []string{"plain", "body"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
			require.NoError(t, err)

			_, err = client.GetToken(context.Background(), "test")
			require.Error(t, err)
			msg := err.Error()
			assert.NotContains(t, msg, "\x1b")
			assert.NotContains(t, msg, "\u009b")
			assert.Contains(t, msg, tc.escaped)
			for _, w := range tc.want {
				assert.Contains(t, msg, w)
			}
		})
	}
}

func TestPresenceCalls_EscapeControllerErrorText(t *testing.T) {
	binding := PresenceActionBinding{
		Method:       http.MethodPost,
		Path:         "/api/v1/tenants/client-1/actions",
		BodyHash:     strings.Repeat("a", 64),
		PermissionID: "tenant.write",
	}
	calls := map[string]func(*APIClient) error{
		"WebAuthnPresenceBeginForAction": func(c *APIClient) error {
			_, err := c.WebAuthnPresenceBeginForAction(context.Background(), binding)
			return err
		},
		"WebAuthnPresenceFinish": func(c *APIClient) error {
			_, err := c.WebAuthnPresenceFinish(context.Background(), []byte(`{"id":"cred-1","type":"public-key"}`))
			return err
		},
		"LodgeCliPresence": func(c *APIClient) error {
			_, err := c.LodgeCliPresence(context.Background(), LodgeCliPresenceRequestBody{
				Method:     binding.Method,
				Path:       binding.Path,
				BodyHash:   binding.BodyHash,
				Permission: binding.PermissionID,
			})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error": "denied\u001b]0;title\u0007"}`))
			}))
			defer server.Close()

			client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
			require.NoError(t, err)

			err = call(client)
			require.Error(t, err)
			require.Greater(t, hits.Load(), int32(0))
			msg := err.Error()
			assert.NotContains(t, msg, "\x1b")
			assert.NotContains(t, msg, "\x07")
			assert.Contains(t, msg, `\x1b`)
			assert.Contains(t, msg, `\x07`)
			assert.Contains(t, msg, "denied")
			assert.Contains(t, msg, "title")
		})
	}
}

func TestServerMessageSuffix_EscapesControlCharacters(t *testing.T) {
	calls := map[string]struct {
		status int
		call   func(*APIClient) error
		prefix string
	}{
		"tenant not found": {http.StatusNotFound, func(c *APIClient) error {
			_, err := c.GetTenantViaAPI(context.Background(), "client-1")
			return err
		}, "tenant not found: client-1: "},
		"billing report": {http.StatusForbidden, func(c *APIClient) error {
			_, err := c.getBillingReportData(context.Background(), "/api/v1/billing/usage")
			return err
		}, "billing report request failed (HTTP 403): "},
	}
	for name, tc := range calls {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":{"code":"REFUSED","message":"gone\u001b[2Jaway\u009b1m"}}`))
			}))
			defer server.Close()

			client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
			require.NoError(t, err)

			err = tc.call(client)
			require.Error(t, err)
			assert.Equal(t, tc.prefix+`gone\x1b[2Jaway\x9b1m`, err.Error())
		})
	}
}

func TestAPIClientErrorParsing_PrintableTextUnchanged(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"error field", http.StatusBadRequest, `{"error": "Ungültige Anfrage: 設定 \\ ✓"}`, `API error: Ungültige Anfrage: 設定 \ ✓`},
		{"message field", http.StatusBadRequest, `{"message": "Ungültige Anfrage: 設定 \\ ✓"}`, `API error: Ungültige Anfrage: 設定 \ ✓`},
		{"raw body", http.StatusBadGateway, `kein JSON: 設定 \ ✓`, `API error (status 502): kein JSON: 設定 \ ✓`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
			require.NoError(t, err)

			_, err = client.GetToken(context.Background(), "test")
			require.Error(t, err)
			assert.Equal(t, tc.want, err.Error())
		})
	}
}

func TestAPIClientErrorParsing_RawC1ByteNeverReachesTheError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("plain\x9b31mbody\x7f"))
	}))
	defer server.Close()

	client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
	require.NoError(t, err)

	_, err = client.GetToken(context.Background(), "test")
	require.Error(t, err)
	msg := err.Error()
	assert.NotContains(t, msg, "\x9b")
	assert.NotContains(t, msg, "\x7f")
	assert.Equal(t, "API error (status 500): plain�31mbody"+`\x7f`, msg)
}

// genericAPIErrorFor answers one request with status and the bytes write puts on the
// wire, and returns the error text of the generic API error path (GetToken → parseError).
func genericAPIErrorFor(t *testing.T, status int, write func(http.ResponseWriter)) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		write(w)
	}))
	defer server.Close()

	client, err := NewAPIClient(&APIClientConfig{BaseURL: server.URL, TLSInsecure: true})
	require.NoError(t, err)

	_, err = client.GetToken(context.Background(), "test")
	require.Error(t, err)
	return err.Error()
}

func writeBody(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = w.Write([]byte(body)) }
}

func TestAPIClientErrorParsing_NestedEnvelope(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{
			"message and code", http.StatusForbidden,
			`{"error":{"code":"CROSS_TENANT","message":"Target tenant is outside the caller's authorized subtree"},"timestamp":"2026-12-13T08:35:18Z"}` + "\n",
			"API error (status 403): Target tenant is outside the caller's authorized subtree (CROSS_TENANT)",
		},
		{
			"empty code", http.StatusConflict,
			`{"error":{"code":"","message":"Steward is busy"},"timestamp":"2026-12-13T08:35:18Z"}` + "\n",
			"API error (status 409): Steward is busy",
		},
		{
			"no code field", http.StatusNotFound,
			`{"error":{"message":"Not here"}}`,
			"API error (status 404): Not here",
		},
		{
			// An envelope with no message has nothing better to show than the body.
			"empty message keeps the raw body", http.StatusInternalServerError,
			`{"error":{"code":"INTERNAL","message":""}}` + "\n",
			`API error (status 500): {"error":{"code":"INTERNAL","message":""}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := genericAPIErrorFor(t, tc.status, writeBody(tc.body))
			assert.Equal(t, tc.want, msg)
			assert.NotContains(t, msg, "timestamp")
			assert.NotContains(t, msg, `\x0a`)
		})
	}
}

// The controller writes its errors as a JSON-encoded controllerapi.ErrorResponse; the
// CLI text is asserted against that type itself so the two shapes cannot drift apart.
func TestAPIClientErrorParsing_ControllerErrorResponse(t *testing.T) {
	msg := genericAPIErrorFor(t, http.StatusForbidden, func(w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(controllerapi.ErrorResponse{
			Error:     &controllerapi.APIError{Code: "TPM_ATTESTATION_REQUIRED", Message: "This account requires a TPM-attested authenticator"},
			Timestamp: time.Date(2026, 12, 13, 8, 35, 18, 134724739, time.UTC),
		})
	})
	assert.Equal(t, "API error (status 403): This account requires a TPM-attested authenticator (TPM_ATTESTATION_REQUIRED)", msg)
}

func TestAPIClientErrorParsing_RawBodyTrailingWhitespace(t *testing.T) {
	t.Run("non-JSON body ending in a newline", func(t *testing.T) {
		msg := genericAPIErrorFor(t, http.StatusBadGateway, writeBody("upstream unavailable\r\n"))
		assert.Equal(t, "API error (status 502): upstream unavailable", msg)
		assert.NotContains(t, msg, `\x0a`)
		assert.NotContains(t, msg, `\x0d`)
	})
	t.Run("empty body", func(t *testing.T) {
		msg := genericAPIErrorFor(t, http.StatusServiceUnavailable, writeBody(""))
		assert.Equal(t, "API error (status 503): ", msg)
	})
	t.Run("only whitespace is trimmed, a trailing DEL stays escaped", func(t *testing.T) {
		msg := genericAPIErrorFor(t, http.StatusBadGateway, writeBody("body\x7f \t\n"))
		assert.Equal(t, `API error (status 502): body\x7f`, msg)
	})
	t.Run("inner newline is still escaped", func(t *testing.T) {
		msg := genericAPIErrorFor(t, http.StatusBadGateway, writeBody("line one\nline two\n"))
		assert.Equal(t, `API error (status 502): line one\x0aline two`, msg)
	})
}

func TestAPIClientErrorParsing_NestedEnvelopeEscapesControlCharacters(t *testing.T) {
	msg := genericAPIErrorFor(t, http.StatusForbidden, writeBody(
		`{"error":{"code":"DENIED\u001b[2J","message":"no\u001b]0;title\u0007access"},"timestamp":"2026-12-13T08:35:18Z"}`+"\n"))
	assert.NotContains(t, msg, "\x1b")
	assert.NotContains(t, msg, "\x07")
	assert.Equal(t, `API error (status 403): no\x1b]0;title\x07access (DENIED\x1b[2J)`, msg)
}
