// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package initialization

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/pkg/cert"
)

// TestTransportCertSANs_FleetControllerHostnameIncluded asserts that the
// fleet-e2e controller hostname propagates into the cert SAN list. This is the
// regression that broke fleet-e2e in PR #1820: --init minted the internal cert
// before CFGMS_EXTERNAL_HOSTNAME or cfg.Certificate.Server.DNSNames were merged
// in, leaving the cert with default SANs only and stewards failing TLS
// verification when dialing the controller by "fleet-controller".
func TestTransportCertSANs_FleetControllerHostnameIncluded(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "fleet-controller")

	cfg := &config.Config{
		Certificate: &config.CertificateConfig{
			Server: &config.ServerCertificateConfig{
				CommonName:  "fleet-controller",
				DNSNames:    []string{"fleet-controller", "localhost"},
				IPAddresses: []string{"127.0.0.1"},
			},
		},
	}

	dnsNames, ipAddresses := TransportCertSANs(cfg)
	assert.Contains(t, dnsNames, "fleet-controller", "expected fleet-controller DNS SAN from external hostname / server config")
	assert.Contains(t, dnsNames, "localhost")
	assert.Contains(t, dnsNames, "cfgms-internal")
	assert.Contains(t, dnsNames, "controller-standalone")
	assert.Contains(t, ipAddresses, "127.0.0.1")
}

func TestTransportCertSANs_NilConfigReturnsDefaults(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")

	dnsNames, ipAddresses := TransportCertSANs(nil)
	assert.Equal(t, []string{"localhost", "cfgms-internal", "controller-standalone"}, dnsNames)
	assert.Equal(t, []string{"127.0.0.1", "0.0.0.0"}, ipAddresses)
}

func TestTransportCertSANs_ExternalHostnameAsIP(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "192.0.2.10")

	dnsNames, ipAddresses := TransportCertSANs(nil)
	assert.NotContains(t, dnsNames, "192.0.2.10", "IP-literal hostname must not be classified as DNS SAN")
	assert.Contains(t, ipAddresses, "192.0.2.10")
}

func TestTransportCertSANs_InternalAndServerMerge(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")

	cfg := &config.Config{
		Certificate: &config.CertificateConfig{
			Server: &config.ServerCertificateConfig{
				DNSNames:    []string{"server-name"},
				IPAddresses: []string{"10.0.0.1"},
			},
			Internal: &config.InternalCertConfig{
				DNSNames:    []string{"internal-name"},
				IPAddresses: []string{"10.0.0.2"},
			},
		},
	}

	dnsNames, ipAddresses := TransportCertSANs(cfg)
	assert.Contains(t, dnsNames, "server-name")
	assert.Contains(t, dnsNames, "internal-name")
	assert.Contains(t, ipAddresses, "10.0.0.1")
	assert.Contains(t, ipAddresses, "10.0.0.2")
}

func TestTransportCertSANs_ConfigExternalAddressHostname(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")

	cfg := &config.Config{
		Transport: &config.TransportConfig{
			ExternalAddress: "controller.example.com",
		},
	}

	dnsNames, ipAddresses := TransportCertSANs(cfg)
	assert.Contains(t, dnsNames, "controller.example.com", "config external_address hostname must appear in DNS SANs")
	assert.NotContains(t, ipAddresses, "controller.example.com", "hostname must not appear in IP SANs")
}

func TestTransportCertSANs_ConfigExternalAddressIP(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")

	cfg := &config.Config{
		Transport: &config.TransportConfig{
			ExternalAddress: "203.0.113.42",
		},
	}

	dnsNames, ipAddresses := TransportCertSANs(cfg)
	assert.Contains(t, ipAddresses, "203.0.113.42", "config external_address IP must appear in IP SANs")
	assert.NotContains(t, dnsNames, "203.0.113.42", "IP-literal must not appear in DNS SANs")
}

func TestTransportCertSANs_EnvVarAndConfigBothAdded(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env-controller.example.com")

	cfg := &config.Config{
		Transport: &config.TransportConfig{
			ExternalAddress: "cfg-controller.example.com",
		},
	}

	dnsNames, _ := TransportCertSANs(cfg)
	assert.Contains(t, dnsNames, "env-controller.example.com", "env var hostname must appear in DNS SANs")
	assert.Contains(t, dnsNames, "cfg-controller.example.com", "config external_address hostname must appear in DNS SANs")
}

// TestTransportCertSANs_ExternalIPv6Literal issues a certificate from the
// returned SANs and verifies it for the host a steward takes from the
// advertised address.
func TestTransportCertSANs_ExternalIPv6Literal(t *testing.T) {
	for _, external := range []string{"2001:db8::10", "[2001:db8::10]"} {
		for _, source := range []string{"config", "env"} {
			t.Run(source+" "+external, func(t *testing.T) {
				cfg := &config.Config{Transport: &config.TransportConfig{ListenAddr: "[::]:4433"}}
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
				if source == "env" {
					t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				} else {
					cfg.Transport.ExternalAddress = external
				}

				dnsNames, ipAddresses := TransportCertSANs(cfg)
				assert.Contains(t, ipAddresses, "2001:db8::10")
				assert.NotContains(t, dnsNames, external)

				manager, err := cert.NewManager(&cert.ManagerConfig{
					StoragePath: t.TempDir(),
					CAConfig:    &cert.CAConfig{Organization: "Test Org", Country: "US", ValidityDays: 365},
				})
				require.NoError(t, err)
				require.NoError(t, manager.EnsureInternalServerCertificate(&cert.ServerCertConfig{
					CommonName: "cfgms-internal", DNSNames: dnsNames, IPAddresses: ipAddresses, ValidityDays: 365,
				}))
				issued, err := manager.GetCurrentCertForPurpose(cert.PurposeTransport)
				require.NoError(t, err)
				parsed, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
				require.NoError(t, err)

				advertised, err := cfg.Transport.ResolveAdvertisedAddress()
				require.NoError(t, err)
				host, _, err := net.SplitHostPort(advertised)
				require.NoError(t, err)
				assert.NoError(t, parsed.VerifyHostname(host))
			})
		}
	}
}

func TestTransportCertSANs_NoDuplicatesWhenEnvAndConfigMatch(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "shared-controller.example.com")

	cfg := &config.Config{
		Transport: &config.TransportConfig{
			ExternalAddress: "shared-controller.example.com",
		},
	}

	dnsNames, _ := TransportCertSANs(cfg)
	count := 0
	for _, n := range dnsNames {
		if n == "shared-controller.example.com" {
			count++
		}
	}
	assert.Equal(t, 1, count, "same value from env and config must be de-duped to a single SAN entry")
}

func TestTransportCertSANs_DedupesAndPreservesOrder(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "localhost")

	cfg := &config.Config{
		Certificate: &config.CertificateConfig{
			Server: &config.ServerCertificateConfig{
				DNSNames: []string{"localhost", "fleet-controller"},
			},
		},
	}

	dnsNames, _ := TransportCertSANs(cfg)

	count := 0
	for _, n := range dnsNames {
		if n == "localhost" {
			count++
		}
	}
	assert.Equal(t, 1, count, "localhost must appear once even when present in defaults, config, and env")
	assert.Equal(t, "localhost", dnsNames[0], "first-seen order is preserved across merge")
}

// A null certificate.server section gives the transport certificate the same names as a
// missing one does.
func TestTransportCertSANs_NullServerSectionUsesDefaultNames(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
	missing := config.DefaultConfig()
	null := config.DefaultConfig()
	null.Certificate.Server = nil

	wantDNS, wantIPs := TransportCertSANs(missing)
	dnsNames, ipAddresses := TransportCertSANs(null)

	assert.Contains(t, dnsNames, "cfgms-controller")
	assert.Equal(t, wantDNS, dnsNames)
	assert.Equal(t, wantIPs, ipAddresses)
}
