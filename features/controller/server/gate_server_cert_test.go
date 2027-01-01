// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"crypto/tls"
	"os"
	"sync"

	"github.com/cfgis/cfgms/pkg/cert"
)

// sharedGateServerCert is the localhost server certificate of the gRPC servers
// that test the steward call gate, issued once per test binary by the CA that
// PreInitControllerForTest installs. Each test still loads its own certificate
// manager and issues its own client certificates.
var sharedGateServerCert = sync.OnceValues(func() (tls.Certificate, error) {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return tls.Certificate{}, err
	}
	dir, err := os.MkdirTemp(base, "gate-server-")
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := copyTemplateTree(preinitTemplate.root, dir); err != nil {
		return tls.Certificate{}, err
	}
	mgr, err := cert.NewManager(&cert.ManagerConfig{StoragePath: dir, LoadExistingCA: true})
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() { _ = mgr.Close() }()
	issued, err := mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"},
		Organization: "Test", ValidityDays: 30,
	})
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
})
