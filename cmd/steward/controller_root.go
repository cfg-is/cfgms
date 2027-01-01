// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/registration/identity"
)

// An enrolled steward is pinned to one controller root (ADR-013 §3). This file
// holds the one rule that compares the CA of a controller response with it:
//
//   - a re-admission or renewal carries the stored CA, or leaves it out
//     (acceptReadmission);
//   - a registration names a pinned root (acceptRegistration): one of the baked
//     root list for a compile-baked steward whose build has a list, and the
//     recorded root for every other steward.
//
// A person moves the steward to another root by enrolling it anew: prepare-image
// removes the records this file reads.

// rootRecord is what the identity file or the clone marker says about the pinned root.
type rootRecord struct {
	TrustMode        string `json:"trust_mode"`
	CACertPEM        string `json:"ca_cert_pem"`
	CAPinFingerprint string `json:"ca_pin_fingerprint"`
}

// fingerprint returns the recorded root. The pin wins over the stored CA, and
// consistent is false when the stored CA is not one valid certificate or differs
// from the pin.
func (r rootRecord) fingerprint() (fp string, consistent bool) {
	pin := strings.ToLower(r.CAPinFingerprint)
	if r.CACertPEM == "" {
		return pin, true
	}
	stored, err := computeCAPEMFingerprint(r.CACertPEM)
	switch {
	case err != nil:
		return pin, false
	case pin == "":
		return stored, true
	default:
		return pin, pin == stored
	}
}

// controllerRoot is the pinned root of an enrolled steward.
type controllerRoot struct {
	mode        TrustSource // recorded at enrollment; 0 when none was recorded
	caPEM       string      // stored CA as stored; "" when none is
	fingerprint string      // lowercase hex; "" when no root is recorded
	consistent  bool        // see rootRecord.fingerprint
	// rekeyed is set when the root comes from the clone marker: this device
	// registers as a new one and has no stored identity to keep.
	rekeyed bool
	// source and installCAPEM are the configured trust source. They only matter
	// when no root is recorded.
	source       TrustSource
	installCAPEM string
}

func newControllerRoot(rec rootRecord, source TrustSource, installCAPEM string) *controllerRoot {
	fp, consistent := rec.fingerprint()
	return &controllerRoot{
		mode: trustSourceFromMode(rec.TrustMode), caPEM: rec.CACertPEM, fingerprint: fp, consistent: consistent,
		source: source, installCAPEM: installCAPEM,
	}
}

// controllerRootOf returns the pinned root of a loaded identity.
func controllerRootOf(id *StewardIdentity, source TrustSource, installCAPEM string) *controllerRoot {
	return newControllerRoot(rootRecord{TrustMode: id.TrustMode, CACertPEM: id.CACertPEM, CAPinFingerprint: id.CAPinFingerprint}, source, installCAPEM)
}

// loadControllerRoot returns the pinned root the identity file in dir records,
// else the one the clone marker records. It returns nil when dir holds neither:
// the steward enrolls for the first time and has no root to compare with.
func loadControllerRoot(dir string, source TrustSource, installCAPEM string) (*controllerRoot, error) {
	rec, found, readErr := readRootRecord(dir)
	stored := newControllerRoot(rec, source, installCAPEM)
	if stored.fingerprint != "" || !stored.consistent {
		return stored, nil
	}
	marker, markerErr := loadCloneMarker(dir)
	switch {
	case markerErr != nil:
		return nil, fmt.Errorf("read the controller root pin: %w", markerErr)
	case marker != nil:
		root := newControllerRoot(rootRecord{TrustMode: marker.TrustMode, CAPinFingerprint: marker.PinnedRoot}, source, installCAPEM)
		root.rekeyed = true
		return root, nil
	case readErr != nil:
		return nil, fmt.Errorf("read the controller root pin: %w", readErr)
	case found:
		return stored, nil
	}
	return nil, nil
}

// readRootRecord reads the root fields of the identity file in dir. Other fields
// need not be valid. found is false when there is no identity file.
func readRootRecord(dir string) (rec rootRecord, found bool, err error) {
	// #nosec G304 -- fixed file name under the steward's private identity directory.
	data, err := atomicfile.ReadFile(filepath.Join(dir, identityFileName))
	if errors.Is(err, os.ErrNotExist) {
		return rootRecord{}, false, nil
	}
	if err != nil {
		return rootRecord{}, true, err
	}
	var wrongType *json.UnmarshalTypeError
	if err := json.Unmarshal(data, &rec); err != nil && !errors.As(err, &wrongType) {
		return rootRecord{}, true, err
	}
	return rec, true, nil
}

// withPinnedRoot returns m carrying the root that the identity in dir records, so
// it outlives the removal of that identity. A root m already carries stays. An
// identity that cannot be read leaves m without one.
func withPinnedRoot(dir string, m cloneMarker) cloneMarker {
	if m.PinnedRoot != "" {
		return m
	}
	rec, _, _ := readRootRecord(dir)
	if !isFingerprint(rec.CAPinFingerprint) {
		rec.CAPinFingerprint = "" // a damaged pin: the stored CA is the root that is left
	}
	m.PinnedRoot, _ = rec.fingerprint()
	m.TrustMode = rec.TrustMode
	if m.PinnedRoot != "" {
		return m
	}
	marker := filepath.Join(dir, cloneMarkerFileName)
	if root := tolerantStewardID(marker, "pinned_root"); isFingerprint(root) {
		m.PinnedRoot, m.TrustMode = root, tolerantStewardID(marker, "trust_mode")
	}
	return m
}

func isFingerprint(s string) bool {
	_, err := parseBakedRootFingerprints(strings.ToLower(s))
	return err == nil && len(s) == bakedRootHexSize
}

// acceptReadmission checks the CA a re-admission or renewal response names and
// returns the CA the steward keeps: the stored one, unchanged.
func (r *controllerRoot) acceptReadmission(responseCA string) (string, error) {
	switch {
	case r.rekeyed:
		return responseCA, r.acceptRegistration(responseCA)
	case !r.consistent:
		return "", refusedRoot("the stored CA is not one valid certificate that matches its pin")
	case responseCA == "":
		return r.caPEM, nil
	case r.fingerprint == "":
		return responseCA, r.acceptRegistration(responseCA)
	}
	if err := requireRoot(responseCA, []string{r.fingerprint}); err != nil {
		return "", err
	}
	return firstNonEmpty(r.caPEM, responseCA), nil
}

// acceptRegistration checks the CA a registration response names.
func (r *controllerRoot) acceptRegistration(responseCA string) error {
	if !r.consistent {
		return refusedRoot("the stored CA is not one valid certificate that matches its pin")
	}
	roots, err := r.pinnedRoots()
	if err != nil {
		return refusedRoot(err.Error())
	}
	if responseCA == "" {
		return refusedRoot("the response names no CA")
	}
	if roots == nil {
		return nil
	}
	return requireRoot(responseCA, roots)
}

// readmittedCA compares the CA a refresh response names with the pinned root of id,
// or of the state in certStoreDir when id is nil, and returns the CA to keep. The
// client certificate of the response, issued for clientKeyPEM, must chain to it.
// accepted is false when there is no pinned root yet: the CA of the response then
// goes through the checks of a first registration.
func readmittedCA(certStoreDir string, id *StewardIdentity, trustSrc TrustSource, installCAPEM string, resp *registration.RefreshCompleteResponse, clientKeyPEM string) (keptCA string, accepted bool, err error) {
	var root *controllerRoot
	if id != nil {
		root = controllerRootOf(id, trustSrc, installCAPEM)
	} else if root, err = loadControllerRoot(certStoreDir, trustSrc, installCAPEM); err != nil {
		return "", false, err
	}
	if root == nil {
		return resp.CACert, false, nil
	}
	if keptCA, err = root.acceptReadmission(resp.CACert); err != nil {
		return "", false, err
	}
	caPEM := firstNonEmpty(keptCA, installCAPEM)
	if caPEM == "" && resp.ClientCert != "" && root.unrecorded() {
		return "", true, nil
	}
	if err := registration.VerifyClientCertRoot(resp.ClientCert, clientKeyPEM, resp.IssuerChain, caPEM); err != nil {
		return "", false, err
	}
	return keptCA, true, nil
}

// hasIdentityOf reports whether dir holds an identity of the device key in ks.
func hasIdentityOf(dir string, ks identity.KeyStore) bool {
	id, err := loadIdentity(dir)
	return err == nil && id != nil && ks != nil && id.DeviceID == ks.DeviceID()
}

// acceptEnrolledRoot compares the CA of reg with the root certStoreDir records and
// marks reg accepted. A CA that a caller accepted before is not compared again. It
// leaves reg as it is at a first enrollment.
func acceptEnrolledRoot(reg *approvedRegistration, certStoreDir string, trustSrc TrustSource, installCAPEM string) error {
	if reg.rootAccepted {
		return nil
	}
	root, err := loadControllerRoot(certStoreDir, trustSrc, installCAPEM)
	if err != nil || root == nil {
		return err
	}
	if err := root.acceptRegistration(reg.CACert); err != nil {
		return err
	}
	reg.rootAccepted = true
	if canonicalPEM, _, err := service.CanonicalCAPEM(reg.CACert); err == nil {
		reg.CACert = canonicalPEM
	}
	return nil
}

// recordAcceptedRoot sets the pin of id to the accepted root caPEM, so an identity
// never holds a pin and a CA that differ. An empty caPEM keeps the pin.
func recordAcceptedRoot(caPEM string, id *StewardIdentity, trustSrc TrustSource) error {
	if caPEM == "" {
		return nil
	}
	if trustSrc == trustSourceTOFU {
		if err := pinTOFUCA(platformCACertPath(), caPEM, id); err != nil {
			return fmt.Errorf("TOFU CA pin failed: %w", err)
		}
		id.CACertPEM = caPEM
		return nil
	}
	fp, err := computeCAPEMFingerprint(caPEM)
	if err != nil {
		return fmt.Errorf("record the controller root: %w", err)
	}
	if trustSrc == trustSourceCompileBaked {
		// Such an identity records no pin of its own. One that an earlier mode
		// recorded stays only while it names the accepted root.
		if id.CAPinFingerprint != fp {
			id.CAPinFingerprint = ""
		}
		return nil
	}
	id.CAPinFingerprint = fp
	return nil
}

// unrecorded reports whether there is nothing to compare a response with: an identity
// without a CA and a pin, in a build without a baked list.
func (r *controllerRoot) unrecorded() bool {
	roots, err := r.pinnedRoots()
	return roots == nil && err == nil
}

// pinnedRoots returns the fingerprints a registration may name; nil means that
// there is nothing to compare with. A malformed baked list is an error.
func (r *controllerRoot) pinnedRoots() ([]string, error) {
	baked, err := bakedRootFingerprints()
	hasList := !errors.Is(err, errNoBakedRoot)
	switch {
	case r.mode == trustSourceCompileBaked && hasList:
		return baked, err
	case r.fingerprint != "":
		return []string{r.fingerprint}, nil
	case r.source == trustSourceInstallPinned && r.installCAPEM != "":
		fp, fpErr := computeCAPEMFingerprint(r.installCAPEM)
		return []string{fp}, fpErr
	case hasList:
		return baked, err
	case r.installCAPEM != "":
		fp, fpErr := computeCAPEMFingerprint(r.installCAPEM)
		return []string{fp}, fpErr
	}
	return nil, nil
}

// requireRoot fails unless responseCA is one certificate with a fingerprint in roots.
func requireRoot(responseCA string, roots []string) error {
	fp, err := computeCAPEMFingerprint(responseCA)
	if err != nil {
		return refusedRoot(fmt.Sprintf("the CA of the response is not one valid certificate: %v", err))
	}
	if !slices.Contains(roots, fp) {
		return refusedRoot(fmt.Sprintf("the response names root %s, pinned is %s", fp, strings.Join(roots, " or ")))
	}
	return nil
}

func refusedRoot(why string) error {
	return fmt.Errorf("%w: %s", registration.ErrControllerRootRefused, why)
}
