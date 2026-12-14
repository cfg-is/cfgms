// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package trust

import (
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// launcherMessageDomain is the fixed domain tag that starts every launcher message
// (ADR-013 Amendment 1, point 2). A steward-binary message starts with a hex content
// hash and an installer message with cfgms-installer-v2, so no launcher message equals
// a message of either other kind: a signature for one artifact kind never verifies as
// another. The steward binary's own message is unchanged, so stewards already in the
// field keep verifying steward upgrades.
const launcherMessageDomain = "cfgms-launcher-v1"

// LauncherMessage returns the canonical Ed25519 message for a launcher publisher
// signature: cfgms-launcher-v1|contentHash|version|platform|arch.
//
// The fields follow the steward binary's rules: the content hash is the hex SHA-256 of
// the bytes, the version gains a leading "v" when absent and is otherwise kept as is,
// and a field that is empty or contains the separator returns
// ErrInvalidSignatureMessage rather than being escaped. The publish signer, the
// controller's verify-on-publish and the steward's verify-before-placement all derive
// the message from this helper.
func LauncherMessage(contentHash, version, platform, arch string) (string, error) {
	return domainMessage(launcherMessageDomain, contentHash, version, platform, arch)
}

// VerifyLauncherSignature verifies a launcher publisher signature over the canonical
// (contentHash, version, platform, arch) launcher message. As for the steward binary,
// the caller passes coordinates it derived itself: the digest it computed over the
// bytes and the version, platform and arch it asked for, never values echoed back by
// the serving controller.
func VerifyLauncherSignature(contentHash, version, platform, arch string, sig bundle.BundleSignature, store TrustStore) error {
	message, err := LauncherMessage(contentHash, version, platform, arch)
	if err != nil {
		return err
	}
	return verifySignatureOverContentHash(message, sig, store)
}
