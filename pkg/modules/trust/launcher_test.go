// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package trust_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
)

func signLauncher(t *testing.T, priv ed25519.PrivateKey, hash, version, platform, arch string) bundle.BundleSignature {
	t.Helper()
	msg, err := trust.LauncherMessage(hash, version, platform, arch)
	require.NoError(t, err)
	return bundle.BundleSignature{Publisher: "cfgms", Algorithm: "ed25519", Signature: ed25519.Sign(priv, []byte(msg))}
}

// TestVerifyLauncherSignature_KindsAreNotInterchangeable proves the domain separation
// of ADR-013 Amendment 1 point 2: a launcher signature verifies only as a launcher, and
// a steward-binary or installer signature over the same coordinates never verifies as a
// launcher.
func TestVerifyLauncherSignature_KindsAreNotInterchangeable(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	store := stewardBinaryStore(t, pub)

	t.Run("launcher signature verifies as a launcher", func(t *testing.T) {
		sig := signLauncher(t, priv, testContentHash, "v1.0.0", "linux", "amd64")
		require.NoError(t, trust.VerifyLauncherSignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store))
	})

	t.Run("steward-binary signature is refused as a launcher", func(t *testing.T) {
		sig := signStewardBinary(t, priv, testContentHash, "v1.0.0", "linux", "amd64")
		err := trust.VerifyLauncherSignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store)
		assert.ErrorIs(t, err, trust.ErrInvalidSignature)
	})

	t.Run("launcher signature is refused as a steward binary", func(t *testing.T) {
		sig := signLauncher(t, priv, testContentHash, "v1.0.0", "linux", "amd64")
		err := trust.VerifyStewardBinarySignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store)
		assert.ErrorIs(t, err, trust.ErrInvalidSignature)
	})

	t.Run("installer signature is refused as a launcher", func(t *testing.T) {
		sig := signInstaller(t, priv, testContentHash, "v1.0.0", "linux", "amd64")
		err := trust.VerifyLauncherSignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store)
		assert.ErrorIs(t, err, trust.ErrInvalidSignature)
	})

	t.Run("launcher signature is refused as an installer", func(t *testing.T) {
		sig := signLauncher(t, priv, testContentHash, "v1.0.0", "linux", "amd64")
		err := trust.VerifyInstallerSignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store)
		assert.ErrorIs(t, err, trust.ErrInvalidSignature)
	})

	t.Run("signature by an untrusted key is refused", func(t *testing.T) {
		_, otherPriv, keyErr := ed25519.GenerateKey(nil)
		require.NoError(t, keyErr)
		sig := signLauncher(t, otherPriv, testContentHash, "v1.0.0", "linux", "amd64")
		err := trust.VerifyLauncherSignature(testContentHash, "v1.0.0", "linux", "amd64", sig, store)
		assert.ErrorIs(t, err, trust.ErrInvalidSignature)
	})
}

// TestVerifyLauncherSignature_CoordinatesAreBound proves a launcher signature covers
// exactly the version, platform and arch it was made for, and the bytes it hashed.
func TestVerifyLauncherSignature_CoordinatesAreBound(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	store := stewardBinaryStore(t, pub)
	sig := signLauncher(t, priv, testContentHash, "v1.2.3", "windows", "amd64")

	for _, c := range []struct{ name, hash, version, platform, arch string }{
		{"other version", testContentHash, "v1.2.4", "windows", "amd64"},
		{"pre-release of the same version", testContentHash, "v1.2.3-rc1", "windows", "amd64"},
		{"other platform", testContentHash, "v1.2.3", "linux", "amd64"},
		{"other arch", testContentHash, "v1.2.3", "windows", "arm64"},
		{"other content", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "v1.2.3", "windows", "amd64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := trust.VerifyLauncherSignature(c.hash, c.version, c.platform, c.arch, sig, store)
			assert.ErrorIs(t, err, trust.ErrInvalidSignature)
		})
	}
}

func TestLauncherMessage_Format(t *testing.T) {
	msg, err := trust.LauncherMessage(testContentHash, "1.2.3", "darwin", "arm64")
	require.NoError(t, err)
	assert.Equal(t, "cfgms-launcher-v1|"+testContentHash+"|v1.2.3|darwin|arm64", msg)

	sb, err := trust.StewardBinaryMessage(testContentHash, "v1.2.3", "darwin", "arm64")
	require.NoError(t, err)
	inst, err := trust.InstallerMessage(testContentHash, "v1.2.3", "darwin", "arm64")
	require.NoError(t, err)
	assert.NotEqual(t, sb, msg)
	assert.NotEqual(t, inst, msg)
}

func TestLauncherMessage_InvalidFields(t *testing.T) {
	for _, c := range []struct{ name, hash, version, platform, arch string }{
		{"empty hash", "", "v1.0.0", "linux", "amd64"},
		{"empty version", testContentHash, "", "linux", "amd64"},
		{"empty platform", testContentHash, "v1.0.0", "", "amd64"},
		{"empty arch", testContentHash, "v1.0.0", "linux", ""},
		{"separator in hash", "a|b", "v1.0.0", "linux", "amd64"},
		{"separator in version", testContentHash, "v1|2", "linux", "amd64"},
		{"separator in platform", testContentHash, "v1.0.0", "li|nux", "amd64"},
		{"separator in arch", testContentHash, "v1.0.0", "linux", "am|d64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := trust.LauncherMessage(c.hash, c.version, c.platform, c.arch)
			assert.ErrorIs(t, err, trust.ErrInvalidSignatureMessage)
		})
	}
}
