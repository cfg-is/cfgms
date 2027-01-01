// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package bundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// PublisherSeedEnv supplies the publisher's Ed25519 seed (standard base64 of the
	// 32 raw bytes) when it does not come from stdin.
	PublisherSeedEnv = "CFGMS_PUBLISHER_SEED"

	// devPublisherPublicKey is the public half of the well-known all-zero development
	// seed. It is not a secret, so a bundle signed with it proves nothing.
	devPublisherPublicKey = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="

	// maxSeedInputBytes bounds what is read from stdin; a seed is 44 base64 characters.
	maxSeedInputBytes = 1024
)

// Errors of LoadPublisherKey.
var (
	ErrSeedAbsent    = errors.New("publisher seed is absent: pipe it on stdin with --seed-stdin or set " + PublisherSeedEnv)
	ErrSeedMalformed = errors.New("publisher seed is malformed: it must be standard base64 of exactly 32 bytes")
	ErrSeedDevKey    = errors.New("publisher seed is the well-known development seed; generate a real one with 'cfg module keygen'")
)

// LoadPublisherKey reads the seed from in or the environment and returns the
// signing key, refusing an absent, malformed or development seed. The seed is
// never part of an error.
func LoadPublisherKey(fromStdin bool, in io.Reader) (ed25519.PrivateKey, error) {
	encoded := os.Getenv(PublisherSeedEnv)
	if fromStdin {
		data, err := io.ReadAll(io.LimitReader(in, maxSeedInputBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read seed from stdin: %w", err)
		}
		if len(data) > maxSeedInputBytes {
			return nil, ErrSeedMalformed
		}
		encoded = string(data)
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, ErrSeedAbsent
	}
	seed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrSeedMalformed
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) == devPublisherPublicKey {
		return nil, ErrSeedDevKey
	}
	return priv, nil
}

// PublisherFingerprint is the lowercase hex SHA-256 of the raw public key.
func PublisherFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}
