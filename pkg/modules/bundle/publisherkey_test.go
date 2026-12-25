// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestLoadPublisherKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.StdEncoding.EncodeToString(priv.Seed())

	t.Setenv(PublisherSeedEnv, "")
	got, err := LoadPublisherKey(true, strings.NewReader(seed+"\n"))
	if err != nil || !bytes.Equal(got.Public().(ed25519.PublicKey), pub) {
		t.Errorf("seed from stdin: %v", err)
	}
	t.Setenv(PublisherSeedEnv, seed)
	got, err = LoadPublisherKey(false, strings.NewReader(""))
	if err != nil || !bytes.Equal(got.Public().(ed25519.PublicKey), pub) {
		t.Errorf("seed from the environment: %v", err)
	}
	if len(PublisherFingerprint(pub)) != 64 {
		t.Errorf("fingerprint = %q", PublisherFingerprint(pub))
	}

	for name, tt := range map[string]struct {
		in   string
		want error
	}{
		// The environment holds a good seed: it must not be used instead of stdin.
		"empty stdin": {"", ErrSeedAbsent},
		"not base64":  {"!!!", ErrSeedMalformed},
		"too short":   {base64.StdEncoding.EncodeToString(make([]byte, 16)), ErrSeedMalformed},
		"too long":    {strings.Repeat("A", maxSeedInputBytes+1), ErrSeedMalformed},
		"development": {base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize)), ErrSeedDevKey},
	} {
		if _, err := LoadPublisherKey(true, strings.NewReader(tt.in)); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
}
