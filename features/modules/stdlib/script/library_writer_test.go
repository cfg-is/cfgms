// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const publishTenant = "tenant-a"

func newPublishRepo(t *testing.T) (*TenantScriptRepository, cfgconfig.ConfigStore) {
	t.Helper()
	store := pkgtesting.SetupTestStorage(t).GetConfigStore()
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	return tenantRepo, store
}

func publishInput(id, version, content string) PublishInput {
	return PublishInput{
		Metadata: PublishMetadata{
			ID:       id,
			Name:     "Script " + id,
			Version:  version,
			Platform: []string{"linux"},
			Shell:    ShellBash,
			Tags:     []string{"ops"},
		},
		Content: content,
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// rawEntry reads a config entry directly; nil when absent.
func rawEntry(t *testing.T, store cfgconfig.ConfigStore, tenant, id, scope string) *cfgconfig.ConfigEntry {
	t.Helper()
	entry, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: tenant, Namespace: "scripts", Name: id, Scope: scope,
	})
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil
	}
	require.NoError(t, err)
	return entry
}

func assertLibraryEmpty(t *testing.T, store cfgconfig.ConfigStore, tenant string) {
	t.Helper()
	entries, err := store.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: tenant, Namespace: "scripts"})
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be stored")
}

// noAudit is the explicit BeforeStore of tests that record nothing.
func noAudit(*VersionedScript) error { return nil }

func mustPublish(t *testing.T, tenantRepo *TenantScriptRepository, in PublishInput) PublishResult {
	t.Helper()
	res, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	require.NoError(t, err)
	return res
}

func TestPublish_AddsLowerVersionAfterHigher(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	newer := "#!/bin/bash\necho newer\n"
	older := "#!/bin/bash\necho older\n"

	res := mustPublish(t, tenantRepo, publishInput("hello", "1.1.0", newer))
	assert.True(t, res.Created)
	res = mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", older))
	assert.True(t, res.Created)
	assert.Equal(t, sha256Hex(older), res.Script.Hash)

	got, err := tenantRepo.GetForTenant(publishTenant, "hello", "1.1.0")
	require.NoError(t, err)
	assert.Equal(t, newer, got.Content)
	assert.Equal(t, sha256Hex(newer), got.Hash)

	got, err = tenantRepo.GetForTenant(publishTenant, "hello", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, older, got.Content)
	assert.Equal(t, sha256Hex(older), got.Hash)

	latest, err := tenantRepo.GetForTenant(publishTenant, "hello", "")
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", latest.Metadata.Version.String())
	assert.Equal(t, newer, latest.Content)
}

func TestPublish_IdenticalRepublishIsIdempotent(t *testing.T) {
	withDefault := publishInput("params", "2.0.0", "#!/bin/bash\necho $1\n")
	withDefault.Metadata.Parameters = []ScriptParameter{{Name: "count", Type: "int", Default: 5}}
	withDefault.Metadata.Timeout = "90s"

	jsonBytes, err := json.Marshal(withDefault)
	require.NoError(t, err)
	var fromJSON PublishInput
	require.NoError(t, json.Unmarshal(jsonBytes, &fromJSON))
	require.IsType(t, float64(0), fromJSON.Metadata.Parameters[0].Default, "the JSON path must yield a float64 default")

	cases := []struct {
		name          string
		first, second PublishInput
	}{
		{"plain", publishInput("hello", "1.0.0", "#!/bin/bash\necho hi\n"), publishInput("hello", "1.0.0", "#!/bin/bash\necho hi\n")},
		{"json numeric default", withDefault, fromJSON},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			first := mustPublish(t, tenantRepo, tc.first)
			require.True(t, first.Created)

			id, version := tc.first.Metadata.ID, tc.first.Metadata.Version
			versionBefore := rawEntry(t, store, publishTenant, id, version)
			latestBefore := rawEntry(t, store, publishTenant, id, "latest")
			require.NotNil(t, versionBefore)
			require.NotNil(t, latestBefore)

			calls := 0
			res, err := tenantRepo.Publish(context.Background(), publishTenant, tc.second, PublishOptions{
				BeforeStore: func(*VersionedScript) error { calls++; return nil },
			})
			require.NoError(t, err)
			assert.False(t, res.Created)
			assert.Zero(t, calls, "BeforeStore must not run for an identical re-publish")
			require.NotNil(t, res.Script)
			assert.Equal(t, first.Script.Metadata.CreatedAt.UTC(), res.Script.Metadata.CreatedAt.UTC(), "the stored record is returned")

			versionAfter := rawEntry(t, store, publishTenant, id, version)
			latestAfter := rawEntry(t, store, publishTenant, id, "latest")
			assert.Equal(t, versionBefore.Version, versionAfter.Version)
			assert.Equal(t, versionBefore.Data, versionAfter.Data)
			assert.Equal(t, latestBefore.Version, latestAfter.Version)
			assert.Equal(t, latestBefore.Data, latestAfter.Data)
		})
	}
}

func TestPublish_DifferentContentRefused(t *testing.T) {
	key := generateRSAKey(t)
	content := "#!/bin/bash\necho original\n"

	signed := publishInput("hello", "1.0.0", content)
	signed.Signature = &PublishSignature{
		Algorithm: "rsa-sha256",
		Signature: signRSASHA256(t, key, []byte(content)),
		PublicKey: rsaPublicKeyPEM(key),
	}
	otherDescription := publishInput("hello", "1.0.0", content)
	otherDescription.Metadata.Description = "changed"
	otherTimeout := publishInput("hello", "1.0.0", content)
	otherTimeout.Metadata.Timeout = "2m"

	cases := []struct {
		name string
		in   PublishInput
	}{
		{"different content", publishInput("hello", "1.0.0", "#!/bin/bash\necho changed\n")},
		{"different description", otherDescription},
		{"different timeout", otherTimeout},
		{"adds a signature", signed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", content))
			before := rawEntry(t, store, publishTenant, "hello", "1.0.0")

			_, err := tenantRepo.Publish(context.Background(), publishTenant, tc.in, PublishOptions{BeforeStore: noAudit})
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrVersionExists), "got %v", err)

			after := rawEntry(t, store, publishTenant, "hello", "1.0.0")
			assert.Equal(t, before.Version, after.Version)
			assert.Equal(t, before.Data, after.Data)
			got, err := tenantRepo.GetForTenant(publishTenant, "hello", "1.0.0")
			require.NoError(t, err)
			assert.Equal(t, content, got.Content)
			assert.Nil(t, got.Signature)
		})
	}
}

func TestPublish_ConcurrentSameVersion(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	contents := []string{"#!/bin/bash\necho one\n", "#!/bin/bash\necho two\n"}
	results := make([]PublishResult, len(contents))
	errs := make([]error, len(contents))

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range contents {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = tenantRepo.Publish(context.Background(), publishTenant,
				publishInput("race", "1.0.0", contents[i]), PublishOptions{BeforeStore: noAudit})
		}(i)
	}
	close(start)
	wg.Wait()

	winner := -1
	for i := range contents {
		if errs[i] == nil {
			require.True(t, results[i].Created)
			require.Equal(t, -1, winner, "only one publisher may win")
			winner = i
			continue
		}
		assert.True(t, errors.Is(errs[i], ErrVersionExists), "loser must get ErrVersionExists, got %v", errs[i])
	}
	require.NotEqual(t, -1, winner, "one publisher must win")

	got, err := tenantRepo.GetForTenant(publishTenant, "race", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, contents[winner], got.Content)
}

func TestPublish_ValidationRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PublishInput)
	}{
		{"empty id", func(in *PublishInput) { in.Metadata.ID = "" }},
		{"id with slash", func(in *PublishInput) { in.Metadata.ID = "a/b" }},
		{"id leading dot", func(in *PublishInput) { in.Metadata.ID = ".hidden" }},
		{"id with dot dot", func(in *PublishInput) { in.Metadata.ID = "a..b" }},
		{"id trailing dot", func(in *PublishInput) { in.Metadata.ID = "hello." }},
		{"id with dot", func(in *PublishInput) { in.Metadata.ID = "a.b" }},
		{"id with at sign", func(in *PublishInput) { in.Metadata.ID = "a@1.0.0" }},
		{"id leading dash", func(in *PublishInput) { in.Metadata.ID = "-a" }},
		{"id too long", func(in *PublishInput) { in.Metadata.ID = strings.Repeat("a", 65) }},
		{"id with space", func(in *PublishInput) { in.Metadata.ID = "a b" }},
		{"empty version", func(in *PublishInput) { in.Metadata.Version = "" }},
		{"version v prefix", func(in *PublishInput) { in.Metadata.Version = "v1.0.0" }},
		{"version leading zero", func(in *PublishInput) { in.Metadata.Version = "01.0.0" }},
		{"version two parts", func(in *PublishInput) { in.Metadata.Version = "1.0" }},
		{"version build metadata", func(in *PublishInput) { in.Metadata.Version = "1.0.0+build.1" }},
		{"version too long", func(in *PublishInput) { in.Metadata.Version = "1.0.0-" + strings.Repeat("a", 64) }},
		{"empty shell", func(in *PublishInput) { in.Metadata.Shell = "" }},
		{"unknown shell", func(in *PublishInput) { in.Metadata.Shell = "fish" }},
		{"timeout unparsable", func(in *PublishInput) { in.Metadata.Timeout = "soon" }},
		{"timeout zero", func(in *PublishInput) { in.Metadata.Timeout = "0s" }},
		{"timeout negative", func(in *PublishInput) { in.Metadata.Timeout = "-1s" }},
		{"timeout over 24h", func(in *PublishInput) { in.Metadata.Timeout = "24h0m1s" }},
		{"too many parameters", func(in *PublishInput) {
			for i := 0; i < 65; i++ {
				in.Metadata.Parameters = append(in.Metadata.Parameters, ScriptParameter{Name: fmt.Sprintf("p%d", i), Type: "string"})
			}
		}},
		{"parameter name too long", func(in *PublishInput) {
			in.Metadata.Parameters = []ScriptParameter{{Name: strings.Repeat("n", 257), Type: "string"}}
		}},
		{"parameter without type", func(in *PublishInput) {
			in.Metadata.Parameters = []ScriptParameter{{Name: "x"}}
		}},
		{"empty content", func(in *PublishInput) { in.Content = "" }},
		{"content over 1 MiB", func(in *PublishInput) { in.Content = strings.Repeat("a", (1<<20)+1) }},
		{"empty name", func(in *PublishInput) { in.Metadata.Name = "" }},
		{"no platform", func(in *PublishInput) { in.Metadata.Platform = nil }},
		{"unknown platform", func(in *PublishInput) { in.Metadata.Platform = []string{"plan9"} }},
		{"misspelled preapproval header", func(in *PublishInput) {
			in.Content = "#!/bin/bash\n# cfgms-preaproved: automation\necho hi\n"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", "#!/bin/bash\necho hi\n")
			tc.mutate(&in)
			called := false
			_, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
				BeforeStore: func(*VersionedScript) error { called = true; return nil },
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidScript), "got %v", err)
			assert.LessOrEqual(t, len(err.Error()), 300, "reason must stay bounded")
			assert.False(t, called)
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
}

func TestPublish_ValidationBoundariesAccepted(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)

	maxContent := publishInput("big", "1.0.0", strings.Repeat("a", 1<<20))
	maxContent.Metadata.Timeout = "24h"
	res := mustPublish(t, tenantRepo, maxContent)
	assert.True(t, res.Created)
	assert.Equal(t, 24*time.Hour, res.Script.Metadata.Timeout)

	edge := publishInput("A_b-"+strings.Repeat("9", 60), "1.0.0-rc.1", "#!/bin/bash\necho hi\n")
	for i := 0; i < 64; i++ {
		edge.Metadata.Parameters = append(edge.Metadata.Parameters, ScriptParameter{Name: fmt.Sprintf("p%d", i), Type: "string"})
	}
	edge.Metadata.Parameters[0].Name = strings.Repeat("n", 256)
	res = mustPublish(t, tenantRepo, edge)
	assert.True(t, res.Created)
	assert.Equal(t, 15*time.Minute, res.Script.Metadata.Timeout, "an empty timeout reads back as the system default")
}

func TestPublish_ErrorDoesNotEchoContent(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	in := publishInput("hello", "1.0.0", "#!/bin/bash\n# cfgms-secretmarker: automation\n")
	_, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	require.True(t, errors.Is(err, ErrInvalidScript))
	assert.NotContains(t, err.Error(), "secretmarker")
}

func TestPublish_EmptyTenant(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	_, err := tenantRepo.Publish(context.Background(), "", publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{BeforeStore: noAudit})
	assert.ErrorIs(t, err, ErrTenantRequired)
}

func TestPublish_ValidSignaturesAccepted(t *testing.T) {
	rsaKey := generateRSAKey(t)
	ecKey := generateECDSAKey(t, elliptic.P256())
	ec384 := generateECDSAKey(t, elliptic.P384())
	content := "#!/bin/bash\necho signed\n"

	// None of these keys is trusted anywhere: trust is not checked on publish.
	cases := []struct {
		id  string
		sig PublishSignature
	}{
		{"rsa256", PublishSignature{"rsa-sha256", signRSASHA256(t, rsaKey, []byte(content)), rsaPublicKeyPEM(rsaKey)}},
		{"rsa512", PublishSignature{"rsa-sha512", signRSASHA512(t, rsaKey, []byte(content)), rsaPublicKeyPEM(rsaKey)}},
		{"ecdsa256", PublishSignature{"ecdsa-sha256", signECDSASHA256(t, ecKey, []byte(content)), ecdsaPublicKeyPEM(ecKey)}},
		{"ecdsa384", PublishSignature{"ecdsa-sha384", signECDSASHA384(t, ec384, []byte(content)), ecdsaPublicKeyPEM(ec384)}},
	}
	tenantRepo, _ := newPublishRepo(t)
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			in := publishInput(tc.id, "1.0.0", content)
			sig := tc.sig
			in.Signature = &sig
			res := mustPublish(t, tenantRepo, in)
			assert.True(t, res.Created)

			got, err := tenantRepo.GetForTenant(publishTenant, tc.id, "1.0.0")
			require.NoError(t, err)
			require.NotNil(t, got.Signature)
			assert.Equal(t, tc.sig.Algorithm, got.Signature.Algorithm)
			assert.Equal(t, tc.sig.Signature, got.Signature.Signature)
			assert.Equal(t, tc.sig.PublicKey, got.Signature.PublicKey)
			assert.Empty(t, got.Signature.Thumbprint)
		})
	}
}

func TestPublish_InvalidSignaturesRefused(t *testing.T) {
	key := generateRSAKey(t)
	otherKey := generateRSAKey(t)
	content := "#!/bin/bash\necho signed\n"
	goodSig := signRSASHA256(t, key, []byte(content))
	goodPEM := rsaPublicKeyPEM(key)

	cases := []struct {
		name string
		sig  PublishSignature
	}{
		{"unsupported rsa-sha384", PublishSignature{"rsa-sha384", goodSig, goodPEM}},
		{"unsupported ed25519", PublishSignature{"ed25519", goodSig, goodPEM}},
		{"upper case algorithm", PublishSignature{"RSA-SHA256", goodSig, goodPEM}},
		{"different key", PublishSignature{"rsa-sha256", signRSASHA256(t, otherKey, []byte(content)), goodPEM}},
		{"tampered content", PublishSignature{"rsa-sha256", signRSASHA256(t, key, []byte("other")), goodPEM}},
		{"bad base64", PublishSignature{"rsa-sha256", "not base64!!!", goodPEM}},
		{"empty signature", PublishSignature{"rsa-sha256", "", goodPEM}},
		{"bad PEM", PublishSignature{"rsa-sha256", goodSig, "not a pem"}},
		{"empty public key", PublishSignature{"rsa-sha256", goodSig, ""}},
		{"oversized public key", PublishSignature{"rsa-sha256", goodSig, goodPEM + strings.Repeat("x", 16<<10)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", content)
			sig := tc.sig
			in.Signature = &sig
			_, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidSignature), "got %v", err)
			assert.NotContains(t, err.Error(), goodSig)
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
}

func TestPublish_BeforeStoreErrorAborts(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	sentinel := errors.New("approval refused")
	_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{
		BeforeStore: func(*VersionedScript) error { return sentinel },
	})
	assert.Same(t, sentinel, err, "the BeforeStore error is returned as-is")
	assert.Nil(t, rawEntry(t, store, publishTenant, "hello", "1.0.0"))
	assert.Nil(t, rawEntry(t, store, publishTenant, "hello", "latest"))
	assertLibraryEmpty(t, store, publishTenant)
}

func TestPublish_BeforeStoreReceivesHashedScript(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	content := "#!/bin/bash\necho hashed\n"
	var seen *VersionedScript
	_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", content), PublishOptions{
		BeforeStore: func(vs *VersionedScript) error { seen = vs; return nil },
	})
	require.NoError(t, err)
	require.NotNil(t, seen)
	assert.Equal(t, sha256Hex(content), seen.Hash)
	assert.Equal(t, content, seen.Content)
	assert.Equal(t, "1.0.0", seen.Metadata.Version.String())
	assert.False(t, seen.Metadata.CreatedAt.IsZero())
}

func TestPublish_TenantIsolation(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", "echo a\n"))

	_, err := tenantRepo.GetForTenant("tenant-b", "hello", "1.0.0")
	assert.Error(t, err)
	listB, err := tenantRepo.ListForTenant("tenant-b", nil)
	require.NoError(t, err)
	assert.Empty(t, listB)
	assertLibraryEmpty(t, store, "tenant-b")
}

func TestPublish_PreapprovalHeaderAccepted(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	content := "#!/bin/bash\n# cfgms-preapproved: automation\necho hi\n"
	res := mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", content))
	assert.True(t, res.Created)
	requested, err := ParsePreapprovalRequest(res.Script.Content, res.Script.Metadata.Shell)
	require.NoError(t, err)
	assert.True(t, requested)
}

func TestPublish_StoredEntrySource(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	in := publishInput("hello", "1.0.0", "echo hi\n")
	mustPublish(t, tenantRepo, in)

	for _, scope := range []string{"1.0.0", "latest"} {
		entry := rawEntry(t, store, publishTenant, "hello", scope)
		require.NotNil(t, entry, scope)
		assert.Equal(t, "script-repository", entry.Source)
		assert.False(t, strings.HasPrefix(entry.Source, "git-sync:"))
		assert.Equal(t, cfgconfig.ConfigFormatYAML, entry.Format)
	}
	assert.Equal(t, []string{"ops", "latest"}, rawEntry(t, store, publishTenant, "hello", "latest").Tags)
	assert.Equal(t, []string{"ops"}, rawEntry(t, store, publishTenant, "hello", "1.0.0").Tags)
	assert.Equal(t, []string{"ops"}, in.Metadata.Tags, "the caller's tags are not mutated")
}

func TestPublish_RepairsLatestOnRetry(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	in := publishInput("hello", "1.0.0", "echo hi\n")
	mustPublish(t, tenantRepo, in)

	require.NoError(t, store.DeleteConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: publishTenant, Namespace: "scripts", Name: "hello", Scope: "latest",
	}))
	require.Nil(t, rawEntry(t, store, publishTenant, "hello", "latest"))

	res := mustPublish(t, tenantRepo, in)
	assert.False(t, res.Created)
	latest, err := tenantRepo.GetForTenant(publishTenant, "hello", "")
	require.NoError(t, err)
	assert.Equal(t, "1.0.0", latest.Metadata.Version.String())
}

// unreadableLatests are latest entries that cannot be decoded into a record.
var unreadableLatests = map[string][]byte{
	"yaml does not parse": []byte("not: [valid"),
	"metadata missing":    []byte("content: echo hi\nhash: abc\n"),
	"version missing":     []byte("metadata:\n  id: hello\n  name: hello\ncontent: echo hi\n"),
}

// storeRaw writes data directly as the entry for tenant/id/scope.
func storeRaw(t *testing.T, store cfgconfig.ConfigStore, tenant, id, scope string, data []byte) {
	t.Helper()
	require.NoError(t, store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:    &cfgconfig.ConfigKey{TenantID: tenant, Namespace: "scripts", Name: id, Scope: scope},
		Data:   data,
		Format: cfgconfig.ConfigFormatYAML,
	}))
}

func TestPublish_UnreadableLatestRebuiltFromVersions(t *testing.T) {
	for name, garbage := range unreadableLatests {
		t.Run(name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", "echo one\n"))
			mustPublish(t, tenantRepo, publishInput("hello", "1.2.0", "echo three\n"))
			storeRaw(t, store, publishTenant, "hello", "latest", garbage)

			res := mustPublish(t, tenantRepo, publishInput("hello", "1.1.0", "echo two\n"))
			assert.True(t, res.Created)

			latest, err := tenantRepo.GetForTenant(publishTenant, "hello", "")
			require.NoError(t, err)
			assert.Equal(t, "1.2.0", latest.Metadata.Version.String())
			assert.Equal(t, "echo three\n", latest.Content)
			got, err := tenantRepo.GetForTenant(publishTenant, "hello", "1.1.0")
			require.NoError(t, err)
			assert.Equal(t, "echo two\n", got.Content)
		})
	}
}

func TestPublish_UnreadableLatestRepairedByIdenticalRepublish(t *testing.T) {
	for name, garbage := range unreadableLatests {
		t.Run(name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", "echo one\n")
			mustPublish(t, tenantRepo, in)
			storeRaw(t, store, publishTenant, "hello", "latest", garbage)

			res := mustPublish(t, tenantRepo, in)
			assert.False(t, res.Created)
			latest, err := tenantRepo.GetForTenant(publishTenant, "hello", "")
			require.NoError(t, err)
			assert.Equal(t, "1.0.0", latest.Metadata.Version.String())
			assert.Equal(t, "echo one\n", latest.Content)
		})
	}
}

// encodedRecord is the stored form of a valid record for id and version.
func encodedRecord(t *testing.T, id, version string) []byte {
	t.Helper()
	v, err := ParseVersion(version)
	require.NoError(t, err)
	content := "echo planted\n"
	data, _, err := encodeScript(&VersionedScript{
		Metadata: &ScriptMetadata{ID: id, Name: id, Version: v, Platform: []string{"linux"}, Shell: ShellBash},
		Content:  content,
		Hash:     sha256Hex(content),
	})
	require.NoError(t, err)
	return data
}

func TestPublish_LatestHeldByOtherIDRefused(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	storeRaw(t, store, publishTenant, "HELLO", "latest", encodedRecord(t, "hello", "1.0.0"))
	before := rawEntry(t, store, publishTenant, "HELLO", "latest")

	called := false
	_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("HELLO", "1.0.0", "echo hi\n"), PublishOptions{
		BeforeStore: func(*VersionedScript) error { called = true; return nil },
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidScript), "got %v", err)
	assert.False(t, called, "BeforeStore must not run")
	assert.Nil(t, rawEntry(t, store, publishTenant, "HELLO", "1.0.0"), "no version entry may be stored")
	after := rawEntry(t, store, publishTenant, "HELLO", "latest")
	assert.Equal(t, before.Data, after.Data, "latest is never overwritten")
}

func TestPublish_VersionEntryForOtherRecordIsError(t *testing.T) {
	cases := []struct {
		name, recordID, recordVersion string
	}{
		{"id differs by case", "hello", "1.0.0"},
		{"version differs", "HELLO", "2.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			storeRaw(t, store, publishTenant, "HELLO", "1.0.0", encodedRecord(t, tc.recordID, tc.recordVersion))

			called := false
			res, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("HELLO", "1.0.0", "echo planted\n"), PublishOptions{
				BeforeStore: func(*VersionedScript) error { called = true; return nil },
			})
			require.Error(t, err)
			assert.False(t, errors.Is(err, ErrVersionExists), "got %v", err)
			assert.Nil(t, res.Script, "no record is reported")
			assert.False(t, called)
			assert.Nil(t, rawEntry(t, store, publishTenant, "HELLO", "latest"))
		})
	}
}

func TestPublish_LostRaceAfterBeforeStore(t *testing.T) {
	cases := []struct {
		name        string
		innerBody   string
		wantErr     error
		wantContent string
	}{
		{"different content", "echo inner\n", ErrVersionExists, "echo inner\n"},
		{"identical record", "echo outer\n", nil, "echo outer\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, _ := newPublishRepo(t)
			var innerRes PublishResult
			var innerErr error
			res, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("race", "1.0.0", "echo outer\n"), PublishOptions{
				BeforeStore: func(*VersionedScript) error {
					innerRes, innerErr = tenantRepo.Publish(context.Background(), publishTenant,
						publishInput("race", "1.0.0", tc.innerBody), PublishOptions{BeforeStore: noAudit})
					return nil
				},
			})
			require.NoError(t, innerErr)
			require.True(t, innerRes.Created, "the inner publish wins the race")
			if tc.wantErr != nil {
				require.Error(t, err)
				assert.True(t, errors.Is(err, tc.wantErr), "got %v", err)
			} else {
				require.NoError(t, err)
				assert.False(t, res.Created)
				require.NotNil(t, res.Script)
			}
			got, err := tenantRepo.GetForTenant(publishTenant, "race", "1.0.0")
			require.NoError(t, err)
			assert.Equal(t, tc.wantContent, got.Content)
		})
	}
}

func TestPublish_BeforeStoreRequired(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{})
	assert.ErrorIs(t, err, ErrBeforeStoreRequired)
	assertLibraryEmpty(t, store, publishTenant)
}

func TestPublish_ReservedDeviceNameIDs(t *testing.T) {
	cases := []struct {
		id      string
		refused bool
	}{
		{"con", true}, {"CON", true}, {"Nul", true}, {"prn", true}, {"aux", true},
		{"com1", true}, {"COM9", true}, {"lpt1", true}, {"LPT9", true},
		{"console", false}, {"com10", false}, {"lpt0", false}, {"con-1", false},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput(tc.id, "1.0.0", "echo hi\n"), PublishOptions{BeforeStore: noAudit})
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidScript), "got %v", err)
			assert.Contains(t, err.Error(), "id is a reserved device name")
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
}

func TestPublish_MetadataTextRules(t *testing.T) {
	withParam := func(p ScriptParameter) func(*PublishInput) {
		return func(in *PublishInput) { in.Metadata.Parameters = []ScriptParameter{p} }
	}
	cases := []struct {
		name   string
		mutate func(*PublishInput)
		field  string
	}{
		{"name newline", func(in *PublishInput) { in.Metadata.Name = "a\nb" }, "name"},
		{"name tab", func(in *PublishInput) { in.Metadata.Name = "a\tb" }, "name"},
		{"name escape", func(in *PublishInput) { in.Metadata.Name = "a\x1b[31mb" }, "name"},
		{"name C1 control", func(in *PublishInput) { in.Metadata.Name = "a\u0085b" }, "name"},
		{"name invalid utf-8", func(in *PublishInput) { in.Metadata.Name = "a\xffb" }, "name"},
		{"description carriage return", func(in *PublishInput) { in.Metadata.Description = "a\rb" }, "description"},
		{"description NUL", func(in *PublishInput) { in.Metadata.Description = "a\x00b" }, "description"},
		{"description invalid utf-8", func(in *PublishInput) { in.Metadata.Description = "\xc3" }, "description"},
		{"author newline", func(in *PublishInput) { in.Metadata.Author = "a\nb" }, "author"},
		{"category bell", func(in *PublishInput) { in.Metadata.Category = "a\ab" }, "category"},
		{"tag newline", func(in *PublishInput) { in.Metadata.Tags = []string{"ok", "a\nb"} }, "tags[1]"},
		{"parameter description escape", withParam(ScriptParameter{Name: "p", Type: "string", Description: "a\x1bb"}), "parameters[0].description"},
		{"parameter type newline", withParam(ScriptParameter{Name: "p", Type: "string\n"}), "parameters[0].type"},
		{"parameter allowed value newline", withParam(ScriptParameter{Name: "p", Type: "string", AllowedValues: []string{"x", "y\n"}}), "parameters[0].allowed_values[1]"},
		{"parameter dna path invalid utf-8", withParam(ScriptParameter{Name: "p", Type: "string", DNAPath: "OS.\xff"}), "parameters[0].dna_path"},
		{"parameter name with dash", withParam(ScriptParameter{Name: "a-b", Type: "string"}), "parameter 0: name"},
		{"parameter name leading digit", withParam(ScriptParameter{Name: "1a", Type: "string"}), "parameter 0: name"},
		{"parameter name empty", withParam(ScriptParameter{Name: "", Type: "string"}), "parameter 0: name"},
		{"parameter name non-ascii", withParam(ScriptParameter{Name: "größe", Type: "string"}), "parameter 0: name"},
		{"parameter name with equals", withParam(ScriptParameter{Name: "a=b", Type: "string"}), "parameter 0: name"},
		{"parameter names differ only by case", func(in *PublishInput) {
			in.Metadata.Parameters = []ScriptParameter{{Name: "Count", Type: "int"}, {Name: "COUNT", Type: "int"}}
		}, "parameter 1: name duplicates"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", "#!/bin/bash\necho hi\n")
			tc.mutate(&in)
			called := false
			_, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
				BeforeStore: func(*VersionedScript) error { called = true; return nil },
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidScript), "got %v", err)
			assert.Contains(t, err.Error(), tc.field)
			assert.NotContains(t, err.Error(), "a\nb")
			assert.False(t, called)
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
}

func TestPublish_MetadataTextAccepted(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	in := publishInput("text", "1.0.0", "#!/bin/bash\necho hi\n")
	in.Metadata.Name = "Größe prüfen (日本語) — v1, \"quoted\" & 'single'"
	in.Metadata.Description = "Line one: checks Größe.\n\tIndented line with 日本語.\nLast line; done!"
	in.Metadata.Author = "Zoë O'Neil <ops@example.com>"
	in.Metadata.Category = "maintenance/disk"
	in.Metadata.Tags = []string{"ops", "größe", "日本語", "a.b-c_d"}
	in.Metadata.Parameters = []ScriptParameter{
		{Name: "_Count9", Type: "int", Description: "How many.\nAt most 10.\tTabbed.", Default: 3},
		{Name: "mode", Type: "string", AllowedValues: []string{"fast", "größer", "日本語"}, DNAPath: "OS.Version"},
		{Name: "count", Type: "int"},
	}
	res := mustPublish(t, tenantRepo, in)
	require.True(t, res.Created)
	assert.Equal(t, in.Metadata.Description, res.Script.Metadata.Description)
	assert.Equal(t, in.Metadata.Name, res.Script.Metadata.Name)
	assert.Equal(t, in.Metadata.Tags, res.Script.Metadata.Tags)
}

func TestPublish_CreateAndUpdateCoexistWithPublishedVersions(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	mustPublish(t, tenantRepo, publishInput("hello", "1.0.0", "echo one\n"))

	gr, err := tenantRepo.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, gr.Update(&VersionedScript{
		Metadata: &ScriptMetadata{
			ID: "hello", Name: "hello", Version: &Version{Major: 1, Minor: 1},
			Shell: ShellBash, Platform: []string{"linux"},
		},
		Content: "echo two\n",
	}))
	latest, err := tenantRepo.GetForTenant(publishTenant, "hello", "")
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", latest.Metadata.Version.String())
	assert.Equal(t, "echo two\n", latest.Content)

	require.NoError(t, gr.Create(&VersionedScript{
		Metadata: &ScriptMetadata{
			ID: "other", Name: "other", Version: &Version{Major: 1},
			Shell: ShellBash, Platform: []string{"linux"},
		},
		Content: "echo other\n",
	}))
	assert.Error(t, gr.Create(&VersionedScript{
		Metadata: &ScriptMetadata{
			ID: "hello", Name: "hello", Version: &Version{Major: 3},
			Shell: ShellBash, Platform: []string{"linux"},
		},
		Content: "echo dup\n",
	}), "Create still refuses an existing script")

	res := mustPublish(t, tenantRepo, publishInput("hello", "1.0.1", "echo patch\n"))
	assert.True(t, res.Created)
	latest, err = tenantRepo.GetForTenant(publishTenant, "hello", "")
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", latest.Metadata.Version.String(), "a lower publish does not move latest back")
}

func TestPublish_SizeBoundsOnMetadataAndSignature(t *testing.T) {
	key := generateRSAKey(t)
	content := "#!/bin/bash\necho bounded\n"
	cases := []struct {
		name    string
		mutate  func(*PublishInput)
		wantErr error
		reason  string
	}{
		{"description pushes metadata over 64 KiB", func(in *PublishInput) {
			in.Metadata.Description = strings.Repeat("d", 64<<10)
		}, ErrInvalidScript, "metadata exceeds 65536 bytes"},
		{"many tags push metadata over 64 KiB", func(in *PublishInput) {
			for i := 0; i < 2000; i++ {
				in.Metadata.Tags = append(in.Metadata.Tags, fmt.Sprintf("tag-%040d", i))
			}
		}, ErrInvalidScript, "metadata exceeds 65536 bytes"},
		{"parameter descriptions push metadata over 64 KiB", func(in *PublishInput) {
			in.Metadata.Parameters = []ScriptParameter{{Name: "p", Type: "string", Description: strings.Repeat("x", 64<<10)}}
		}, ErrInvalidScript, "metadata exceeds 65536 bytes"},
		{"signature over 8 KiB", func(in *PublishInput) {
			in.Signature = &PublishSignature{Algorithm: "rsa-sha256", Signature: strings.Repeat("A", (8<<10)+4), PublicKey: rsaPublicKeyPEM(key)}
		}, ErrInvalidSignature, "signature exceeds 8192 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", content)
			tc.mutate(&in)
			called := false
			_, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
				BeforeStore: func(*VersionedScript) error { called = true; return nil },
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, tc.wantErr), "got %v", err)
			assert.Contains(t, err.Error(), tc.reason)
			assert.LessOrEqual(t, len(err.Error()), 300, "reason must stay bounded")
			assert.False(t, called)
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
}

func TestPublish_SizeBoundsAcceptJustUnder(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	in := publishInput("hello", "1.0.0", "#!/bin/bash\necho fits\n")
	in.Metadata.Description = strings.Repeat("d", 60<<10)
	res := mustPublish(t, tenantRepo, in)
	assert.True(t, res.Created)

	key := generateRSAKey(t)
	content := "#!/bin/bash\necho signed\n"
	signed := publishInput("signed", "1.0.0", content)
	signed.Signature = &PublishSignature{Algorithm: "rsa-sha256", Signature: signRSASHA256(t, key, []byte(content)), PublicKey: rsaPublicKeyPEM(key)}
	res = mustPublish(t, tenantRepo, signed)
	assert.True(t, res.Created)
}

func TestPublish_ResultIsTheRecordReadersSee(t *testing.T) {
	for _, timeout := range []string{"", "10m"} {
		t.Run("timeout="+timeout, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			in := publishInput("hello", "1.0.0", "#!/bin/bash\necho hi\n")
			in.Metadata.Timeout = timeout

			var candidate *VersionedScript
			res, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
				BeforeStore: func(vs *VersionedScript) error { candidate = vs; return nil },
			})
			require.NoError(t, err)
			require.True(t, res.Created)
			require.NotNil(t, candidate)
			assert.Equal(t, sha256Hex(in.Content), candidate.Hash)

			got, err := tenantRepo.GetForTenant(publishTenant, "hello", "1.0.0")
			require.NoError(t, err)
			assert.Equal(t, got, res.Script)
			assert.Equal(t, ScriptApprovalHash(publishTenant, got), ScriptApprovalHash(publishTenant, res.Script))
			require.NotNil(t, res.Submitted, "the result carries what this request submitted")
			assert.Equal(t, in.Content, res.Submitted.Content)
			assert.Equal(t, ScriptApprovalHash(publishTenant, res.Script), ScriptApprovalHash(publishTenant, res.Submitted),
				"the submitted version, read as a reader reads it, hashes as the stored one")

			again, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
			require.NoError(t, err)
			require.False(t, again.Created)
			assert.Equal(t, got, again.Script, "an identical re-publish returns the record readers see")
			require.NotNil(t, again.Submitted)
			assert.Equal(t, ScriptApprovalHash(publishTenant, again.Script), ScriptApprovalHash(publishTenant, again.Submitted))

			raw, err := decodeStoredScript(rawEntry(t, store, publishTenant, "hello", "1.0.0").Data)
			require.NoError(t, err)
			if timeout == "" {
				assert.Equal(t, time.Duration(0), raw.Metadata.Timeout, "an omitted timeout is stored as 0")
				assert.Equal(t, 15*time.Minute, res.Script.Metadata.Timeout)
			} else {
				assert.Equal(t, 10*time.Minute, raw.Metadata.Timeout)
				assert.Equal(t, 10*time.Minute, res.Script.Metadata.Timeout)
			}
		})
	}
}

// Not parallel: it sets the process-wide cluster flag.
func TestPublish_RefusedBeforeAuditWhenStoreNotClusterAtomic(t *testing.T) {
	tenantRepo, store := newPublishRepo(t)
	require.False(t, cfgconfig.ClusterAtomic(store), "the test store must be the non-conditional file store")
	cfgconfig.SetClusterConfigured(true)
	t.Cleanup(func() { cfgconfig.SetClusterConfigured(false) })

	called := false
	_, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{
		BeforeStore: func(*VersionedScript) error { called = true; return nil },
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, cfgconfig.ErrNotClusterAtomic), "got %v", err)
	assert.False(t, called, "BeforeStore must not run when the store cannot write atomically")
	assertLibraryEmpty(t, store, publishTenant)
}

// errInjectedStoreFailure is the error faultStore returns for the call it fails.
var errInjectedStoreFailure = errors.New("injected store failure")

// faultStore is fault injection over the real flat-file config store: every call
// reaches the real store except the one write (or read) it is told to fail. It is
// the only way to reach the store-failure paths of a publish, and it does not
// imitate any store behaviour. It passes AtomicLockRoot through, or
// cfgconfig.CreateIfAbsent would fail with ErrNoAtomicLockDir before it reached
// the write under test.
type faultStore struct {
	cfgconfig.ConfigStore
	// failWriteScope: a StoreConfig of an entry with this scope fails while writeArmed.
	failWriteScope string
	writeArmed     atomic.Bool
	// failReadScope: a GetConfig of this scope fails while readArmed.
	failReadScope string
	readArmed     atomic.Bool
	// armReadOnLatestWrite sets readArmed once a latest entry has been written.
	armReadOnLatestWrite bool
	// failAfterWrite: the failing write reaches the real store first, so the
	// entry is stored although the caller sees errInjectedStoreFailure.
	failAfterWrite bool
	// armReadOnFailedWrite sets readArmed once the failing write has landed.
	armReadOnFailedWrite bool
	// landOnFailedWrite, with failAfterWrite, is the entry the failing write
	// stores instead of the caller's: another request's record.
	landOnFailedWrite *cfgconfig.ConfigEntry
}

func newFaultStore(t *testing.T) *faultStore {
	t.Helper()
	inner := pkgtesting.SetupTestStorage(t).GetConfigStore()
	_, ok := inner.(cfgconfig.AtomicLockDirProvider)
	require.True(t, ok, "the test store must provide an atomic lock directory")
	return &faultStore{ConfigStore: inner}
}

func (s *faultStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

func (s *faultStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	if s.writeArmed.Load() && e.Key != nil && e.Key.Scope == s.failWriteScope {
		if s.failAfterWrite {
			landed := e
			if s.landOnFailedWrite != nil {
				landed = s.landOnFailedWrite
			}
			if err := s.ConfigStore.StoreConfig(ctx, landed); err != nil {
				return err
			}
			if s.armReadOnFailedWrite {
				s.readArmed.Store(true)
			}
		}
		return errInjectedStoreFailure
	}
	if err := s.ConfigStore.StoreConfig(ctx, e); err != nil {
		return err
	}
	if s.armReadOnLatestWrite && e.Key != nil && e.Key.Scope == "latest" {
		s.readArmed.Store(true)
	}
	return nil
}

func (s *faultStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if s.readArmed.Load() && key != nil && key.Scope == s.failReadScope {
		return nil, errInjectedStoreFailure
	}
	return s.ConfigStore.GetConfig(ctx, key)
}

// assertStoredVersion asserts the tenant's own library holds id@version with content.
func assertStoredVersion(t *testing.T, tenantRepo *TenantScriptRepository, id, version, content string) {
	t.Helper()
	repo, err := tenantRepo.ForTenant(publishTenant)
	require.NoError(t, err)
	got, err := repo.Get(id, version)
	require.NoError(t, err, "the version must be readable")
	assert.Equal(t, content, got.Content)
}

func assertLatestVersion(t *testing.T, tenantRepo *TenantScriptRepository, id, version string) {
	t.Helper()
	repo, err := tenantRepo.ForTenant(publishTenant)
	require.NoError(t, err)
	latest, err := repo.Get(id, "latest")
	require.NoError(t, err)
	assert.Equal(t, version, latest.Metadata.Version.String())
}

// A failure to move latest after the version entry was written is
// ErrPublishIncomplete with the cause kept; the version is in the library, and an
// identical re-publish finishes the publish.
func TestPublish_LatestWriteFailureIsPublishIncomplete(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "latest"
	store.writeArmed.Store(true)
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("hello", "1.0.0", "echo hi\n")

	res, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPublishIncomplete)
	assert.ErrorIs(t, err, errInjectedStoreFailure, "the cause is kept")
	assert.False(t, errors.Is(err, ErrVersionAlreadyStored), "this request wrote the version")
	assert.Nil(t, res.Script)
	assertStoredVersion(t, tenantRepo, "hello", "1.0.0", in.Content)
	assert.Nil(t, rawEntry(t, store, publishTenant, "hello", "latest"), "latest did not move")

	store.writeArmed.Store(false)
	res, err = tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	require.NoError(t, err)
	assert.False(t, res.Created)
	assertLatestVersion(t, tenantRepo, "hello", "1.0.0")
}

// An identical re-publish whose latest repair fails is ErrPublishIncomplete too:
// the version entry holds this request's content.
func TestPublish_IdenticalRepublishLatestFailureIsPublishIncomplete(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "latest"
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("hello", "1.0.0", "echo hi\n")
	mustPublish(t, tenantRepo, in)
	require.NoError(t, store.DeleteConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: publishTenant, Namespace: "scripts", Name: "hello", Scope: "latest",
	}))

	store.writeArmed.Store(true)
	called := false
	_, err = tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
		BeforeStore: func(*VersionedScript) error { called = true; return nil },
	})
	assert.ErrorIs(t, err, ErrPublishIncomplete)
	assert.ErrorIs(t, err, errInjectedStoreFailure)
	assert.False(t, called, "an existing version runs no BeforeStore")
}

// The read-back of the stored version failing is ErrPublishIncomplete.
func TestPublish_ReadBackFailureIsPublishIncomplete(t *testing.T) {
	store := newFaultStore(t)
	store.failReadScope = "1.0.0"
	store.armReadOnLatestWrite = true
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("hello", "1.0.0", "echo hi\n")

	_, err = tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	assert.ErrorIs(t, err, ErrPublishIncomplete)
	assert.ErrorIs(t, err, errInjectedStoreFailure)
	assert.False(t, errors.Is(err, ErrVersionAlreadyStored), "this request wrote the version")

	store.readArmed.Store(false)
	assertStoredVersion(t, tenantRepo, "hello", "1.0.0", in.Content)
	assertLatestVersion(t, tenantRepo, "hello", "1.0.0")
}

// A failure to write the version entry stores nothing and is not ErrPublishIncomplete.
func TestPublish_VersionWriteFailureIsNotPublishIncomplete(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "1.0.0"
	store.writeArmed.Store(true)
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)

	_, err = tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{BeforeStore: noAudit})
	require.Error(t, err)
	assert.ErrorIs(t, err, errInjectedStoreFailure)
	assert.False(t, errors.Is(err, ErrPublishIncomplete), "got %v", err)
	assertLibraryEmpty(t, store, publishTenant)
}

// A version write that returned an error after it landed completes the publish:
// the entry is read again and holds this request's own bytes.
func TestPublish_VersionWriteErrorAfterWriteCompletesPublish(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "1.0.0"
	store.failAfterWrite = true
	store.writeArmed.Store(true)
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("hello", "1.0.0", "echo hi\n")

	res, err := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	require.NoError(t, err)
	assert.True(t, res.Created)
	require.NotNil(t, res.Script)
	assert.Equal(t, in.Content, res.Script.Content)
	assertStoredVersion(t, tenantRepo, "hello", "1.0.0", in.Content)
	assertLatestVersion(t, tenantRepo, "hello", "1.0.0")
}

// A version write that errored and whose entry cannot be read again leaves the
// outcome unknown: not an incomplete publish, with both errors kept.
func TestPublish_VersionWriteOutcomeUnknown(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "1.0.0"
	store.failAfterWrite = true
	store.failReadScope = "1.0.0"
	store.armReadOnFailedWrite = true
	store.writeArmed.Store(true)
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)

	res, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{BeforeStore: noAudit})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPublishOutcomeUnknown), "got %v", err)
	assert.False(t, errors.Is(err, ErrPublishIncomplete), "got %v", err)
	assert.ErrorIs(t, err, errInjectedStoreFailure)
	assert.Nil(t, res.Script)
}

// An identical publish that stored the version inside BeforeStore leaves this
// request's latest write failing as an incomplete publish whose version another
// request stored.
func TestPublish_LostIdenticalRaceIncompleteIsAlreadyStored(t *testing.T) {
	store := newFaultStore(t)
	store.failWriteScope = "latest"
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("race", "1.0.0", "echo outer\n")

	_, err = tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{
		BeforeStore: func(*VersionedScript) error {
			inner, innerErr := tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
			require.NoError(t, innerErr)
			require.True(t, inner.Created, "the inner publish wins the race")
			require.NoError(t, store.DeleteConfig(context.Background(), &cfgconfig.ConfigKey{
				TenantID: publishTenant, Namespace: "scripts", Name: "race", Scope: "latest",
			}))
			store.writeArmed.Store(true)
			return nil
		},
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPublishIncomplete), "got %v", err)
	assert.True(t, errors.Is(err, ErrVersionAlreadyStored), "got %v", err)
	assert.ErrorIs(t, err, errInjectedStoreFailure, "the latest write is the cause")
	assertStoredVersion(t, tenantRepo, "race", "1.0.0", in.Content)
}

// A version write that returned an error while another request's record landed in
// the entry is settled as a lost race: an identical record is already stored, a
// different one is refused.
func TestPublish_VersionWriteErrorWithAnotherRecordStored(t *testing.T) {
	cases := []struct {
		name         string
		otherContent string
		wantErr      error
	}{
		{"identical record", "echo hi\n", nil},
		{"different content", "echo other\n", ErrVersionExists},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFaultStore(t)
			tenantRepo, err := NewTenantScriptRepository(store)
			require.NoError(t, err)
			_, err = tenantRepo.Publish(context.Background(), "tenant-b", publishInput("hello", "1.0.0", tc.otherContent), PublishOptions{BeforeStore: noAudit})
			require.NoError(t, err)
			other := rawEntry(t, store, "tenant-b", "hello", "1.0.0")
			require.NotNil(t, other)
			otherKey := *other.Key
			otherKey.TenantID = publishTenant
			other.Key = &otherKey
			store.failWriteScope = "1.0.0"
			store.failAfterWrite = true
			store.landOnFailedWrite = other
			store.writeArmed.Store(true)

			res, err := tenantRepo.Publish(context.Background(), publishTenant, publishInput("hello", "1.0.0", "echo hi\n"), PublishOptions{BeforeStore: noAudit})
			assertStoredVersion(t, tenantRepo, "hello", "1.0.0", tc.otherContent)
			if tc.wantErr != nil {
				require.Error(t, err)
				assert.True(t, errors.Is(err, tc.wantErr), "got %v", err)
				return
			}
			require.NoError(t, err)
			assert.False(t, res.Created, "another request stored the version")
			assertLatestVersion(t, tenantRepo, "hello", "1.0.0")
		})
	}
}

// The read-back failing after an identical re-publish repaired latest is an
// incomplete publish of a version this request did not write.
func TestPublish_ReadBackFailureOfExistingVersionIsAlreadyStored(t *testing.T) {
	store := newFaultStore(t)
	tenantRepo, err := NewTenantScriptRepository(store)
	require.NoError(t, err)
	in := publishInput("hello", "1.0.0", "echo hi\n")
	mustPublish(t, tenantRepo, in)
	require.NoError(t, store.DeleteConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: publishTenant, Namespace: "scripts", Name: "hello", Scope: "latest",
	}))
	store.failReadScope = "1.0.0"
	store.armReadOnLatestWrite = true

	_, err = tenantRepo.Publish(context.Background(), publishTenant, in, PublishOptions{BeforeStore: noAudit})
	assert.ErrorIs(t, err, ErrPublishIncomplete)
	assert.ErrorIs(t, err, ErrVersionAlreadyStored)
	assert.ErrorIs(t, err, errInjectedStoreFailure)
}

// Once BeforeStore has recorded the publish, a cancelled caller context does not
// stop the store: the version and latest are written.
func TestPublish_CancelAfterBeforeStoreStillStores(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := publishInput("hello", "1.0.0", "echo hi\n")

	res, err := tenantRepo.Publish(ctx, publishTenant, in, PublishOptions{
		BeforeStore: func(*VersionedScript) error { cancel(); return nil },
	})
	require.NoError(t, err)
	assert.True(t, res.Created)
	assertStoredVersion(t, tenantRepo, "hello", "1.0.0", in.Content)
	assertLatestVersion(t, tenantRepo, "hello", "1.0.0")
}

func TestPublish_LatestFollowsPrereleasePrecedence(t *testing.T) {
	tenantRepo, _ := newPublishRepo(t)
	rc9 := "#!/bin/bash\necho rc9\n"
	rc10 := "#!/bin/bash\necho rc10\n"

	// Higher first: publishing the lower rc.9 afterwards must not move latest back.
	mustPublish(t, tenantRepo, publishInput("down", "1.0.0-rc.10", rc10))
	mustPublish(t, tenantRepo, publishInput("down", "1.0.0-rc.9", rc9))
	latest, err := tenantRepo.GetForTenant(publishTenant, "down", "")
	require.NoError(t, err)
	assert.Equal(t, "1.0.0-rc.10", latest.Metadata.Version.String())
	assert.Equal(t, rc10, latest.Content)

	// Lower first: publishing rc.10 afterwards must move latest forward.
	mustPublish(t, tenantRepo, publishInput("up", "1.0.0-rc.9", rc9))
	mustPublish(t, tenantRepo, publishInput("up", "1.0.0-rc.10", rc10))
	latest, err = tenantRepo.GetForTenant(publishTenant, "up", "")
	require.NoError(t, err)
	assert.Equal(t, "1.0.0-rc.10", latest.Metadata.Version.String())
	assert.Equal(t, rc10, latest.Content)
}

func TestPublish_PrereleaseLeadingZeroRefused(t *testing.T) {
	for _, version := range []string{"1.0.0-01", "1.0.0-rc.01"} {
		t.Run("refused "+version, func(t *testing.T) {
			tenantRepo, store := newPublishRepo(t)
			called := false
			_, err := tenantRepo.Publish(context.Background(), publishTenant,
				publishInput("hello", version, "#!/bin/bash\necho hi\n"),
				PublishOptions{BeforeStore: func(*VersionedScript) error { called = true; return nil }})
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidScript), "got %v", err)
			assert.LessOrEqual(t, len(err.Error()), 300, "reason must stay bounded")
			assert.False(t, called, "BeforeStore must not run")
			assertLibraryEmpty(t, store, publishTenant)
		})
	}
	for _, version := range []string{"1.0.0-0", "1.0.0-0a"} {
		t.Run("accepted "+version, func(t *testing.T) {
			tenantRepo, _ := newPublishRepo(t)
			res := mustPublish(t, tenantRepo, publishInput("hello", version, "#!/bin/bash\necho hi\n"))
			assert.True(t, res.Created)
			got, err := tenantRepo.GetForTenant(publishTenant, "hello", version)
			require.NoError(t, err)
			assert.Equal(t, version, got.Metadata.Version.String())
		})
	}
}
