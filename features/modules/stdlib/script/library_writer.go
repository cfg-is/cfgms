// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// PublishInput is the wire shape of one script version published into a
// tenant library. Content is hashed by the controller; there is no hash field.
type PublishInput struct {
	Metadata  PublishMetadata   `json:"metadata" yaml:"metadata"`
	Content   string            `json:"content" yaml:"content"`
	Signature *PublishSignature `json:"signature,omitempty" yaml:"signature,omitempty"`
}

// PublishMetadata describes a published script version. Version is a semver
// string and Timeout a Go duration string; an empty Timeout means the system
// default.
type PublishMetadata struct {
	ID          string            `json:"id,omitempty" yaml:"id,omitempty"`
	Name        string            `json:"name" yaml:"name"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Version     string            `json:"version" yaml:"version"`
	Author      string            `json:"author,omitempty" yaml:"author,omitempty"`
	Tags        []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Category    string            `json:"category,omitempty" yaml:"category,omitempty"`
	Platform    []string          `json:"platform" yaml:"platform"`
	Shell       ShellType         `json:"shell" yaml:"shell"`
	Parameters  []ScriptParameter `json:"parameters,omitempty" yaml:"parameters,omitempty"`
	Idempotent  bool              `json:"idempotent,omitempty" yaml:"idempotent,omitempty"`
	Timeout     string            `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// PublishSignature is a detached signature over the script content.
type PublishSignature struct {
	Algorithm string `json:"algorithm" yaml:"algorithm"`
	Signature string `json:"signature" yaml:"signature"`
	PublicKey string `json:"public_key" yaml:"public_key"`
}

// PublishOptions adjusts a publish.
type PublishOptions struct {
	// BeforeStore is required: every caller decides explicitly what it records
	// before a version is stored. It runs once a new version has passed
	// validation and is known not to exist, before anything is written. Its error
	// aborts the publish and is returned unchanged.
	BeforeStore func(*VersionedScript) error
}

// PublishResult reports the stored version as every reader sees it: Script is
// the version read back through the repository, so library defaults (such as the
// system default timeout for a version stored without one) are applied exactly as
// GetForTenant applies them, and an approval hash computed over it matches the one
// approvals and grant runs compute. Created is false when an identical version was
// already stored. Submitted is the version this request built from its input, with
// the same reader defaults applied, so a caller can confirm that what it records
// for the person's publish (an approval hash) is what the person submitted.
type PublishResult struct {
	Script    *VersionedScript
	Submitted *VersionedScript
	Created   bool
}

var (
	// ErrInvalidScript is returned when the published script fails validation.
	ErrInvalidScript = errors.New("invalid script")
	// ErrInvalidSignature is returned when a supplied signature is malformed or does not verify.
	ErrInvalidSignature = errors.New("invalid script signature")
	// ErrVersionExists is returned when the version is already stored with different content or metadata.
	ErrVersionExists = errors.New("script version already exists")
	// ErrBeforeStoreRequired is returned when PublishOptions.BeforeStore is nil.
	ErrBeforeStoreRequired = errors.New("publish requires a BeforeStore hook")
	// ErrPublishIncomplete is returned, wrapping the cause, when the version entry
	// is in the store with this request's content but a later step failed: moving
	// the latest pointer, decoding the stored record or reading it back. The
	// version is in the library; an identical re-publish completes the publish.
	ErrPublishIncomplete = errors.New("script version stored but the publish did not complete")
	// ErrVersionAlreadyStored is matched, together with ErrPublishIncomplete, when
	// the version entry holds an identical record that this request did not write:
	// another publish stored it.
	ErrVersionAlreadyStored = errors.New("identical script version already stored")
	// ErrPublishOutcomeUnknown is returned, wrapping the write error and the read
	// error, when the version write returned an error and the entry could not be
	// read again, so whether the version is stored is not known. It never matches
	// ErrPublishIncomplete. An identical re-publish settles it: it creates the
	// version when nothing was stored and finds it when it was.
	ErrPublishOutcomeUnknown = errors.New("script version write failed and whether it was stored is unknown")
)

// publishIncomplete wraps cause as ErrPublishIncomplete, keeping cause in the chain.
func publishIncomplete(cause error) error {
	return fmt.Errorf("%w: %w", ErrPublishIncomplete, cause)
}

// publishIncompleteAlreadyStored wraps cause as ErrPublishIncomplete and
// ErrVersionAlreadyStored, keeping cause in the chain.
func publishIncompleteAlreadyStored(cause error) error {
	return fmt.Errorf("%w: %w: %w", ErrPublishIncomplete, ErrVersionAlreadyStored, cause)
}

// publishOutcomeUnknown wraps the write error and the re-read error as
// ErrPublishOutcomeUnknown, keeping both in the chain.
func publishOutcomeUnknown(writeErr, readErr error) error {
	return fmt.Errorf("%w: storing: %w; reading back: %w", ErrPublishOutcomeUnknown, writeErr, readErr)
}

const (
	maxPublishContentBytes   = 1 << 20
	maxPublishParameters     = 64
	maxPublishParamNameBytes = 256
	maxPublishVersionBytes   = 64
	maxPublishPublicKeyBytes = 16 << 10
	maxPublishSignatureBytes = 8 << 10
	maxPublishMetadataBytes  = 64 << 10
	maxPublishTimeout        = 24 * time.Hour
)

// publishIDPattern is the set of ids the by-id REST routes can address: their
// path check admits letters, digits, '-' and '_' and declares 64 characters. A
// wider id could be published but then never read, versioned or have an
// approval withdrawn by id. It also keeps '@' and '/' out, so "<id>@<version>"
// splits unambiguously.
var publishIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// publishReservedIDs are device names a Windows file system will not hold as a
// file name, so a config store there could not store such an id.
var publishReservedIDs = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// publishParamNamePattern: a parameter name becomes part of an environment
// variable name on the endpoint.
var publishParamNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)

var publishSignatureAlgorithms = map[string]bool{
	"rsa-sha256":   true,
	"rsa-sha512":   true,
	"ecdsa-sha256": true,
	"ecdsa-sha384": true,
}

// Publish validates, hashes and stores one immutable script version in the
// tenant's library. A signature is verified against its own public key only;
// whether that key is trusted is decided elsewhere.
func (t *TenantScriptRepository) Publish(ctx context.Context, tenantID string, in PublishInput, opts PublishOptions) (PublishResult, error) {
	tenantRepo, err := t.ForTenant(tenantID)
	if err != nil {
		return PublishResult{}, err
	}
	if opts.BeforeStore == nil {
		return PublishResult{}, ErrBeforeStoreRequired
	}
	vs, err := buildPublishedScript(in)
	if err != nil {
		return PublishResult{}, err
	}
	vs.Hash = tenantRepo.calculateHash(vs.Content)

	_, created, err := tenantRepo.storeImmutableVersion(ctx, vs, opts.BeforeStore)
	if err != nil {
		return PublishResult{}, err
	}
	// The version entry is stored from here on, so a failed read-back is an
	// incomplete publish rather than a failed one.
	stored, err := tenantRepo.Get(vs.Metadata.ID, vs.Metadata.Version.String())
	if err != nil {
		readErr := fmt.Errorf("failed to read the published version: %w", err)
		if !created {
			return PublishResult{}, publishIncompleteAlreadyStored(readErr)
		}
		return PublishResult{}, publishIncomplete(readErr)
	}
	return PublishResult{Script: stored, Submitted: submittedAsRead(vs), Created: created}, nil
}

// submittedAsRead returns a copy of the submitted version with the defaults a
// reader applies (applyReadDefaults), leaving vs as it was stored.
func submittedAsRead(vs *VersionedScript) *VersionedScript {
	out := *vs
	if vs.Metadata != nil {
		meta := *vs.Metadata
		out.Metadata = &meta
	}
	applyReadDefaults(&out)
	return &out
}

func buildPublishedScript(in PublishInput) (*VersionedScript, error) {
	meta, err := in.Metadata.toScriptMetadata()
	if err != nil {
		return nil, err
	}
	if err := checkPublishMetadataSize(meta); err != nil {
		return nil, err
	}
	if err := validatePublishContent(in.Content, meta.Shell); err != nil {
		return nil, err
	}
	sig, err := verifyPublishSignature(in.Content, in.Signature)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	meta.CreatedAt = now
	meta.UpdatedAt = now
	return &VersionedScript{Metadata: meta, Content: in.Content, Signature: sig}, nil
}

func invalidScript(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidScript, fmt.Sprintf(format, args...))
}

func invalidSignature(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidSignature, reason)
}

func (m PublishMetadata) toScriptMetadata() (*ScriptMetadata, error) {
	if err := validatePublishID(m.ID); err != nil {
		return nil, err
	}
	version, err := parsePublishVersion(m.Version)
	if err != nil {
		return nil, err
	}
	if _, err := newHeaderScanner(m.Shell); err != nil {
		return nil, invalidScript("unsupported shell %q", truncateForError(string(m.Shell)))
	}
	timeout, err := parsePublishTimeout(m.Timeout)
	if err != nil {
		return nil, err
	}
	if err := validatePublishParameters(m.Parameters); err != nil {
		return nil, err
	}
	if err := validatePublishText(m); err != nil {
		return nil, err
	}
	meta := &ScriptMetadata{
		ID:          m.ID,
		Name:        m.Name,
		Description: m.Description,
		Version:     version,
		Author:      m.Author,
		Tags:        slices.Clone(m.Tags),
		Category:    m.Category,
		Platform:    slices.Clone(m.Platform),
		Shell:       m.Shell,
		Parameters:  slices.Clone(m.Parameters),
		Idempotent:  m.Idempotent,
		Timeout:     timeout,
	}
	if err := meta.Validate(); err != nil {
		return nil, invalidScript("%s", truncateForError(err.Error()))
	}
	return meta, nil
}

// checkPublishMetadataSize bounds the metadata as a whole; it runs before the
// timestamps are set, so the measured bytes depend on the request alone.
func checkPublishMetadataSize(meta *ScriptMetadata) error {
	data, err := json.Marshal(meta)
	if err != nil {
		return invalidScript("metadata cannot be encoded")
	}
	if len(data) > maxPublishMetadataBytes {
		return invalidScript("metadata exceeds %d bytes", maxPublishMetadataBytes)
	}
	return nil
}

func validatePublishID(id string) error {
	if !publishIDPattern.MatchString(id) {
		return invalidScript("id %q must match %s", truncateForError(id), publishIDPattern.String())
	}
	if publishReservedIDs[strings.ToUpper(id)] {
		return invalidScript("id is a reserved device name")
	}
	return nil
}

func parsePublishVersion(s string) (*Version, error) {
	if len(s) > maxPublishVersionBytes {
		return nil, invalidScript("version exceeds %d bytes", maxPublishVersionBytes)
	}
	v, err := ParseVersion(s)
	if err != nil || v.String() != s || v.BuildMeta != "" {
		return nil, invalidScript("version %q must be a canonical semver without a 'v' prefix or build metadata", truncateForError(s))
	}
	// ParseVersion keeps leading zeros in numeric pre-release identifiers so
	// stored versions stay listable; semver 2.0.0 forbids them, and accepting
	// them would let "1.0.0-01" and "1.0.0-1" publish as two look-alike versions.
	if v.Prerelease != "" {
		for _, id := range strings.Split(v.Prerelease, ".") {
			if len(id) > 1 && id[0] == '0' && isNumericIdentifier(id) {
				return nil, invalidScript("version %q has a numeric pre-release identifier with a leading zero", truncateForError(s))
			}
		}
	}
	return v, nil
}

func parsePublishTimeout(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d > maxPublishTimeout {
		return 0, invalidScript("timeout %q must be a duration greater than 0 and at most %s", truncateForError(s), maxPublishTimeout)
	}
	return d, nil
}

func validatePublishParameters(params []ScriptParameter) error {
	if len(params) > maxPublishParameters {
		return invalidScript("at most %d parameters are allowed", maxPublishParameters)
	}
	seen := make(map[string]bool, len(params))
	for i, p := range params {
		if len(p.Name) > maxPublishParamNameBytes {
			return invalidScript("parameter %d: name exceeds %d bytes", i, maxPublishParamNameBytes)
		}
		if !publishParamNamePattern.MatchString(p.Name) {
			return invalidScript("parameter %d: name must match %s", i, publishParamNamePattern.String())
		}
		folded := strings.ToUpper(p.Name)
		if seen[folded] {
			return invalidScript("parameter %d: name duplicates another parameter name, ignoring case", i)
		}
		seen[folded] = true
	}
	return nil
}

// publishTextField is one free-text metadata value; multiline admits '\n' and '\t'.
type publishTextField struct {
	name      string
	value     string
	multiline bool
}

func publishTextFields(m PublishMetadata) []publishTextField {
	fields := []publishTextField{
		{"name", m.Name, false},
		{"description", m.Description, true},
		{"author", m.Author, false},
		{"category", m.Category, false},
	}
	for i, tag := range m.Tags {
		fields = append(fields, publishTextField{fmt.Sprintf("tags[%d]", i), tag, false})
	}
	for i, p := range m.Parameters {
		fields = append(fields,
			publishTextField{fmt.Sprintf("parameters[%d].description", i), p.Description, true},
			publishTextField{fmt.Sprintf("parameters[%d].type", i), p.Type, false},
			publishTextField{fmt.Sprintf("parameters[%d].dna_path", i), p.DNAPath, false},
		)
		for j, v := range p.AllowedValues {
			fields = append(fields, publishTextField{fmt.Sprintf("parameters[%d].allowed_values[%d]", i, j), v, false})
		}
	}
	return fields
}

func validatePublishText(m PublishMetadata) error {
	for _, f := range publishTextFields(m) {
		if err := checkPublishText(f); err != nil {
			return err
		}
	}
	return nil
}

// checkPublishText names the field in its reason and never echoes the value.
func checkPublishText(f publishTextField) error {
	if !utf8.ValidString(f.value) {
		return invalidScript("%s is not valid UTF-8", f.name)
	}
	for _, r := range f.value {
		if f.multiline && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) {
			return invalidScript("%s contains a control character", f.name)
		}
	}
	return nil
}

// validatePublishContent never echoes content bytes in its reasons.
func validatePublishContent(content string, shell ShellType) error {
	if content == "" {
		return invalidScript("content is empty")
	}
	if len(content) > maxPublishContentBytes {
		return invalidScript("content exceeds %d bytes", maxPublishContentBytes)
	}
	if _, err := ParsePreapprovalRequest(content, shell); err != nil {
		return invalidScript("content has an invalid cfgms- header directive")
	}
	return nil
}

func verifyPublishSignature(content string, in *PublishSignature) (*ScriptSignature, error) {
	if in == nil {
		return nil, nil
	}
	if err := checkPublishSignatureShape(in); err != nil {
		return nil, err
	}
	sig := &ScriptSignature{Algorithm: in.Algorithm, Signature: in.Signature, PublicKey: in.PublicKey}
	if err := verifyDetachedSignatureCrypto([]byte(content), sig); err != nil {
		return nil, invalidSignature("signature does not verify over the content with the supplied public key")
	}
	return sig, nil
}

func checkPublishSignatureShape(in *PublishSignature) error {
	if !publishSignatureAlgorithms[in.Algorithm] {
		return invalidSignature(fmt.Sprintf("unsupported algorithm %q (supported: rsa-sha256, rsa-sha512, ecdsa-sha256, ecdsa-sha384)", truncateForError(in.Algorithm)))
	}
	if in.PublicKey == "" || len(in.PublicKey) > maxPublishPublicKeyBytes {
		return invalidSignature(fmt.Sprintf("public_key must be non-empty and at most %d bytes", maxPublishPublicKeyBytes))
	}
	if block, _ := pem.Decode([]byte(in.PublicKey)); block == nil {
		return invalidSignature("public_key is not PEM encoded")
	}
	if len(in.Signature) > maxPublishSignatureBytes {
		return invalidSignature(fmt.Sprintf("signature exceeds %d bytes", maxPublishSignatureBytes))
	}
	if in.Signature == "" || !isBase64(in.Signature) {
		return invalidSignature("signature must be non-empty base64")
	}
	return nil
}

func isBase64(s string) bool {
	if _, err := base64.StdEncoding.DecodeString(s); err == nil {
		return true
	}
	_, err := base64.URLEncoding.DecodeString(s)
	return err == nil
}
