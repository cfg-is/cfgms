// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// SemanticVersion represents a semantic version following semver.org specification
type SemanticVersion struct {
	Major      int    `yaml:"major" json:"major"`
	Minor      int    `yaml:"minor" json:"minor"`
	Patch      int    `yaml:"patch" json:"patch"`
	PreRelease string `yaml:"pre_release,omitempty" json:"pre_release,omitempty"`
	BuildMeta  string `yaml:"build_meta,omitempty" json:"build_meta,omitempty"`
}

// String returns the string representation of the semantic version
func (sv SemanticVersion) String() string {
	version := fmt.Sprintf("%d.%d.%d", sv.Major, sv.Minor, sv.Patch)
	if sv.PreRelease != "" {
		version += "-" + sv.PreRelease
	}
	if sv.BuildMeta != "" {
		version += "+" + sv.BuildMeta
	}
	return version
}

// ParseSemanticVersion parses a semantic version string
func ParseSemanticVersion(version string) (*SemanticVersion, error) {
	// Regular expression for semantic versioning (simplified)
	semverRegex := regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z\-\.]+))?(?:\+([0-9A-Za-z\-\.]+))?$`)

	matches := semverRegex.FindStringSubmatch(version)
	if matches == nil {
		return nil, fmt.Errorf("invalid semantic version format: %s", version)
	}

	major, err := strconv.Atoi(matches[1])
	if err != nil {
		return nil, fmt.Errorf("invalid major version: %s", matches[1])
	}

	minor, err := strconv.Atoi(matches[2])
	if err != nil {
		return nil, fmt.Errorf("invalid minor version: %s", matches[2])
	}

	patch, err := strconv.Atoi(matches[3])
	if err != nil {
		return nil, fmt.Errorf("invalid patch version: %s", matches[3])
	}

	sv := &SemanticVersion{
		Major: major,
		Minor: minor,
		Patch: patch,
	}

	if len(matches) > 4 && matches[4] != "" {
		sv.PreRelease = matches[4]
	}

	if len(matches) > 5 && matches[5] != "" {
		sv.BuildMeta = matches[5]
	}

	return sv, nil
}

// Compare compares two semantic versions
// Returns: -1 if sv < other, 0 if equal, 1 if sv > other
func (sv SemanticVersion) Compare(other SemanticVersion) int {
	// Compare major, minor, patch
	if sv.Major != other.Major {
		if sv.Major < other.Major {
			return -1
		}
		return 1
	}

	if sv.Minor != other.Minor {
		if sv.Minor < other.Minor {
			return -1
		}
		return 1
	}

	if sv.Patch != other.Patch {
		if sv.Patch < other.Patch {
			return -1
		}
		return 1
	}

	// Compare pre-release versions
	if sv.PreRelease == "" && other.PreRelease != "" {
		return 1 // Normal version has higher precedence than pre-release
	}
	if sv.PreRelease != "" && other.PreRelease == "" {
		return -1
	}
	if sv.PreRelease != "" && other.PreRelease != "" {
		return strings.Compare(sv.PreRelease, other.PreRelease)
	}

	return 0
}

// IsCompatible checks if this version is compatible with another version
// Compatible means same major version and this version >= other version
func (sv SemanticVersion) IsCompatible(other SemanticVersion) bool {
	if sv.Major != other.Major {
		return false
	}
	return sv.Compare(other) >= 0
}

// NextMajor returns the next major version (e.g., 1.2.3 -> 2.0.0)
func (sv SemanticVersion) NextMajor() SemanticVersion {
	return SemanticVersion{
		Major: sv.Major + 1,
		Minor: 0,
		Patch: 0,
	}
}

// NextMinor returns the next minor version (e.g., 1.2.3 -> 1.3.0)
func (sv SemanticVersion) NextMinor() SemanticVersion {
	return SemanticVersion{
		Major: sv.Major,
		Minor: sv.Minor + 1,
		Patch: 0,
	}
}

// NextPatch returns the next patch version (e.g., 1.2.3 -> 1.2.4)
func (sv SemanticVersion) NextPatch() SemanticVersion {
	return SemanticVersion{
		Major: sv.Major,
		Minor: sv.Minor,
		Patch: sv.Patch + 1,
	}
}

// VersionedWorkflow represents a workflow with semantic versioning
type VersionedWorkflow struct {
	Workflow
	SemanticVersion SemanticVersion  `yaml:"semantic_version" json:"semantic_version"`
	VersionTags     []string         `yaml:"version_tags,omitempty" json:"version_tags,omitempty"`
	Deprecated      bool             `yaml:"deprecated,omitempty" json:"deprecated,omitempty"`
	DeprecationNote string           `yaml:"deprecation_note,omitempty" json:"deprecation_note,omitempty"`
	Changelog       []ChangelogEntry `yaml:"changelog,omitempty" json:"changelog,omitempty"`
	// Publication is the stored passkey assertion that publishes this exact version. It
	// is set only by the publish ceremony and is not part of the canonical form it signs.
	Publication *Publication `yaml:"publication,omitempty" json:"publication,omitempty"`
	// PreapprovedForAutomation is the opt-in to unattended, grant-run use: the workflow
	// equivalent of the script header request. Every approval mode requires it, a
	// published version included: publishing lets people run the workflow, it does not
	// make it automation-runnable. It is part of the canonical form, so changing it
	// invalidates a Publication and a Signature made over the version.
	PreapprovedForAutomation bool `yaml:"preapproved_for_automation,omitempty" json:"preapproved_for_automation,omitempty"`
	// Signature is a detached signature over WorkflowSignatureMessage of the canonical
	// content hash, in the script signature format. It is how a git-synced version
	// carries its publisher's signature in signed mode. It cannot be part of the form
	// it signs, so it is excluded from the canonical form (canonicalExcludedFields).
	Signature *script.ScriptSignature `yaml:"signature,omitempty" json:"signature,omitempty"`
}

// WorkflowSignatureDomain is the fixed prefix of the message a workflow signature
// covers. Script signatures cover the raw script content with no prefix, so a
// signature made for one kind never verifies as the other.
const WorkflowSignatureDomain = "cfgms-workflow-signature-v1"

// WorkflowSignatureMessage returns the bytes a workflow signature covers: the
// domain prefix, a newline and the canonical content hash (CanonicalWorkflowHash).
func WorkflowSignatureMessage(contentHash string) []byte {
	return []byte(WorkflowSignatureDomain + "\n" + contentHash)
}

// Publication is the stored proof that an admin published one workflow version with a
// passkey tap. It holds the WebAuthn assertion and the ceremony coordinates (Nonce,
// ExpiresAt) needed to rebuild the signed envelope. It holds no public key: the only
// trust anchor is the credential registered to SignerAccountID, so a Publication can be
// re-verified at any time and is worthless without that registration.
//
// The binary fields are unpadded base64url. ExpiresAt bounds the publish ceremony only;
// it is never compared with the current time when a stored Publication is verified.
type Publication struct {
	ContentHash       string    `yaml:"content_hash" json:"content_hash"`
	Nonce             string    `yaml:"nonce" json:"nonce"`
	ExpiresAt         time.Time `yaml:"expires_at" json:"expires_at"`
	CredentialID      string    `yaml:"credential_id" json:"credential_id"`
	AuthenticatorData string    `yaml:"authenticator_data" json:"authenticator_data"`
	ClientDataJSON    string    `yaml:"client_data_json" json:"client_data_json"`
	Signature         string    `yaml:"signature" json:"signature"`
	SignerAccountID   string    `yaml:"signer_account_id" json:"signer_account_id"`
	SignedAt          time.Time `yaml:"signed_at" json:"signed_at"`
	// ScriptBindings are the library script versions the version's script steps
	// reference, each with the approval hash of the version it resolved to in the
	// workflow's tenant when the publisher tapped. They are part of the signed envelope
	// (PublicationEnvelope), so a changed, added or removed binding stops the
	// Publication verifying. A published script step runs only when its binding is here
	// and its library version still has that hash.
	ScriptBindings []ScriptBinding `yaml:"script_bindings,omitempty" json:"script_bindings,omitempty"`
	// WorkflowBindings are the workflows the version calls, at any depth of its
	// definition, each bound to the exact stored version and content hash it resolved
	// to in the workflow's tenant when the publisher tapped, with the hash of that
	// version's own workflow bindings (ResolveWorkflowBindings):
	// the highest version, not deprecated, whose own Publication verified then. They are part of the
	// signed envelope, so a changed, added or removed binding stops the Publication
	// verifying, and VerifyPublication also refuses a Publication whose bindings do not
	// name exactly the workflows the version calls.
	WorkflowBindings []WorkflowBinding `yaml:"workflow_bindings,omitempty" json:"workflow_bindings,omitempty"`
}

// ChangelogEntry represents a single changelog entry
type ChangelogEntry struct {
	Version     SemanticVersion `yaml:"version" json:"version"`
	Date        string          `yaml:"date" json:"date"`
	Description string          `yaml:"description" json:"description"`
	Changes     []Change        `yaml:"changes" json:"changes"`
	Author      string          `yaml:"author,omitempty" json:"author,omitempty"`
}

// Change represents a single change in a version
type Change struct {
	Type        ChangeType `yaml:"type" json:"type"`
	Description string     `yaml:"description" json:"description"`
	Breaking    bool       `yaml:"breaking,omitempty" json:"breaking,omitempty"`
}

// ChangeType defines the type of change
type ChangeType string

const (
	ChangeTypeAdded      ChangeType = "added"      // New features
	ChangeTypeChanged    ChangeType = "changed"    // Changes in existing functionality
	ChangeTypeDeprecated ChangeType = "deprecated" // Soon-to-be removed features
	ChangeTypeRemoved    ChangeType = "removed"    // Removed features
	ChangeTypeFixed      ChangeType = "fixed"      // Bug fixes
	ChangeTypeSecurity   ChangeType = "security"   // Security fixes
)

// VersionRange represents a version constraint (e.g., ">=1.0.0,<2.0.0")
type VersionRange struct {
	Min        *SemanticVersion `yaml:"min,omitempty" json:"min,omitempty"`
	Max        *SemanticVersion `yaml:"max,omitempty" json:"max,omitempty"`
	IncludeMin bool             `yaml:"include_min" json:"include_min"`
	IncludeMax bool             `yaml:"include_max" json:"include_max"`
	Exact      *SemanticVersion `yaml:"exact,omitempty" json:"exact,omitempty"`
}

// ParseVersionRange parses a version range string
func ParseVersionRange(rangeStr string) (*VersionRange, error) {
	// Handle exact version (e.g., "1.2.3")
	if !strings.ContainsAny(rangeStr, "<>=,") {
		version, err := ParseSemanticVersion(rangeStr)
		if err != nil {
			return nil, err
		}
		return &VersionRange{Exact: version}, nil
	}

	// Handle range constraints (simplified implementation)
	// This could be extended to support more complex range syntax
	vr := &VersionRange{
		IncludeMin: true,
		IncludeMax: false,
	}

	// Split by comma for multiple constraints
	constraints := strings.Split(rangeStr, ",")
	for _, constraint := range constraints {
		constraint = strings.TrimSpace(constraint)

		if strings.HasPrefix(constraint, ">=") {
			version, err := ParseSemanticVersion(strings.TrimSpace(constraint[2:]))
			if err != nil {
				return nil, err
			}
			vr.Min = version
			vr.IncludeMin = true
		} else if strings.HasPrefix(constraint, ">") {
			version, err := ParseSemanticVersion(strings.TrimSpace(constraint[1:]))
			if err != nil {
				return nil, err
			}
			vr.Min = version
			vr.IncludeMin = false
		} else if strings.HasPrefix(constraint, "<=") {
			version, err := ParseSemanticVersion(strings.TrimSpace(constraint[2:]))
			if err != nil {
				return nil, err
			}
			vr.Max = version
			vr.IncludeMax = true
		} else if strings.HasPrefix(constraint, "<") {
			version, err := ParseSemanticVersion(strings.TrimSpace(constraint[1:]))
			if err != nil {
				return nil, err
			}
			vr.Max = version
			vr.IncludeMax = false
		}
	}

	return vr, nil
}

// Satisfies checks if a version satisfies this range
func (vr *VersionRange) Satisfies(version SemanticVersion) bool {
	// Exact version match
	if vr.Exact != nil {
		return version.Compare(*vr.Exact) == 0
	}

	// Check minimum version
	if vr.Min != nil {
		comparison := version.Compare(*vr.Min)
		if comparison < 0 || (!vr.IncludeMin && comparison == 0) {
			return false
		}
	}

	// Check maximum version
	if vr.Max != nil {
		comparison := version.Compare(*vr.Max)
		if comparison > 0 || (!vr.IncludeMax && comparison == 0) {
			return false
		}
	}

	return true
}

// String returns the string representation of the version range
func (vr *VersionRange) String() string {
	if vr.Exact != nil {
		return vr.Exact.String()
	}

	var parts []string
	if vr.Min != nil {
		if vr.IncludeMin {
			parts = append(parts, ">="+vr.Min.String())
		} else {
			parts = append(parts, ">"+vr.Min.String())
		}
	}
	if vr.Max != nil {
		if vr.IncludeMax {
			parts = append(parts, "<="+vr.Max.String())
		} else {
			parts = append(parts, "<"+vr.Max.String())
		}
	}

	return strings.Join(parts, ",")
}

// ValidateVersionUpgrade validates that a version upgrade is valid
func ValidateVersionUpgrade(from, to SemanticVersion) error {
	comparison := to.Compare(from)
	if comparison <= 0 {
		return errors.New("new version must be greater than current version")
	}

	// Check for valid semantic version upgrades
	if to.Major > from.Major {
		// Major version upgrade - any change is allowed
		return nil
	}

	if to.Major == from.Major && to.Minor > from.Minor {
		// Minor version upgrade - patch should be 0 for clean minor upgrade
		if to.Patch != 0 {
			return fmt.Errorf("minor version upgrade should reset patch to 0, got %d", to.Patch)
		}
		return nil
	}

	if to.Major == from.Major && to.Minor == from.Minor && to.Patch > from.Patch {
		// Patch version upgrade - valid
		return nil
	}

	return errors.New("invalid version upgrade sequence")
}

// SavedVersion is the version the controller saves for a create or update request
// that describes wf: only the fields such a request carries, the version defaulted to
// 1.0.0 when wf names none. The controller builds the stored version with it, and a
// client computes the content hash of what it saved from it (CanonicalWorkflowHash),
// so it can tell that a stored version holds exactly what it posted.
func SavedVersion(wf Workflow, preapprovedForAutomation bool) (*VersionedWorkflow, error) {
	version := wf.Version
	if version == "" {
		version = "1.0.0"
	}
	semver, err := ParseSemanticVersion(version)
	if err != nil {
		return nil, err
	}
	return &VersionedWorkflow{
		Workflow: Workflow{
			Name:           wf.Name,
			Description:    wf.Description,
			Version:        version,
			Steps:          wf.Steps,
			Variables:      wf.Variables,
			Inputs:         wf.Inputs,
			Timeout:        wf.Timeout,
			OnFailure:      wf.OnFailure,
			ErrorWorkflows: wf.ErrorWorkflows,
		},
		SemanticVersion:          *semver,
		PreapprovedForAutomation: preapprovedForAutomation,
	}, nil
}
