// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
)

// binaryArtifactVerifyFunc verifies a publisher signature over the canonical message of one
// binary artifact kind and the coordinates the controller derived itself.
type binaryArtifactVerifyFunc func(contentHash, version, platform, arch string, sig bundle.BundleSignature, store trust.TrustStore) error

// binaryArtifactKind describes one published, approved and steward-downloaded binary
// kind. The steward binary and the launcher (ADR-013 Amendment 1) share every handler
// and differ only in these values, so a signature, a blob or an approval of one kind
// never stands for the other.
type binaryArtifactKind struct {
	// blobNamespace is the blob namespace the bytes live under.
	blobNamespace string
	// approvalKind is the Kind of the approval record; "" is a steward binary.
	approvalKind string
	// approvalKeyPrefix starts the config key name of an approval record.
	approvalKeyPrefix string
	// verify checks the publisher signature over this kind's canonical message.
	verify binaryArtifactVerifyFunc
	// auditResource is the audit resource type of the approval events.
	auditResource string
	// auditApprove and auditAutoApproved are the audit actions of the approve route and
	// of the approval the rollout credential's publish records.
	auditApprove      string
	auditAutoApproved string
	// downloadCachePrefix starts the public download cache key.
	downloadCachePrefix string
	// downloadFilePrefix starts the served file name.
	downloadFilePrefix string
	// publishGateRoute is the fixed route string the unattended-rollout gate audits.
	publishGateRoute string
	// noun is the lower-case name used in log lines; title is the capitalized form
	// used in error messages.
	noun  string
	title string
}

var (
	stewardBinaryKind = binaryArtifactKind{
		blobNamespace:       "steward-binaries",
		approvalKind:        "",
		approvalKeyPrefix:   "binary-",
		verify:              trust.VerifyStewardBinarySignature,
		auditResource:       "steward_binary",
		auditApprove:        auditActionStewardBinaryApprove,
		auditAutoApproved:   auditActionStewardBinaryAutoApproved,
		downloadCachePrefix: "steward/",
		downloadFilePrefix:  "cfgms-steward-",
		publishGateRoute:    gateRoutePublishBinary,
		noun:                "steward binary",
		title:               "Steward binary",
	}
	launcherKind = binaryArtifactKind{
		blobNamespace:       "launchers",
		approvalKind:        approvalKindLauncher,
		approvalKeyPrefix:   "launcher-",
		verify:              trust.VerifyLauncherSignature,
		auditResource:       "launcher",
		auditApprove:        auditActionLauncherApprove,
		auditAutoApproved:   auditActionLauncherAutoApproved,
		downloadCachePrefix: "launcher/",
		downloadFilePrefix:  "cfgms-launcher-",
		publishGateRoute:    gateRoutePublishLauncher,
		noun:                "launcher",
		title:               "Launcher",
	}
)

// approvalKindLauncher is the Kind of a launcher approval record.
const approvalKindLauncher = "launcher"

const (
	// auditActionLauncherApprove is the audit action of the launcher approve route.
	auditActionLauncherApprove = "launcher.approve"
	// auditActionLauncherAutoApproved is the audit action of the approval recorded for a
	// launcher published by the rollout credential.
	auditActionLauncherAutoApproved = "launcher_auto_approved"
)

// blobKey builds the blob key of one release of this kind. The name must not contain
// "/" - the filesystem provider rejects path separators.
func (k binaryArtifactKind) blobKey(tenantID, version, platform, arch string) blob.BlobKey {
	return blob.BlobKey{
		TenantID:  tenantID,
		Namespace: k.blobNamespace,
		Name:      version + "-" + platform + "-" + arch,
	}
}

func (k binaryArtifactKind) downloadCacheKey(tenantID, version, platform, arch string) string {
	return k.downloadCachePrefix + tenantID + "/" + version + "/" + platform + "/" + arch
}
