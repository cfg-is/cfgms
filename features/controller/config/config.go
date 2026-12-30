// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	moduleGitSource "github.com/cfgis/cfgms/features/controller/modules/sources/git"
	loggingPkg "github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/session"
)

// envVarPattern matches ${VAR} patterns without defaults
// It excludes ${VAR:-default} and ${VAR:=default} patterns
var envVarPattern = regexp.MustCompile(`\$\{([^}:]+)\}`)

// ringNamePattern validates deployment ring names:
// lowercase letter followed by up to 31 lowercase letters, digits, or hyphens.
var ringNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// DefaultRingNames is the ordered default deployment ring set applied when
// deployment_rings is absent from controller config.
var DefaultRingNames = []string{"pre-release", "early", "default", "stable"}

// DefaultFallbackRing is the ring used when a steward has no or invalid
// deployment_ring DNA attribute and no explicit fallback_ring is configured.
const DefaultFallbackRing = "default"

// RingSpec defines a single deployment ring within the ordered ring set.
type RingSpec struct {
	// Name is the ring identifier matched against the deployment_ring DNA attribute.
	// Must match ^[a-z][a-z0-9-]{0,31}$.
	Name string `yaml:"name"`

	// DesiredVersion is the target steward binary version for this ring (e.g. "v0.5.21").
	// When non-empty, overrides any tenant-path desired_version for stewards in this ring.
	// Empty means no ring-level version override applies.
	DesiredVersion string `yaml:"desired_version,omitempty"`

	// Soak is the minimum time a version must run in this ring before Story S3 advances it.
	// Declared here to avoid a second structural migration when S3 adds the rollout workflow.
	Soak Duration `yaml:"soak,omitempty"`

	// HaltThreshold is the error-rate (0.0–1.0) above which S3 halts promotion.
	// Declared here to avoid a second structural migration when S3 adds the rollout workflow.
	HaltThreshold float64 `yaml:"halt_threshold,omitempty"`

	// ConcurrencyLimit caps simultaneous steward upgrades in this ring.
	// Declared here to avoid a second structural migration when S3 adds the rollout workflow.
	ConcurrencyLimit int `yaml:"concurrency_limit,omitempty"`
}

// DeploymentRingConfig holds the ordered set of deployment rings and fallback policy.
// It is a controller-global governance object; individual tenant configs carry only
// desired_version (from the inheritance resolver or ring resolution).
type DeploymentRingConfig struct {
	// Rings is the ordered list of ring specs. Earlier rings receive updates first.
	Rings []RingSpec `yaml:"rings,omitempty"`

	// FallbackRing is the ring name used when a steward has no or invalid
	// deployment_ring DNA attribute. Must be a declared ring name.
	// Defaults to "default" when empty.
	FallbackRing string `yaml:"fallback_ring,omitempty"`
}

// DefaultDeploymentRingConfig returns the default four-ring configuration with
// empty desired_version fields (no version override until the operator sets one).
func DefaultDeploymentRingConfig() DeploymentRingConfig {
	rings := make([]RingSpec, len(DefaultRingNames))
	for i, name := range DefaultRingNames {
		rings[i] = RingSpec{Name: name}
	}
	return DeploymentRingConfig{
		Rings:        rings,
		FallbackRing: DefaultFallbackRing,
	}
}

// ValidateDeploymentRingConfig validates a DeploymentRingConfig for controller startup.
// Returns nil when rings is the zero value (absent in config — defaults apply).
func ValidateDeploymentRingConfig(rc DeploymentRingConfig) error {
	seen := make(map[string]struct{}, len(rc.Rings))
	for i, ring := range rc.Rings {
		if ring.Name == "" {
			return fmt.Errorf("deployment_rings.rings[%d]: name must not be empty", i)
		}
		if !ringNamePattern.MatchString(ring.Name) {
			return fmt.Errorf("deployment_rings.rings[%d]: name %q must match ^[a-z][a-z0-9-]{0,31}$", i, ring.Name)
		}
		if _, dup := seen[ring.Name]; dup {
			return fmt.Errorf("deployment_rings.rings[%d]: duplicate ring name %q", i, ring.Name)
		}
		seen[ring.Name] = struct{}{}
	}
	if rc.FallbackRing != "" {
		if _, ok := seen[rc.FallbackRing]; !ok {
			return fmt.Errorf("deployment_rings.fallback_ring: %q is not a declared ring name", rc.FallbackRing)
		}
	}
	return nil
}

// envVarWithDefaultPattern matches ${VAR:-default} and ${VAR:=default} patterns
var envVarWithDefaultPattern = regexp.MustCompile(`\$\{([^}:]+):-([^}]*)\}`)

// EnvFileSuffix is appended to an environment variable's name to name the
// companion variable that holds a *path* to the value instead of the value
// itself: ${CFGMS_STORAGE_DB_PASSWORD} resolves from CFGMS_STORAGE_DB_PASSWORD
// when that is set, and otherwise from the file named by
// CFGMS_STORAGE_DB_PASSWORD_FILE.
//
// This is what lets a secret reach the controller without ever entering the
// process environment. systemd's LoadCredentialEncrypted= decrypts a sealed
// blob into a per-invocation tmpfs under /run/credentials/<unit>/ and the unit
// carries only Environment=<VAR>_FILE=%d/<credential-name> — a path, not a
// secret. The environment of a running process is readable through
// /proc/<pid>/environ and is inherited by every child it spawns; the
// credentials directory is neither (ADR-030).
const EnvFileSuffix = "_FILE"

// ResolveEnvValue is the exported entry point for resolveEnvValue, for callers
// outside this package that need the same <VAR>/<VAR>_FILE resolution — e.g.
// pkg/fleet/storage's DNA database connection secret, which is not itself
// part of the ${VAR} config-file templating this package otherwise owns.
func ResolveEnvValue(name string) (string, bool, error) {
	return resolveEnvValue(name)
}

// resolveEnvValue returns the value of the named environment variable,
// falling back to the contents of the file named by <name>_FILE.
//
// The direct variable wins when both are set, so an operator can always
// override a file-delivered value. A trailing newline is stripped: writing a
// secret with `echo` is common enough that carrying the newline into a
// password or HMAC key would be a confusing failure.
func resolveEnvValue(name string) (string, bool, error) {
	if value, exists := os.LookupEnv(name); exists {
		return value, true, nil
	}

	path, exists := os.LookupEnv(name + EnvFileSuffix)
	if !exists || strings.TrimSpace(path) == "" {
		return "", false, nil
	}

	// #nosec G703 -- this path is a process-start configuration value supplied
	// by the operator's systemd unit (Environment=<VAR>_FILE=%d/...), the same
	// trust class as the config file path itself; it is not request data. The
	// checks immediately below constrain what may be read through it.
	info, err := os.Lstat(path)
	if err != nil {
		return "", false, fmt.Errorf("%s%s references %s: %w", name, EnvFileSuffix, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("%s%s references %s: symlinks are not accepted for secret material", name, EnvFileSuffix, path)
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s%s references %s: not a regular file", name, EnvFileSuffix, path)
	}
	// Group read is expected — systemd exposes credentials at mode 0440 with a
	// POSIX ACL scoping access to the single unit invocation. World access
	// never is. Windows is exempt for the same reason pkg/secrets/providers/sops
	// exempts it: the POSIX permission bits Go reports there are synthesised
	// from the read-only attribute and say nothing about the real ACL.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o007 != 0 {
		return "", false, fmt.Errorf("%s%s references %s: file is world-accessible (mode %04o); secret files must not be readable by other users",
			name, EnvFileSuffix, path, info.Mode().Perm())
	}

	// #nosec G304,G703 -- path comes from the operator-controlled unit
	// environment, the documented delivery channel for credential material, and
	// has just been lstat-validated as a private, regular, non-symlink file.
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, fmt.Errorf("%s%s references %s: %w", name, EnvFileSuffix, path, err)
	}

	return strings.TrimRight(string(data), "\r\n"), true, nil
}

// validateEnvVars checks that all referenced environment variables (without defaults) are set.
// This provides fail-safe behavior: if a config references ${VAR} and VAR is not set,
// the application fails fast instead of silently using an empty value.
//
// A variable is "set" when either the variable itself or its <VAR>_FILE
// companion resolves (see resolveEnvValue). An unreadable or world-accessible
// <VAR>_FILE is an error rather than a miss — silently falling through to
// "missing" would hide a misconfigured credential behind a confusing message.
func validateEnvVars(content string) error {
	matches := envVarPattern.FindAllStringSubmatch(content, -1)
	var missing []string

	for _, match := range matches {
		if len(match) < 2 {
			continue
		}
		varName := match[1]
		_, exists, err := resolveEnvValue(varName)
		if err != nil {
			return err
		}
		if !exists {
			missing = append(missing, varName)
		}
	}

	if len(missing) > 0 {
		return fmt.Errorf("missing required environment variables: %v (use ${VAR:-default} syntax to provide defaults, or deliver the value via <VAR>%s)", missing, EnvFileSuffix)
	}

	return nil
}

// expandEnvWithDefaults expands environment variables with support for ${VAR:-default} syntax.
// This extends Go's os.ExpandEnv to support shell-style defaults and <VAR>_FILE
// indirection.
func expandEnvWithDefaults(content string) (string, error) {
	var resolveErr error

	resolve := func(varName string) (string, bool) {
		value, exists, err := resolveEnvValue(varName)
		if err != nil && resolveErr == nil {
			resolveErr = err
		}
		return value, exists
	}

	// First, expand ${VAR:-default} patterns
	result := envVarWithDefaultPattern.ReplaceAllStringFunc(content, func(match string) string {
		parts := envVarWithDefaultPattern.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		varName := parts[1]
		defaultValue := parts[2]
		if value, exists := resolve(varName); exists {
			return value
		}
		return defaultValue
	})

	// Then expand remaining ${VAR} and $VAR patterns, matching os.ExpandEnv's
	// syntax but resolving through <VAR>_FILE as well.
	expanded := os.Expand(result, func(varName string) string {
		value, _ := resolve(varName)
		return value
	})

	if resolveErr != nil {
		return "", resolveErr
	}
	return expanded, nil
}

// BlobStorageConfig holds configuration for the blob storage backend (Issue #1702).
type BlobStorageConfig struct {
	// Root is the filesystem directory where installer artifacts are stored.
	// Defaults to <DataDir>/installers when not explicitly set.
	Root string `yaml:"root"`
}

const (
	SecurityProfileDevelopment = "development"
	SecurityProfileTest        = "test"
	SecurityProfilePublicBeta  = "public-beta"
)

// ExecutionSecurityConfig controls security requirements for controller-issued
// execution commands.
type ExecutionSecurityConfig struct {
	// RequireSignedAdhoc requires both the operator's inline-content signature
	// and the controller's signed command envelope for every ad-hoc execution.
	RequireSignedAdhoc bool `yaml:"require_signed_adhoc"`
}

// WebAuthnConfig holds the WebAuthn relying-party settings the controller uses for
// browser passkey login and passkey step-up (Issue #3713). There is no default: an
// absent or empty RPID leaves the passkey endpoints answering 503, exactly as before
// this config block existed — a plausible-looking fallback identifier would make a
// phishing-resistant authenticator verify against the wrong origin.
type WebAuthnConfig struct {
	// RPID is the relying-party identifier: the controller's effective domain
	// (e.g. "cfgms.example.com"). Must not include a scheme or port.
	RPID string `yaml:"rp_id"`

	// RPDisplayName is the human-readable name shown by the authenticator/browser
	// during the ceremony. Defaults to RPID when empty.
	RPDisplayName string `yaml:"rp_display_name,omitempty"`

	// RPOrigins lists the fully qualified origins permitted to complete a WebAuthn
	// ceremony against this relying party (e.g. "https://cfgms.example.com").
	// Required and must be HTTPS when RPID is set — see ValidateWebAuthn.
	RPOrigins []string `yaml:"rp_origins,omitempty"`

	// AllowSoftwareAuthenticators names the tenants whose accounts may register a
	// CFGMS software authenticator (ADR-021 Amendment 10). Absent or empty means
	// off. It lives only here: tenant metadata is API-writable, so it is not a
	// place an administrator account could widen its own policy.
	AllowSoftwareAuthenticators *AllowSoftwareAuthenticatorsConfig `yaml:"allow_software_authenticators,omitempty"`
}

// AllowSoftwareAuthenticatorsConfig is the webauthn.allow_software_authenticators
// block (Issue #6140).
type AllowSoftwareAuthenticatorsConfig struct {
	// Tenants lists tenant IDs, matched exactly: a listed tenant does not cover its
	// child tenants. The root tenant is never permitted, whether or not it is listed.
	Tenants []string `yaml:"tenants,omitempty"`

	// RootAgentAccounts permits a CFGMS software authenticator for a dedicated
	// root-scope agent account (Issue #6225, ADR-021 Amendment 11). Default false;
	// absent means off. Like Tenants it has no API writer: changing it is an edit of
	// controller.cfg on the controller host and a restart. It does not by itself mark
	// any account; the account flag does, and the account must also meet the root
	// agent conditions in ADR-021 Amendment 11.
	RootAgentAccounts bool `yaml:"root_agent_accounts,omitempty"`

	// RootAgentTPMRoots lists PEM files holding the TPM manufacturer endorsement-key
	// root and intermediate CA certificates the controller trusts (Issue #6227,
	// ADR-021 Amendment 12). A root-scope agent account's software authenticator must
	// carry TPM attestation whose endorsement certificate chains to one of them. The
	// controller ships none: the operator obtains each from the manufacturer and
	// verifies it out of band. Empty means every root agent registration is refused.
	// Like Tenants it has no API writer: change it by editing controller.cfg and
	// restarting.
	RootAgentTPMRoots []string `yaml:"root_agent_tpm_roots,omitempty"`

	// RootAgentX509OperatorProof allows an X.509 operator proof (an operator payload
	// signed with a certificate) whose certificate is bound to a root agent account: a
	// root-scope account carrying the software-authenticator flag (Issue #7215). Default
	// false; absent means off, and the controller refuses such a proof because the
	// certificate's key is not TPM-attested (ADR-021 Amendment 12). Meant for a test
	// cluster that an agent session runs. Like Tenants it has no API writer: change it
	// by editing controller.cfg and restarting.
	RootAgentX509OperatorProof bool `yaml:"root_agent_x509_operator_proof,omitempty"`
}

// SoftwareAuthenticatorRootAgentTPMRoots returns the configured TPM root PEM file
// paths (webauthn.allow_software_authenticators.root_agent_tpm_roots), nil when the
// block is absent.
func (c *Config) SoftwareAuthenticatorRootAgentTPMRoots() []string {
	if c == nil || c.WebAuthn == nil || c.WebAuthn.AllowSoftwareAuthenticators == nil {
		return nil
	}
	return c.WebAuthn.AllowSoftwareAuthenticators.RootAgentTPMRoots
}

// SoftwareAuthenticatorRootAgentAccounts reports
// webauthn.allow_software_authenticators.root_agent_accounts; false when the block is
// absent.
func (c *Config) SoftwareAuthenticatorRootAgentAccounts() bool {
	if c == nil || c.WebAuthn == nil || c.WebAuthn.AllowSoftwareAuthenticators == nil {
		return false
	}
	return c.WebAuthn.AllowSoftwareAuthenticators.RootAgentAccounts
}

// SoftwareAuthenticatorRootAgentX509OperatorProof reports
// webauthn.allow_software_authenticators.root_agent_x509_operator_proof; false when the
// block is absent.
func (c *Config) SoftwareAuthenticatorRootAgentX509OperatorProof() bool {
	if c == nil || c.WebAuthn == nil || c.WebAuthn.AllowSoftwareAuthenticators == nil {
		return false
	}
	return c.WebAuthn.AllowSoftwareAuthenticators.RootAgentX509OperatorProof
}

// SoftwareAuthenticatorTenants returns the configured software-authenticator tenant
// list, nil when the block is absent.
func (c *Config) SoftwareAuthenticatorTenants() []string {
	if c == nil || c.WebAuthn == nil || c.WebAuthn.AllowSoftwareAuthenticators == nil {
		return nil
	}
	return c.WebAuthn.AllowSoftwareAuthenticators.Tenants
}

// validateSoftwareAuthenticatorTenants refuses a blank or whitespace-padded entry
// in webauthn.allow_software_authenticators.tenants (Issue #6140).
func (c *Config) validateSoftwareAuthenticatorTenants() error {
	for i, tenantID := range c.SoftwareAuthenticatorTenants() {
		if strings.TrimSpace(tenantID) == "" {
			return fmt.Errorf("webauthn.allow_software_authenticators.tenants[%d] must not be empty", i)
		}
		if tenantID != strings.TrimSpace(tenantID) {
			return fmt.Errorf("webauthn.allow_software_authenticators.tenants[%d]: tenant ID %q must not have surrounding whitespace", i, tenantID)
		}
	}
	return nil
}

// ValidateWebAuthn enforces the WebAuthn relying-party configuration contract at
// controller startup: unset is always valid (endpoints stay 503); once RPID is set,
// at least one origin is required and every origin must be HTTPS. There is no
// local-development bypass — a plausible-looking insecure default here would make a
// phishing-resistant authenticator verify against the wrong origin (Issue #3713).
// The software-authenticator tenant list is validated whether or not a relying
// party is configured: an empty or absent list is valid and means off, and an
// entry that is blank or padded with whitespace is refused (Issue #6140).
func (c *Config) ValidateWebAuthn() error {
	if err := c.validateSoftwareAuthenticatorTenants(); err != nil {
		return err
	}
	if c.WebAuthn == nil || c.WebAuthn.RPID == "" {
		if c.WebAuthn != nil && len(c.WebAuthn.RPOrigins) > 0 {
			return fmt.Errorf("webauthn.rp_id must be set when webauthn.rp_origins is provided")
		}
		return nil
	}
	if len(c.WebAuthn.RPOrigins) == 0 {
		return fmt.Errorf("webauthn.rp_origins must not be empty when webauthn.rp_id is set")
	}
	for _, origin := range c.WebAuthn.RPOrigins {
		if !strings.HasPrefix(origin, "https://") {
			return fmt.Errorf("webauthn.rp_origins: origin %q must use https", origin)
		}
	}
	return nil
}

// Email TLS modes accepted by NotificationsConfig.Email.TLSMode.
const (
	EmailTLSModeStartTLS    = "starttls"
	EmailTLSModeImplicitTLS = "implicit_tls"
)

// NotificationsConfig holds outbound notification settings (Issue #4710).
type NotificationsConfig struct {
	// Email configures controller-wide email delivery. Absent, or with an empty
	// host, means email is not configured and the controller starts normally.
	Email *EmailConfig `yaml:"email,omitempty"`
}

// EmailConfig holds the non-secret SMTP settings. The SMTP password is never a
// config field: it is written through PUT /api/v1/notifications/email/credential
// and held in the controller's secret store under CredentialSecretRef.
type EmailConfig struct {
	// Provider names the notification provider. Only "smtp" exists; empty means "smtp".
	Provider string `yaml:"provider,omitempty"`
	// Host is the SMTP server host name. Empty means email is not configured.
	Host string `yaml:"host,omitempty"`
	// Port defaults from TLSMode (587 starttls, 465 implicit_tls) when zero.
	Port int `yaml:"port,omitempty"`
	// From is the sender address. Required when Host is set.
	From string `yaml:"from,omitempty"`
	// Username is the SMTP authentication user. Optional.
	Username string `yaml:"username,omitempty"`
	// TLSMode is "starttls" (default) or "implicit_tls". There is no plaintext mode.
	TLSMode string `yaml:"tls_mode,omitempty"`
	// CredentialSecretRef is the pkg/secrets key holding the SMTP password.
	// Required when Host is set.
	CredentialSecretRef string `yaml:"password_secret_key,omitempty"`
}

// EmailProvider returns the configured provider name, defaulting to "smtp".
func (e *EmailConfig) EmailProvider() string {
	if e == nil || e.Provider == "" {
		return "smtp"
	}
	return e.Provider
}

// EffectiveTLSMode returns TLSMode, defaulting to starttls.
func (e *EmailConfig) EffectiveTLSMode() string {
	if e == nil || e.TLSMode == "" {
		return EmailTLSModeStartTLS
	}
	return e.TLSMode
}

// Configured reports whether the non-secret settings are complete enough to
// attempt email delivery. It does not say whether a credential is stored.
func (e *EmailConfig) Configured() bool {
	return e != nil && e.Host != "" && e.From != "" && e.CredentialSecretRef != ""
}

// ValidateNotifications enforces the notifications.email contract at startup:
// an absent block or empty host is valid (email not configured); tls_mode and
// provider must be known values; a configured host needs from and
// password_secret_key.
func (c *Config) ValidateNotifications() error {
	if c.Notifications == nil || c.Notifications.Email == nil {
		return nil
	}
	e := c.Notifications.Email
	switch e.TLSMode {
	case "", EmailTLSModeStartTLS, EmailTLSModeImplicitTLS:
	default:
		return fmt.Errorf("notifications.email.tls_mode %q is invalid: must be %q or %q",
			e.TLSMode, EmailTLSModeStartTLS, EmailTLSModeImplicitTLS)
	}
	if e.Provider != "" && e.Provider != "smtp" {
		return fmt.Errorf("notifications.email.provider %q is invalid: only \"smtp\" is supported", e.Provider)
	}
	if e.Port < 0 || e.Port > 65535 {
		return fmt.Errorf("notifications.email.port %d is out of range", e.Port)
	}
	if e.Host == "" {
		return nil
	}
	if e.From == "" {
		return fmt.Errorf("notifications.email.from must be set when notifications.email.host is set")
	}
	if e.CredentialSecretRef == "" {
		return fmt.Errorf("notifications.email.password_secret_key must be set when notifications.email.host is set")
	}
	return nil
}

// TenantAdminConfig holds global tenant-administration policy settings (ADR-027, Issue #3182).
type TenantAdminConfig struct {
	// DeleteHoldPeriod is the minimum time between RequestTenantDeletion and
	// ApproveTenantDeletion. Defaults to 720h (30 days) when absent.
	DeleteHoldPeriod Duration `yaml:"delete_hold_period,omitempty"`

	// DeleteRequiresDualControl controls whether the operator who requested a
	// tenant deletion may also approve it. Defaults to true (dual-control required).
	DeleteRequiresDualControl *bool `yaml:"delete_requires_dual_control,omitempty"`

	// BreakGlassRequiresSecondApprover controls whether a tenant-crossing break-glass
	// invocation is created pending until a different root-scoped principal approves it
	// (ADR-025). Defaults to false (the invocation is active at once).
	BreakGlassRequiresSecondApprover *bool `yaml:"break_glass_requires_second_approver,omitempty"`
}

// GetDeleteHoldPeriod returns the configured hold period, defaulting to 30 days.
func (c *TenantAdminConfig) GetDeleteHoldPeriod() time.Duration {
	if c == nil || time.Duration(c.DeleteHoldPeriod) == 0 {
		return 30 * 24 * time.Hour // 720h default
	}
	return time.Duration(c.DeleteHoldPeriod)
}

// GetDeleteRequiresDualControl returns whether dual-control is required, defaulting to true.
func (c *TenantAdminConfig) GetDeleteRequiresDualControl() bool {
	if c == nil || c.DeleteRequiresDualControl == nil {
		return true
	}
	return *c.DeleteRequiresDualControl
}

// GetBreakGlassRequiresSecondApprover returns whether break-glass needs a second approver,
// defaulting to false.
func (c *TenantAdminConfig) GetBreakGlassRequiresSecondApprover() bool {
	if c == nil || c.BreakGlassRequiresSecondApprover == nil {
		return false
	}
	return *c.BreakGlassRequiresSecondApprover
}

// DefaultStewardBinaryDownloadMaxConcurrent is the per-node cap on concurrent steward binary downloads when steward_binary_download.max_concurrent is absent.
const DefaultStewardBinaryDownloadMaxConcurrent = 256

// StewardBinaryDownloadConfig sizes the steward-authenticated binary download route.
type StewardBinaryDownloadConfig struct {
	// MaxConcurrent caps the downloads in flight on this controller node. It is a
	// pointer so that an explicit 0 is refused instead of read as absent.
	MaxConcurrent *int `yaml:"max_concurrent,omitempty"`
}

// GetMaxConcurrent returns the configured per-node cap, defaulting to DefaultStewardBinaryDownloadMaxConcurrent.
func (c *StewardBinaryDownloadConfig) GetMaxConcurrent() int {
	if c == nil || c.MaxConcurrent == nil {
		return DefaultStewardBinaryDownloadMaxConcurrent
	}
	return *c.MaxConcurrent
}

// ValidateStewardBinaryDownload refuses a steward_binary_download.max_concurrent below 1.
func (c *Config) ValidateStewardBinaryDownload() error {
	if c.StewardBinaryDownload == nil || c.StewardBinaryDownload.MaxConcurrent == nil {
		return nil
	}
	if n := *c.StewardBinaryDownload.MaxConcurrent; n < 1 {
		return fmt.Errorf("steward_binary_download.max_concurrent must be at least 1, got %d", n)
	}
	return nil
}

// Config holds the controller configuration
type Config struct {
	// SecurityProfile selects deployment security invariants. Public-beta is a
	// fail-closed production profile; development and test are explicit,
	// non-public profiles.
	SecurityProfile string `yaml:"security_profile"`

	// Execution contains controller-issued execution security policy.
	Execution ExecutionSecurityConfig `yaml:"execution"`

	// SessionKeyAlgorithms is the allowlist of device key algorithms a session may be
	// bound with (ADR-014 Amendment 1, A1.5): "ES384" and "ES256". Unset means both. A
	// session bound with an algorithm that is removed from the list is refused at once.
	// An unknown name, or an empty list, fails start-up. Environment override:
	// CFGMS_SESSION_KEY_ALGORITHMS (comma-separated).
	SessionKeyAlgorithms []string `yaml:"session_key_algorithms,omitempty"`

	// Controller listen address
	ListenAddr string `yaml:"listen_addr"`

	// MetricsListenAddr is the dedicated HTTPS listener for product metrics.
	// It is intentionally required rather than defaulted: operators must choose
	// an explicit loopback or private IP address and a fixed port.
	MetricsListenAddr string `yaml:"metrics_listen_addr"`

	// InternalListenAddr is the private HTTPS listener used only for
	// controller-to-controller Raft traffic in cluster mode. It must bind a
	// loopback or private IP address and must never be Internet-published.
	InternalListenAddr string `yaml:"internal_listen_addr,omitempty"`

	// InternalDeliveryListenAddr is the private gRPC listener for the internal
	// controller-to-controller delivery service (ADR-031 Decision 3, Issue
	// #3764) — the first inter-node RPC other than Raft's own transport. It is
	// mTLS-secured with the same certificate infrastructure as
	// InternalListenAddr (the HA peer CA) but binds a separate port: gRPC
	// requires ownership of its listener's connections, so it cannot share
	// InternalListenAddr's plain-HTTP Raft listener. Like InternalListenAddr it
	// must bind a loopback or private IP address and must never be
	// Internet-published.
	InternalDeliveryListenAddr string `yaml:"internal_delivery_listen_addr,omitempty"`

	// External URL for controller API callbacks (used by scripts and external integrations)
	ExternalURL string `yaml:"external_url"`

	// Path to TLS certificates (legacy support)
	CertPath string `yaml:"cert_path"`

	// Data directory
	DataDir string `yaml:"data_dir"`

	// Log level (debug, info, warn, error)
	LogLevel string `yaml:"log_level"`

	// Certificate management configuration
	Certificate *CertificateConfig `yaml:"certificate"`

	// Storage configuration for global storage provider system
	Storage *StorageConfig `yaml:"storage"`

	// Audit selects the audit sink (ADR-033). Nil or empty Sink resolves to
	// AuditSinkLocal — zero extra infrastructure required.
	Audit *AuditSinkConfig `yaml:"audit,omitempty"`

	// Logging configuration for global logging provider system
	Logging *LoggingConfig `yaml:"logging"`

	// Transport is the unified, protocol-agnostic transport configuration.
	Transport *TransportConfig `yaml:"transport"`

	// Registration holds registration approval workflow settings.
	// When nil or when Workflow is empty and no custom workflow exists in the store,
	// the controller seeds the built-in "auto-approve" workflow (Issue #1527).
	Registration *RegistrationConfig `yaml:"registration,omitempty"`

	// AdminBundlePath is the path where --init writes the admin credential bundle.
	// Default: /etc/cfgms/admin.bundle.yaml (Linux) or %ProgramData%\cfgms\admin.bundle.yaml (Windows).
	// Mode 0600, daemon-user-owned. Contains the admin mTLS cert, key, CA, and controller URL.
	AdminBundlePath string `yaml:"admin_bundle_path,omitempty"`

	// BlobStorage configures the blob storage backend for installer artifacts (Issue #1702).
	BlobStorage BlobStorageConfig `yaml:"blob_storage,omitempty"`

	// HA configures the deployment mode for storage selection.
	// Set ha.mode to "cluster" to activate cluster-mode storage (Postgres + S3).
	// Override ha.mode via CFGMS_HA_MODE environment variable.
	// Valid modes: "single" (default), "blue-green", "cluster".
	HA *HAConfig `yaml:"ha,omitempty"`

	// DeploymentRings configures the ordered deployment ring set for fleet version management.
	// When absent, the default four-ring set (pre-release, early, default, stable) is applied
	// with "default" as the fallback ring.
	DeploymentRings *DeploymentRingConfig `yaml:"deployment_rings,omitempty"`

	// TenantAdmin holds global tenant-administration policy (ADR-027 Decisions 3-4, Issue #3182).
	TenantAdmin *TenantAdminConfig `yaml:"tenant_admin,omitempty"`

	// StewardBinaryDownload sizes the steward-authenticated binary download route. Absent uses the defaults.
	StewardBinaryDownload *StewardBinaryDownloadConfig `yaml:"steward_binary_download,omitempty"`

	// Directory configures controller-run directory inventory (Issue #5561). Absent
	// uses the defaults.
	Directory *DirectoryConfig `yaml:"directory,omitempty"`

	// WebAuthn configures the browser passkey relying party (Issue #3713). Absent by
	// default — browser passkey login and passkey step-up answer 503 until an operator
	// explicitly sets rp_id and rp_origins.
	WebAuthn *WebAuthnConfig `yaml:"webauthn,omitempty"`

	// Notifications configures outbound notification delivery (Issue #4710). Absent
	// by default — email delivery is disabled until an operator sets notifications.email.
	Notifications *NotificationsConfig `yaml:"notifications,omitempty"`

	// RealmID is the deployment-wide realm qualifier naming this cell (ADR-032
	// Decision 3, Issue #3782). Empty by default (self-hosted: no realm concept).
	// A SaaS cluster deployment (ha.mode: cluster) refuses to start in production
	// with this unset — see tenant.EnforceRealmGuard.
	RealmID string `yaml:"realm_id,omitempty"`

	// ModuleSources maps a module publisher name to the git repository namespace
	// it resolves against (Issue #1884, #4409). Consumed by the git source
	// resolver to fetch modules that are declared in required_modules: but not
	// yet cached. Absent or empty: no publisher can be resolved via git, and the
	// controller starts with a nil resolver — required_modules enforcement on
	// cfg push stays inert regardless, since it also needs the (separately
	// wired) approver and trust store.
	ModuleSources map[string]ModuleSourceConfig `yaml:"module_sources,omitempty"`

	// ModuleTrust declares additional trusted module publishers (Issue #4984).
	// It is read only from controller.cfg: no API, CLI command, config-store key
	// or cfg push field changes it, so the set changes by editing the file and
	// restarting. Trust is global. Absent: only the baked-in CFGMS identity is trusted.
	ModuleTrust *ModuleTrustConfig `yaml:"module_trust,omitempty"`
}

// ModuleTrustConfig is the controller.cfg module_trust section (Issue #4984).
type ModuleTrustConfig struct {
	// Publishers are trusted in addition to the baked-in CFGMS publisher identity.
	Publishers []ModuleTrustPublisher `yaml:"publishers,omitempty"`
}

// ModuleTrustPublisher declares one trusted module publisher.
type ModuleTrustPublisher struct {
	// Name is the publisher name as it appears in bundle manifests and signatures.
	Name string `yaml:"name"`
	// PublicKey is the base64 (standard encoding) of the 32-byte Ed25519 public key.
	PublicKey string `yaml:"public_key"`
}

// reservedModulePublisherName is the baked-in CFGMS publisher identity name.
const reservedModulePublisherName = "cfgms"

// Named startup errors for the module_trust and module_sources sections. Each
// fails controller startup; none is skipped or downgraded to a warning.
var (
	ErrModuleTrustEmptyName     = errors.New("module_trust.publishers: publisher name is empty")
	ErrModuleTrustReservedName  = errors.New("module_trust.publishers: publisher name is reserved for the baked-in CFGMS identity")
	ErrModuleTrustDuplicateName = errors.New("module_trust.publishers: duplicate publisher name")
	ErrModuleTrustBadBase64     = errors.New("module_trust.publishers: public_key is not valid base64")
	ErrModuleTrustBadKeyLength  = errors.New("module_trust.publishers: public_key is not a 32-byte Ed25519 key")
	ErrModuleTrustUnusableKey   = errors.New("module_trust.publishers: public_key is not a usable Ed25519 identity key")
	ErrModuleSourceBadBase      = errors.New("module_sources: invalid source base URL")
)

// ModuleTrustPublishers validates the module_trust section and returns the
// declared publisher identities. It returns a named error for the first
// invalid entry; messages carry the publisher's position, not its raw value.
func (c *Config) ModuleTrustPublishers() ([]trust.PublisherIdentity, error) {
	if c.ModuleTrust == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(c.ModuleTrust.Publishers))
	out := make([]trust.PublisherIdentity, 0, len(c.ModuleTrust.Publishers))
	for i, p := range c.ModuleTrust.Publishers {
		if strings.TrimSpace(p.Name) == "" {
			return nil, fmt.Errorf("%w (entry %d)", ErrModuleTrustEmptyName, i)
		}
		if strings.EqualFold(p.Name, reservedModulePublisherName) {
			return nil, fmt.Errorf("%w (entry %d)", ErrModuleTrustReservedName, i)
		}
		if _, dup := seen[p.Name]; dup {
			return nil, fmt.Errorf("%w (entry %d)", ErrModuleTrustDuplicateName, i)
		}
		seen[p.Name] = struct{}{}

		key, err := base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w (entry %d)", ErrModuleTrustBadBase64, i)
		}
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w (entry %d: %d bytes)", ErrModuleTrustBadKeyLength, i, len(key))
		}
		id := trust.PublisherIdentity{Name: p.Name, PublicKey: key, Algorithm: "ed25519"}
		if !trust.IsUsableIdentityKey(id) {
			return nil, fmt.Errorf("%w (entry %d)", ErrModuleTrustUnusableKey, i)
		}
		out = append(out, id)
	}
	return out, nil
}

// ValidateModuleTrust validates the module_trust and module_sources sections at
// controller startup (Issue #4984). A source base is checked with the git
// resolver's own rule (moduleGitSource.ValidateBase), not a re-implementation.
func (c *Config) ValidateModuleTrust() error {
	if _, err := c.ModuleTrustPublishers(); err != nil {
		return err
	}
	for publisher, src := range c.ModuleSources {
		if err := moduleGitSource.ValidateBase(src.Base); err != nil {
			return fmt.Errorf("%w: module_sources[%q]: %v", ErrModuleSourceBadBase, publisher, err)
		}
	}
	return nil
}

// ModuleSourceConfig describes a single publisher's module source repository
// namespace, consumed by the git source resolver (Issue #4409).
type ModuleSourceConfig struct {
	// Type selects the source backend. Only "git" is currently supported.
	Type string `yaml:"type"`
	// Base is the base URL; the module name is appended as a path segment.
	// e.g. "https://git.example.com/cfgms" → clone URL ".../cfgms/<name>"
	Base string `yaml:"base"`
}

// EffectiveRings returns the deployment ring configuration with defaults applied.
// When DeploymentRings is nil or has no rings, the default four-ring set is returned.
func (c *Config) EffectiveRings() DeploymentRingConfig {
	if c.DeploymentRings != nil && len(c.DeploymentRings.Rings) > 0 {
		rc := *c.DeploymentRings
		if rc.FallbackRing == "" {
			rc.FallbackRing = DefaultFallbackRing
		}
		return rc
	}
	return DefaultDeploymentRingConfig()
}

// ValidateDeploymentRings validates the ring configuration at controller startup.
// Returns nil when DeploymentRings is absent (defaults apply and are always valid).
func (c *Config) ValidateDeploymentRings() error {
	if c.DeploymentRings == nil || len(c.DeploymentRings.Rings) == 0 {
		return nil
	}
	return ValidateDeploymentRingConfig(*c.DeploymentRings)
}

// RegistrationConfig holds registration approval workflow settings.
type RegistrationConfig struct {
	// Workflow selects the built-in registration approval workflow.
	// Valid values:
	//   "ip-trust" (default) — auto-approve if the source IP is trusted for the tenant;
	//     quarantine otherwise. The first steward from a new tenant always quarantines
	//     until its IP is established via the 30-minute liveness window (Issue #1694).
	//   "manual-review"      — stewards quarantined pending operator approval via
	//     `cfg registration approve`.
	//   "auto-approve"       — DEPRECATED. Approves all registrations immediately.
	//     Use only in dev/test environments. A startup warning is logged.
	// If empty, defaults to "ip-trust".
	Workflow string `yaml:"workflow"`

	// TrustedProxies is a list of CIDR ranges identifying reverse proxies that are
	// trusted to append the upstream address to X-Forwarded-For. The controller
	// walks the chain right-to-left and uses the first untrusted hop. When empty
	// (the default), X-Forwarded-For is never trusted and the TCP peer address is
	// always used for source controls. Parse once at startup, not per request.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`

	// ApprovalMode selects the registration approval hook implementation.
	// Valid values:
	//   "" (default) — use the workflow engine hook (WorkflowApprovalHook).
	//   "manual-review" — use ManualReviewApprovalHook which stores requests in
	//     PendingRegistrationStore and holds the steward in quarantine until an
	//     operator acts via `cfg registration approve/deny` (#1522-B).
	ApprovalMode string `yaml:"approval_mode,omitempty"`

	// IPTrustThreshold is the minimum continuous liveness duration before an IP
	// is promoted to trusted status (Issue #1694). Default: 30 minutes.
	// Sandbox-detonation attempts (3–15 min lifetime) cannot sustain this window.
	IPTrustThreshold Duration `yaml:"ip_trust_threshold,omitempty"`

	// IPTrustDarkWindow is the consecutive inactivity period after which a
	// non-pre-seeded trusted IP range is auto-revoked (Issue #1697).
	// Default: 30 days. Pre-seeded entries are exempt and can only be revoked
	// explicitly via `cfg registration ip-trust revoke`.
	IPTrustDarkWindow Duration `yaml:"ip_trust_dark_window,omitempty"`

	// PendingReviewTimeout is the maximum time a pending registration may wait
	// for operator action before it is automatically expired (Issue #1697).
	// Default: 5 days.
	PendingReviewTimeout Duration `yaml:"pending_review_timeout,omitempty"`

	// EnrollmentLinkTTL is the validity window for a single-use passkey
	// enrollment magic link minted on web-account creation/reset (Issue #2974,
	// #2966). Default: 72 hours — long enough for an admin to hand the link off
	// out-of-band, short enough to bound a leaked link's blast radius.
	EnrollmentLinkTTL Duration `yaml:"enrollment_link_ttl,omitempty"`
}

// CertificateConfig contains certificate management settings
type CertificateConfig struct {
	// Enable automated certificate lifecycle management
	//
	// When enabled (default: true), the controller handles the complete certificate lifecycle:
	// - Generates certificates if they don't exist (first deployment)
	// - Loads certificates if they exist (reboot/restart)
	// - Validates certificates are not expired or invalid
	// - Automatically renews certificates before expiration
	// - Coordinates certificate distribution in HA clusters
	//
	// When disabled, the controller does not manage certificates. Use this for:
	// - Testing with manually-injected invalid/expired certificates
	// - External certificate management (e.g., Vault, cert-manager, manual PKI)
	//
	// Note: In production, this should always be enabled unless you have
	// a specific external certificate management solution.
	EnableCertManagement bool `yaml:"enable_cert_management"`

	// Path to Certificate Authority storage
	CAPath string `yaml:"ca_path"`

	// Certificate renewal threshold in days (certificates renewed when within this threshold)
	// Default: 30 days
	RenewalThresholdDays int `yaml:"renewal_threshold_days"`

	// Server certificate validity period in days
	// Default: 365 days (1 year)
	ServerCertValidityDays int `yaml:"server_cert_validity_days"`

	// Client certificate validity period in days for stewards
	// Default: 365 days (1 year)
	ClientCertValidityDays int `yaml:"client_cert_validity_days"`

	// Server certificate configuration (used when generating certificates)
	Server *ServerCertificateConfig `yaml:"server"`

	// Architecture is parsed from YAML to detect legacy "unified" values and reject them.
	// Separated architecture is mandatory; do not set this field in new configurations.
	// Setting it to "unified" causes ValidateCertificateArchitecture to return an error.
	Architecture string `yaml:"architecture"`

	// SigningCertValidityDays is the validity for config signing certificates (default: 1095 = 3 years)
	SigningCertValidityDays int `yaml:"signing_cert_validity_days"`

	// InternalCertValidityDays is the validity for internal mTLS certificates (default: 365)
	InternalCertValidityDays int `yaml:"internal_cert_validity_days"`

	// PublicAPI contains configuration for the public-facing API certificate
	PublicAPI *PublicAPICertConfig `yaml:"public_api"`

	// Internal contains configuration for the internal mTLS certificate
	Internal *InternalCertConfig `yaml:"internal"`

	// Signing contains configuration for the config signing certificate
	Signing *SigningCertificateConfig `yaml:"signing"`

	// ClusterCA configures CA material sourcing from OpenBao in cluster-mode
	// deployments. When set and ha.mode is "cluster", the controller loads
	// the CA from the vault rather than generating or loading it from local disk.
	ClusterCA *ClusterCAConfig `yaml:"cluster_ca,omitempty"`
}

// PublicAPICertConfig contains configuration for the public-facing API certificate.
// Its names come from Server (ServerCertificateConfig).
type PublicAPICertConfig struct {
	// Source accepts only "internal" (the default when empty): the controller CA
	// issues the certificate. ValidatePublicAPISource refuses any other value.
	Source string `yaml:"source"`
}

// InternalCertConfig contains configuration for the internal mTLS certificate
type InternalCertConfig struct {
	// CommonName for the internal certificate (default: "cfgms-internal")
	CommonName string `yaml:"common_name"`

	// DNSNames for Subject Alternative Names
	DNSNames []string `yaml:"dns_names"`

	// IPAddresses for Subject Alternative Names
	IPAddresses []string `yaml:"ip_addresses"`
}

// SigningCertificateConfig contains configuration for the config signing certificate
type SigningCertificateConfig struct {
	// CommonName for the signing certificate (default: "cfgms-config-signer")
	CommonName string `yaml:"common_name"`

	// Organization name
	Organization string `yaml:"organization"`
}

// ClusterCAConfig configures CA material sourcing from a shared OpenBao secret store
// in cluster-mode deployments. The CA private key never resides on the node disk;
// it is retrieved from the vault at boot and held in-process only.
//
// The vault token must be supplied via the OPENBAO_TOKEN or BAO_TOKEN environment
// variable — never in the configuration file.
type ClusterCAConfig struct {
	// VaultAddress is the OpenBao server URL. Must be HTTPS in production.
	// Example: "https://vault.example.com:8200"
	// Override via CFGMS_CLUSTER_CA_VAULT_ADDRESS environment variable.
	VaultAddress string `yaml:"vault_address"`

	// VaultKeyPath is the secret path in the format "tenantID/key-name" where
	// the cluster CA cert and key PEM are stored in the KV v2 engine.
	// Example: "root/cluster-ca"
	// Override via CFGMS_CLUSTER_CA_VAULT_KEY_PATH environment variable.
	VaultKeyPath string `yaml:"vault_key_path"`

	// VaultTLSCert is the path to a PEM CA certificate for vault TLS verification.
	// Optional; required when the vault uses a private CA.
	VaultTLSCert string `yaml:"vault_tls_cert,omitempty"`

	// VaultMountPath is the KV v2 mount path (default: "secret").
	VaultMountPath string `yaml:"vault_mount_path,omitempty"`

	// ExternalIntermediateCertPath, ExternalIntermediateKeyPath, and
	// ExternalIntermediateChainPath name PEM files holding a regional
	// intermediate CA certificate, its private key, and its issuer chain up to
	// the offline root, obtained out-of-band from the root ceremony (ADR-032
	// Decision 2: "cell init requests an intermediate from the root ceremony
	// instead of self-generating the fleet root"). When set, cluster CA init
	// imports this material instead of self-generating a fleet root; all three
	// must be set together. Optional — omitting them preserves today's
	// self-generate-and-store-in-vault behavior. The private key file is read
	// once at import time and is never written to any node's local disk; only
	// the vault holds a durable copy, same as the self-generated case.
	ExternalIntermediateCertPath string `yaml:"external_intermediate_cert_path,omitempty"`

	// ExternalIntermediateKeyPath is the private key counterpart to
	// ExternalIntermediateCertPath. See that field's doc for the full picture.
	ExternalIntermediateKeyPath string `yaml:"external_intermediate_key_path,omitempty"`

	// ExternalIntermediateChainPath is the issuer chain (root-terminal) for
	// ExternalIntermediateCertPath. See that field's doc for the full picture.
	ExternalIntermediateChainPath string `yaml:"external_intermediate_chain_path,omitempty"`
}

// ServerCertificateConfig contains server certificate settings
type ServerCertificateConfig struct {
	// Common name for server certificate
	CommonName string `yaml:"common_name"`

	// DNS names for Subject Alternative Names
	DNSNames []string `yaml:"dns_names"`

	// IP addresses for Subject Alternative Names
	IPAddresses []string `yaml:"ip_addresses"`

	// Organization name
	Organization string `yaml:"organization"`
}

// HAConfig selects the controller deployment mode for storage backend selection.
// Only the Mode field is used at init/startup; full cluster coordination lives in pkg/ha.
// This thin config type avoids a pkg/ha import cycle through pkg/testing/storage.
type HAConfig struct {
	// Mode is the deployment mode: "single" (default), "blue-green", or "cluster".
	Mode string `yaml:"mode"`
}

// IsClusterMode returns true when ha.mode is "cluster".
func (h *HAConfig) IsClusterMode() bool {
	return h != nil && h.Mode == "cluster"
}

const (
	// AuditSinkLocal is the zero-extra-infrastructure default audit sink (ADR-033).
	// Carries the same adversary bound as ADR-004: a host-compromised controller
	// holds the audit HMAC key and can rewrite history.
	AuditSinkLocal = "local"

	// AuditSinkWORM is the recommended production audit sink (ADR-033): an
	// append-only object-lock target outside the controller's trust boundary.
	// A WORM outage never blocks or fails a caller — entries stay durable in
	// the local sequence authority and a background reconciliation loop ships
	// whatever the WORM target is missing once it recovers (Issue #4039).
	AuditSinkWORM = "worm"
)

// AuditSinkConfig selects the audit store backing sink (ADR-033, Issue #4036).
type AuditSinkConfig struct {
	// Sink selects the audit sink: "local" (default, zero extra infrastructure)
	// or "worm" (recommended production option, an append-only object-lock
	// target). Override via CFGMS_AUDIT_SINK.
	Sink string `yaml:"sink"`

	// WORM holds the WORM sink's connection details (bucket/region/endpoint/
	// credentials), same shape as ClusterStorageConfig.S3. Credentials follow
	// the ${ENV_VAR}/_FILE resolution pattern documented above — never a
	// hardcoded value. Ignored unless Sink is "worm".
	WORM map[string]interface{} `yaml:"worm,omitempty"`

	// MarkerRoot is the filesystem directory for the worm sink's local
	// pending-entry marker store (Issue #4039) — bookkeeping only (entry IDs),
	// never audit content. Defaults to <DataDir>/audit-worm-pending when not
	// explicitly set, matching the BlobStorageConfig.Root precedent above.
	// Ignored unless Sink is "worm".
	MarkerRoot string `yaml:"marker_root,omitempty"`
}

// ResolvedSink returns the configured sink name, defaulting to AuditSinkLocal
// when a is nil or Sink is unset.
func (a *AuditSinkConfig) ResolvedSink() string {
	if a == nil || a.Sink == "" {
		return AuditSinkLocal
	}
	return a.Sink
}

// ClusterStorageConfig holds Postgres + S3 connection details for cluster-mode deployments.
// Set under storage.cluster.* in controller.cfg when ha.mode is cluster.
type ClusterStorageConfig struct {
	// PostgresDSN is the libpq connection string for the shared Postgres backend.
	// All controller nodes in the cluster must point at the same Postgres instance.
	// Example: "host=pg.example.com port=5432 dbname=cfgms user=cfgms password=... sslmode=require"
	// Override via CFGMS_STORAGE_CLUSTER_POSTGRES_DSN environment variable.
	PostgresDSN string `yaml:"postgres_dsn"`

	// SessionHMACKey backs the Postgres-backed session store's bearer-token hashing
	// (DatabaseSessionStore fails closed when empty). All controller nodes in the cluster
	// must use the same key so a token issued on one node validates on any peer node.
	// Override via CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY environment variable.
	SessionHMACKey string `yaml:"session_hmac_key"`

	// S3 holds S3-compatible blob store configuration keys used for installer artifact storage.
	// Required keys: "bucket". Optional: "region", "endpoint_url", "access_key_id", "secret_access_key".
	// When empty, the S3 bucket name is read from CFGMS_S3_INSTALLER_BUCKET at startup.
	S3 map[string]interface{} `yaml:"s3,omitempty"`
}

// StorageConfig contains global storage provider configuration
type StorageConfig struct {
	// Provider specifies which storage provider to use (database, flatfile, sqlite).
	// The "git" provider was removed and is no longer supported.
	Provider string `yaml:"provider"`

	// Configuration options passed to the storage provider
	// The structure depends on the specific provider being used
	Config map[string]interface{} `yaml:"config"`

	// FlatfileRoot is the directory root for the flat-file storage provider.
	// When set, the OSS composite storage manager is used (flatfile + SQLite) instead
	// of the single-provider path. Requires SQLitePath to also be set.
	// Example: "/var/lib/cfgms/config"
	FlatfileRoot string `yaml:"flatfile_root,omitempty"`

	// SQLitePath is the file path for the SQLite database used by the OSS composite
	// storage manager. Caller-controlled DSN — use a file path such as
	// "/var/lib/cfgms/cfgms.db". Only used when FlatfileRoot is set.
	SQLitePath string `yaml:"sqlite_path,omitempty"`

	// Cluster holds Postgres + S3 connection details for cluster-mode deployments.
	// Required when ha.mode is cluster. Ignored in single-node deployments.
	Cluster *ClusterStorageConfig `yaml:"cluster,omitempty"`
}

// LoggingConfig contains global logging provider configuration
type LoggingConfig struct {
	// Provider specifies which logging provider to use (file, timescale, clickhouse)
	Provider string `yaml:"provider"`

	// Configuration options passed to the logging provider
	// The structure depends on the specific provider being used
	Config map[string]interface{} `yaml:"config"`

	// Global logging settings
	Level       string `yaml:"level"`        // Minimum log level (DEBUG, INFO, WARN, ERROR, FATAL)
	ServiceName string `yaml:"service_name"` // Service identifier
	Component   string `yaml:"component"`    // Component identifier

	// Performance settings
	BatchSize     int    `yaml:"batch_size"`     // Batch size for bulk writes
	FlushInterval string `yaml:"flush_interval"` // Auto-flush interval (duration string)
	AsyncWrites   bool   `yaml:"async_writes"`   // Enable asynchronous writes
	BufferSize    int    `yaml:"buffer_size"`    // Internal buffer size

	// Retention settings (provider-dependent)
	RetentionDays int  `yaml:"retention_days"` // Log retention period
	CompressLogs  bool `yaml:"compress_logs"`  // Enable log compression

	// Multi-tenant settings
	TenantIsolation bool `yaml:"tenant_isolation"` // Enable tenant isolation in logs

	// Enhanced correlation tracking
	EnableCorrelation bool `yaml:"enable_correlation"` // Enable automatic correlation IDs
	EnableTracing     bool `yaml:"enable_tracing"`     // Enable OpenTelemetry integration

	// Event subscriber configuration (optional)
	Subscribers []SubscriberConfig `yaml:"subscribers"` // Event subscribers for real-time forwarding
}

// SubscriberConfig holds configuration for event subscribers
// DirectoryConfig holds controller-run directory inventory settings.
type DirectoryConfig struct {
	// M365InventoryInterval is how often each M365-connected tenant's users and
	// groups are re-read. Defaults to 60m when zero.
	M365InventoryInterval Duration `yaml:"m365_inventory_interval,omitempty"`

	// InitialCredentialTTL is how long a controller-issued initial account
	// password stays retrievable (Issue #5555). Defaults to 72h when zero.
	InitialCredentialTTL Duration `yaml:"initial_credential_ttl,omitempty"`
}

type SubscriberConfig struct {
	Type    string                 `yaml:"type"`    // Subscriber type (e.g., "syslog", "webhook")
	Config  map[string]interface{} `yaml:"config"`  // Subscriber-specific configuration
	Enabled bool                   `yaml:"enabled"` // Enable/disable subscriber
}

// Duration is a time.Duration that supports YAML string parsing ("30s", "5m", etc.)
// This allows human-readable duration values in configuration files.
type Duration time.Duration

// UnmarshalYAML parses duration strings like "30s", "5m", "1h" from YAML.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	dur, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	*d = Duration(dur)
	return nil
}

// MarshalYAML serializes the duration as a human-readable string.
func (d Duration) MarshalYAML() (interface{}, error) {
	return time.Duration(d).String(), nil
}

// AsDuration returns the underlying time.Duration value.
func (d Duration) AsDuration() time.Duration {
	return time.Duration(d)
}

// TransportConfig is the unified, protocol-agnostic transport configuration.
// A single listen address serves both control plane and data plane over gRPC-over-QUIC,
// and can accommodate future transport implementations without config changes.
type TransportConfig struct {
	// ListenAddr is the address for the unified transport server (e.g., "0.0.0.0:4433")
	ListenAddr string `yaml:"listen_addr"`

	// ExternalAddress is the hostname or IP address, without a port, advertised to
	// stewards when ListenAddr is a wildcard bind ("0.0.0.0:4433", "[::]:4433" or
	// ":4433"). Required in that case when the CFGMS_EXTERNAL_HOSTNAME env var is
	// not set, and must not be a wildcard address itself. An IPv6 literal may be
	// written with or without brackets. Example: "controller.example.com"
	ExternalAddress string `yaml:"external_address,omitempty"`

	// UseCertManager enables the controller's certificate manager for TLS.
	// When true (default), certificates are managed automatically.
	UseCertManager bool `yaml:"use_cert_manager"`

	// MaxConnections is the maximum number of concurrent client connections.
	MaxConnections int `yaml:"max_connections"`

	// KeepalivePeriod is how often keepalive probes are sent to detect dead connections.
	// Minimum: 1s. Default: 30s.
	KeepalivePeriod Duration `yaml:"keepalive_period"`

	// IdleTimeout is how long a connection can remain idle before being closed.
	// Default: 5m.
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// ResolveAdvertisedAddress returns the transport address a steward should dial.
// It is the single source for registration responses, the on-connect
// advertisement and the controller start check, so all three agree. A nil
// receiver, or an empty ListenAddr, yields "localhost:4433". The external address
// (ExternalAddress, else the CFGMS_EXTERNAL_HOSTNAME env var) replaces the host of
// a wildcard bind ("0.0.0.0:4433", "[::]:4433" or ":4433"); any other ListenAddr
// is returned unchanged. It returns an error when ListenAddr is a wildcard bind
// and has no port, or the external address is missing or a wildcard itself.
func (t *TransportConfig) ResolveAdvertisedAddress() (string, error) {
	addr := "localhost:4433"
	externalAddress := ""
	if t != nil {
		if t.ListenAddr != "" {
			addr = t.ListenAddr
		}
		externalAddress = NormalizeExternalAddress(t.ExternalAddress)
	}
	if externalAddress == "" {
		externalAddress = NormalizeExternalAddress(os.Getenv("CFGMS_EXTERNAL_HOSTNAME"))
	}
	return replaceBindAddress(addr, externalAddress)
}

// NormalizeExternalAddress returns a configured external address as a bare host:
// surrounding white space is removed, and so are the brackets around an IP
// literal ("[2001:db8::10]" becomes "2001:db8::10"). The advertised address and
// the transport certificate SANs both start from it.
func NormalizeExternalAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if inner, ok := strings.CutPrefix(addr, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok {
			if _, err := netip.ParseAddr(inner); err == nil {
				return inner
			}
		}
	}
	return addr
}

// isWildcardAddress reports whether an external address is a wildcard, also when
// it is written with a port, as a listen address is.
func isWildcardAddress(external string) bool {
	if host, _, err := net.SplitHostPort(external); err == nil {
		return isWildcardHost(host)
	}
	return isWildcardHost(external)
}

// isWildcardHost reports whether host, written without brackets, binds every
// interface: it is empty or an unspecified IP literal ("0.0.0.0", "::", or a
// longer spelling of either).
func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().WithZone("").IsUnspecified()
}

// replaceBindAddress returns addr with a wildcard host replaced by
// externalAddress, a host as NormalizeExternalAddress returns it. An addr with a
// specific host is returned unchanged. It returns an error when addr is a
// wildcard and has no port, or externalAddress is empty or a wildcard.
func replaceBindAddress(addr, externalAddress string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = NormalizeExternalAddress(addr) // a host without a port
	}
	if !isWildcardHost(host) {
		return addr, nil
	}
	if port == "" {
		return "", fmt.Errorf("transport.listen_addr %q binds every interface but has no port", addr)
	}
	if externalAddress == "" {
		return "", fmt.Errorf("transport.listen_addr %q binds every interface but no external address is configured; set transport.external_address in controller.cfg or CFGMS_EXTERNAL_HOSTNAME env var", addr)
	}
	if isWildcardAddress(externalAddress) {
		return "", fmt.Errorf("transport.listen_addr %q binds every interface but the external address %q is a wildcard that a steward cannot dial; set transport.external_address in controller.cfg or CFGMS_EXTERNAL_HOSTNAME env var to a host name or a specific IP address", addr, externalAddress)
	}
	if _, err := netip.ParseAddr(externalAddress); err != nil {
		// A name is not given brackets. They would turn a name that wrongly holds
		// a port into an address that a steward accepts and stores.
		return externalAddress + ":" + port, nil
	}
	return net.JoinHostPort(externalAddress, port), nil
}

// Validate checks the TransportConfig for invalid values.
// Returns an error if listen_addr is empty, max_connections < 1, or keepalive_period < 1s.
func (t *TransportConfig) Validate() error {
	if t == nil {
		return fmt.Errorf("transport config must not be nil")
	}
	if t.ListenAddr == "" {
		return fmt.Errorf("transport.listen_addr must not be empty")
	}
	if t.MaxConnections < 1 {
		return fmt.Errorf("transport.max_connections must be at least 1, got %d", t.MaxConnections)
	}
	if t.KeepalivePeriod.AsDuration() < time.Second {
		return fmt.Errorf("transport.keepalive_period must be at least 1s, got %v", t.KeepalivePeriod.AsDuration())
	}
	return nil
}

// defaultServerCertificate returns the certificate.server section that applies when
// the configuration has none.
func defaultServerCertificate() *ServerCertificateConfig {
	return &ServerCertificateConfig{
		CommonName:   "cfgms-controller",
		DNSNames:     []string{"localhost", "cfgms-controller", "controller-standalone"},
		IPAddresses:  []string{"127.0.0.1"},
		Organization: "CFGMS",
	}
}

// DefaultConfig returns a Config with reasonable defaults
func DefaultConfig() *Config {
	cfg := &Config{
		SecurityProfile:   SecurityProfileDevelopment,
		ListenAddr:        "127.0.0.1:8080",
		MetricsListenAddr: "", // Required explicitly; startup fails closed when absent.
		ExternalURL:       "", // Intentionally empty — operators must set this explicitly. A plausible-looking default silently produces wrong admin bundles on any non-localhost deployment.
		CertPath:          "certs/",
		DataDir:           "data/",
		LogLevel:          "info",
		Certificate: &CertificateConfig{
			EnableCertManagement:   true,
			CAPath:                 "certs/ca",
			RenewalThresholdDays:   30,
			ServerCertValidityDays: 365,
			ClientCertValidityDays: 365,
			Server:                 defaultServerCertificate(),
		},
		Storage: &StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: "data/cfgms-config",
			SQLitePath:   "data/cfgms.db",
		},
		Logging: &LoggingConfig{
			Provider: "file", // Default to file-based time-series logging
			Config: map[string]interface{}{
				"directory":        "/var/log/cfgms",
				"file_prefix":      "cfgms",
				"max_file_size":    100 * 1024 * 1024, // 100MB
				"max_files":        10,
				"retention_days":   30,
				"compress_rotated": true,
			},
			Level:             "INFO",
			ServiceName:       "cfgms-controller",
			Component:         "controller",
			BatchSize:         100,
			FlushInterval:     "5s",
			AsyncWrites:       true,
			BufferSize:        1000,
			RetentionDays:     30,
			CompressLogs:      true,
			TenantIsolation:   true,
			EnableCorrelation: true,
			EnableTracing:     true,
		},
		Transport: &TransportConfig{
			ListenAddr:      "0.0.0.0:4433",
			UseCertManager:  true,
			MaxConnections:  50000,
			KeepalivePeriod: Duration(30 * time.Second),
			IdleTimeout:     Duration(5 * time.Minute),
		},
	}
	return cfg
}

// windowsProductionConfigPath is the Windows production config location. It is a
// variable so tests can point it at a temp tree instead of the real %ProgramData%.
var windowsProductionConfigPath = `C:\ProgramData\cfgms\controller.cfg`

// findConfigFile searches for the controller configuration file using the following priority:
// 1. Explicit path (if provided and not empty)
// 2. CFGMS_CONTROLLER_CONFIG environment variable
// 3. Production paths: /etc/cfgms/controller.cfg (Unix) or C:\ProgramData\cfgms\controller.cfg (Windows)
// 4. Development path: ./controller.cfg
//
// Returns the path to the configuration file if found, empty string if no config file exists.
func findConfigFile(explicitPath string) (string, error) {
	// Priority 1: Explicit path from CLI flag
	if explicitPath != "" {
		if _, err := os.Stat(explicitPath); err == nil {
			return explicitPath, nil
		}
		// If explicit path provided but doesn't exist, return error
		return "", fmt.Errorf("config file not found at specified path: %s", explicitPath)
	}

	// Priority 2: Environment variable
	if envPath := os.Getenv("CFGMS_CONTROLLER_CONFIG"); envPath != "" {
		// #nosec G703 -- this process-start configuration path is controlled by
		// the controller administrator/service definition, not a remote request.
		if _, err := os.Stat(envPath); err == nil {
			return envPath, nil
		}
		// If env var set but file doesn't exist, return error
		return "", fmt.Errorf("config file not found at CFGMS_CONTROLLER_CONFIG path: %s", envPath)
	}

	// Priority 3: Production paths (platform-specific)
	productionPath := "/etc/cfgms/controller.cfg"
	if isWindows() {
		productionPath = windowsProductionConfigPath
	}
	if _, err := os.Stat(productionPath); err == nil {
		if isWindows() {
			// A local standard user can plant a file here when the directory is
			// not locked, so refuse it rather than fall through to the dev path.
			if verr := security.VerifyAdminOnlyPath(productionPath); verr != nil {
				return "", fmt.Errorf("controller config %s failed the owner/ACL check (restrict the directory to SYSTEM and Administrators): %w", productionPath, verr)
			}
		}
		return productionPath, nil
	}

	// Priority 4: Development path
	devPath := "controller.cfg"
	if _, err := os.Stat(devPath); err == nil {
		return devPath, nil
	}

	// No config file found - this is OK, will use defaults
	return "", nil
}

// isWindows returns true if running on Windows
func isWindows() bool {
	return os.PathSeparator == '\\' && os.PathListSeparator == ';'
}

// IsRootedPath reports whether p is already anchored to a filesystem root, and so must
// not be joined to a directory to make it CWD-independent (Issue #3460).
//
// filepath.IsAbs alone is not sufficient here. It answers for the running platform only:
// on Windows a path needs a volume name, so IsAbs("/var/lib/cfgms/certs") is false. A
// controller/steward config is a reviewed, hand-authored artefact that uses POSIX paths
// and is parsed on every platform CFGMS builds for, including by the deployment contract
// tests. Deciding rootedness with IsAbs alone silently rewrote such a path to
// <base dir>/var/lib/cfgms/certs on Windows.
//
// A leading slash of either flavour therefore counts as rooted everywhere. Genuinely
// relative paths ("certs/", "./certs") still fall through to CWD-independence anchoring.
// Exported for reuse by other packages facing the same operator-declared-path class of
// defect (features/controller/server's resolveDNADataRoot, #3460 Scope item 2).
func IsRootedPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`)
}

// LoadWithPath loads the configuration from the specified file path (or searches for it)
// and applies environment variable overrides.
//
// If configPath is empty, searches for config file using findConfigFile().
// If no config file is found, uses default configuration with environment variable overrides.
func LoadWithPath(configPath string) (*Config, error) {
	cfg := DefaultConfig()

	// Find the config file (explicit path, env var, production, or dev)
	foundPath, err := findConfigFile(configPath)
	if err != nil {
		return nil, err
	}

	// Load from config file if found
	if foundPath != "" {
		if err := loadConfigFile(cfg, foundPath); err != nil {
			return nil, err
		}
	}

	// Override with environment variables if set
	if err := applyEnvSecurityOverrides(cfg); err != nil {
		return nil, err
	}
	applyEnvCoreOverrides(cfg)
	applyEnvCertificateOverrides(cfg)
	applyEnvStorageOverrides(cfg)
	applyEnvLoggingOverrides(cfg)
	applyEnvTransportOverrides(cfg)
	applyEnvClusterOverrides(cfg)

	if err := validateLoadedConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadConfigFile reads foundPath, refuses literal secrets, checks and expands
// environment references, unmarshals into cfg and anchors a relative cert_path.
func loadConfigFile(cfg *Config, foundPath string) error {
	// #nosec G304 -- foundPath is selected by findConfigFile from the
	// operator's explicit configuration path or fixed CFGMS search paths.
	data, err := os.ReadFile(foundPath)
	if err != nil {
		return fmt.Errorf("failed to read config file %s: %w", foundPath, err)
	}

	content := string(data)

	// Refuse literal secrets in secret-bearing keys. This must see the raw
	// text: after expansion a ${VAR} reference is indistinguishable from a
	// literal (Issue #4664).
	if err := validateNoLiteralSecrets(content); err != nil {
		return fmt.Errorf("configuration validation failed in %s: %w", foundPath, err)
	}

	// Validate that all referenced env vars (without defaults) are set
	// This provides fail-safe behavior for missing env vars
	if err := validateEnvVars(content); err != nil {
		return fmt.Errorf("configuration validation failed in %s: %w", foundPath, err)
	}

	// Expand environment variables in the configuration content
	// This supports ${VAR} and ${VAR:-default} syntax for explicit env var references
	expandedData, err := expandEnvWithDefaults(content)
	if err != nil {
		return fmt.Errorf("configuration validation failed in %s: %w", foundPath, err)
	}
	expandedBytes := []byte(expandedData)

	if err := yaml.Unmarshal(expandedBytes, cfg); err != nil {
		return fmt.Errorf("failed to parse config file %s: %w", foundPath, err)
	}

	// Resolve cert_path to absolute relative to the config file directory.
	// A relative cert_path is CWD-dependent at runtime; anchoring it to the
	// config file removes that dependency (Issue #3197).
	if !IsRootedPath(cfg.CertPath) {
		cfg.CertPath = filepath.Join(filepath.Dir(foundPath), cfg.CertPath)
	}
	return nil
}

// applyEnvSecurityOverrides applies the security profile and signed ad-hoc
// execution overrides.
func applyEnvSecurityOverrides(cfg *Config) error {
	if securityProfile := strings.TrimSpace(os.Getenv("CFGMS_SECURITY_PROFILE")); securityProfile != "" {
		// An environment variable may tighten a development/test configuration
		// to public-beta, but it may never downgrade a reviewed public-beta file.
		if cfg.SecurityProfile == SecurityProfilePublicBeta && securityProfile != SecurityProfilePublicBeta {
			return fmt.Errorf("CFGMS_SECURITY_PROFILE cannot downgrade configured public-beta security profile to %q", securityProfile)
		}
		cfg.SecurityProfile = securityProfile
	}

	if requireSignedAdhoc := strings.TrimSpace(os.Getenv("CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC")); requireSignedAdhoc != "" {
		val, parseErr := strconv.ParseBool(requireSignedAdhoc)
		if parseErr != nil {
			return fmt.Errorf("invalid CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC value %q: %w", requireSignedAdhoc, parseErr)
		}
		cfg.Execution.RequireSignedAdhoc = val
	}

	// A variable that is set but blank yields one empty entry, which fails validation:
	// like an empty list in the file, it must not silently mean the default.
	if algs, set := os.LookupEnv("CFGMS_SESSION_KEY_ALGORITHMS"); set {
		cfg.SessionKeyAlgorithms = nil
		for _, alg := range strings.Split(algs, ",") {
			cfg.SessionKeyAlgorithms = append(cfg.SessionKeyAlgorithms, strings.TrimSpace(alg))
		}
	}
	return nil
}

// applyEnvCoreOverrides applies the listener, URL, path and log level overrides.
func applyEnvCoreOverrides(cfg *Config) {
	if addr := os.Getenv("CFGMS_LISTEN_ADDR"); addr != "" {
		cfg.ListenAddr = addr
	}

	if metricsListenAddr := os.Getenv("CFGMS_METRICS_LISTEN_ADDR"); metricsListenAddr != "" {
		cfg.MetricsListenAddr = metricsListenAddr
	}

	if externalURL := os.Getenv("CFGMS_EXTERNAL_URL"); externalURL != "" {
		cfg.ExternalURL = externalURL
	}

	if certPath := os.Getenv("CFGMS_CERT_PATH"); certPath != "" {
		cfg.CertPath = certPath
	}

	if dataDir := os.Getenv("CFGMS_DATA_DIR"); dataDir != "" {
		cfg.DataDir = dataDir
	}

	if logLevel := os.Getenv("CFGMS_LOG_LEVEL"); logLevel != "" {
		cfg.LogLevel = logLevel
	}
}

// envAtoi stores the named variable into *dst() when it is set and parses as an
// integer; an unparsable value is ignored.
func envAtoi(name string, dst func() *int) {
	if raw := os.Getenv(name); raw != "" {
		if val, err := strconv.Atoi(raw); err == nil {
			*dst() = val
		}
	}
}

// envString stores the named variable into *dst() when it is non-empty.
func envString(name string, dst func() *string) {
	if val := os.Getenv(name); val != "" {
		*dst() = val
	}
}

// materializeCertificate returns cfg.Certificate, creating an empty section when the
// file set it to null. An empty section keeps certificate management off, as null does.
func materializeCertificate(cfg *Config) *CertificateConfig {
	if cfg.Certificate == nil {
		cfg.Certificate = &CertificateConfig{}
	}
	return cfg.Certificate
}

// materializeServerCertificate returns the certificate.server section, creating it with
// the default names on first use.
func materializeServerCertificate(cfg *Config) *ServerCertificateConfig {
	cc := materializeCertificate(cfg)
	cc.Server = cc.ServerOrDefault()
	return cc.Server
}

// materializeStorage returns cfg.Storage, creating an empty section when the file set it
// to null.
func materializeStorage(cfg *Config) *StorageConfig {
	if cfg.Storage == nil {
		cfg.Storage = &StorageConfig{}
	}
	return cfg.Storage
}

// materializeLogging returns cfg.Logging. When the file set it to null it creates the
// section that null stands for: the default settings without provider settings
// (logging.config), so the code that reads it still chooses those itself.
func materializeLogging(cfg *Config) *LoggingConfig {
	if cfg.Logging == nil {
		cfg.Logging = DefaultConfig().Logging
		cfg.Logging.Config = map[string]interface{}{}
	}
	return cfg.Logging
}

// applyEnvCertificateOverrides applies the CFGMS_CERT_* overrides.
func applyEnvCertificateOverrides(cfg *Config) {
	if enableCertMgmt := os.Getenv("CFGMS_CERT_ENABLE_MANAGEMENT"); enableCertMgmt != "" {
		if val, err := strconv.ParseBool(enableCertMgmt); err == nil {
			materializeCertificate(cfg).EnableCertManagement = val
		}
	}

	envString("CFGMS_CERT_CA_PATH", func() *string { return &materializeCertificate(cfg).CAPath })
	envAtoi("CFGMS_CERT_RENEWAL_THRESHOLD_DAYS", func() *int { return &materializeCertificate(cfg).RenewalThresholdDays })
	envAtoi("CFGMS_CERT_SERVER_VALIDITY_DAYS", func() *int { return &materializeCertificate(cfg).ServerCertValidityDays })
	envAtoi("CFGMS_CERT_CLIENT_VALIDITY_DAYS", func() *int { return &materializeCertificate(cfg).ClientCertValidityDays })
	envString("CFGMS_CERT_SERVER_COMMON_NAME", func() *string { return &materializeServerCertificate(cfg).CommonName })
	envString("CFGMS_CERT_SERVER_ORGANIZATION", func() *string { return &materializeServerCertificate(cfg).Organization })

	// CFGMS_CERT_ARCHITECTURE: parsed for legacy detection only.
	// Setting to "unified" triggers a startup error at ValidateCertificateArchitecture.
	envString("CFGMS_CERT_ARCHITECTURE", func() *string { return &materializeCertificate(cfg).Architecture })

	envAtoi("CFGMS_CERT_SIGNING_VALIDITY_DAYS", func() *int { return &materializeCertificate(cfg).SigningCertValidityDays })

	applyEnvPublicAPICertOverrides(cfg)
}

// applyEnvPublicAPICertOverrides applies the CFGMS_CERT_PUBLIC_API_SOURCE
// override, creating the public API section on first use.
func applyEnvPublicAPICertOverrides(cfg *Config) {
	envString("CFGMS_CERT_PUBLIC_API_SOURCE", func() *string {
		cc := materializeCertificate(cfg)
		if cc.PublicAPI == nil {
			cc.PublicAPI = &PublicAPICertConfig{}
		}
		return &cc.PublicAPI.Source
	})
}

// envFirst returns the first non-empty value among the named variables.
func envFirst(names ...string) string {
	for _, name := range names {
		if val := os.Getenv(name); val != "" {
			return val
		}
	}
	return ""
}

// applyEnvStorageOverrides applies the storage provider and its
// provider-specific overrides.
func applyEnvStorageOverrides(cfg *Config) {
	storageProvider := os.Getenv("CFGMS_STORAGE_PROVIDER")
	if storageProvider == "" {
		return
	}
	storage := materializeStorage(cfg)
	storage.Provider = storageProvider

	// Initialize storage config map if nil
	if storage.Config == nil {
		storage.Config = make(map[string]interface{})
	}

	// Map provider-specific environment variables to config
	switch storageProvider {
	case "database":
		applyEnvDatabaseStorageOverrides(storage.Config)
	case "git":
		applyEnvGitStorageOverrides(storage.Config)
	}
}

// applyEnvDatabaseStorageOverrides maps database storage variables into conf,
// supporting both CFGMS_STORAGE_DATABASE_* and CFGMS_DB_* variants. The
// CFGMS_STORAGE_DATABASE_* variable wins whenever it is set, even if its value
// is unusable.
func applyEnvDatabaseStorageOverrides(conf map[string]interface{}) {
	for _, m := range []struct{ key, primary, fallback string }{
		{"host", "CFGMS_STORAGE_DATABASE_HOST", "CFGMS_DB_HOST"},
		{"database", "CFGMS_STORAGE_DATABASE_NAME", "CFGMS_DB_NAME"},
		{"username", "CFGMS_STORAGE_DATABASE_USER", "CFGMS_DB_USER"},
		{"password", "CFGMS_STORAGE_DATABASE_PASSWORD", "CFGMS_DB_PASSWORD"},
		{"sslmode", "CFGMS_STORAGE_DATABASE_SSLMODE", "CFGMS_DB_SSLMODE"},
	} {
		if val := envFirst(m.primary, m.fallback); val != "" {
			conf[m.key] = val
		}
	}

	if port := envFirst("CFGMS_STORAGE_DATABASE_PORT", "CFGMS_DB_PORT"); port != "" {
		// Convert port string to int
		if portInt, err := strconv.Atoi(port); err == nil {
			conf["port"] = portInt
		}
	}
}

// applyEnvGitStorageOverrides maps git storage variables into conf.
func applyEnvGitStorageOverrides(conf map[string]interface{}) {
	for _, m := range []struct{ key, env string }{
		{"path", "CFGMS_STORAGE_GIT_PATH"},
		{"url", "CFGMS_STORAGE_GIT_URL"},
		{"branch", "CFGMS_STORAGE_GIT_BRANCH"},
		{"username", "CFGMS_STORAGE_GIT_USERNAME"},
		{"password", "CFGMS_STORAGE_GIT_PASSWORD"},
		{"token", "CFGMS_STORAGE_GIT_TOKEN"},
	} {
		if val := os.Getenv(m.env); val != "" {
			conf[m.key] = val
		}
	}
}

// applyEnvLoggingOverrides applies the logging configuration overrides.
func applyEnvLoggingOverrides(cfg *Config) {
	envString("CFGMS_LOGGING_PROVIDER", func() *string { return &materializeLogging(cfg).Provider })
	envString("CFGMS_LOG_LEVEL", func() *string { return &materializeLogging(cfg).Level })
	envString("CFGMS_LOGGING_SERVICE_NAME", func() *string { return &materializeLogging(cfg).ServiceName })
	envString("CFGMS_LOGGING_COMPONENT", func() *string { return &materializeLogging(cfg).Component })
}

// applyEnvTransportOverrides applies the CFGMS_TRANSPORT_* overrides and the
// HTTP API listen address.
//
// If the config file omitted the `transport:` section entirely, cfg.Transport
// is nil at this point. Previously each env var was guarded with
// `&& cfg.Transport != nil`, which silently dropped the env-var override
// when the section was missing. That violated the documented precedence
// (env > cfg > default) and was caught by the Issue #1919 review.
// Materialise the struct on first use so env vars apply consistently.
func applyEnvTransportOverrides(cfg *Config) {
	ensureTransport := func() { materializeTransport(cfg) }

	if transportListenAddr := os.Getenv("CFGMS_TRANSPORT_LISTEN_ADDR"); transportListenAddr != "" {
		ensureTransport()
		cfg.Transport.ListenAddr = transportListenAddr
	}

	if transportUseCertManager := os.Getenv("CFGMS_TRANSPORT_USE_CERT_MANAGER"); transportUseCertManager != "" {
		if val, err := strconv.ParseBool(transportUseCertManager); err == nil {
			ensureTransport()
			cfg.Transport.UseCertManager = val
		}
	}

	if transportMaxConns := os.Getenv("CFGMS_TRANSPORT_MAX_CONNECTIONS"); transportMaxConns != "" {
		if val, err := strconv.Atoi(transportMaxConns); err == nil {
			ensureTransport()
			cfg.Transport.MaxConnections = val
		}
	}

	if transportKeepalive := os.Getenv("CFGMS_TRANSPORT_KEEPALIVE_PERIOD"); transportKeepalive != "" {
		if dur, err := time.ParseDuration(transportKeepalive); err == nil {
			ensureTransport()
			cfg.Transport.KeepalivePeriod = Duration(dur)
		}
	}

	if transportIdleTimeout := os.Getenv("CFGMS_TRANSPORT_IDLE_TIMEOUT"); transportIdleTimeout != "" {
		if dur, err := time.ParseDuration(transportIdleTimeout); err == nil {
			ensureTransport()
			cfg.Transport.IdleTimeout = Duration(dur)
		}
	}

	// HTTP API configuration environment variables
	envString("CFGMS_HTTP_LISTEN_ADDR", func() *string { return &cfg.ListenAddr })
}

// materializeTransport creates cfg.Transport when the file omitted the section.
func materializeTransport(cfg *Config) {
	if cfg.Transport == nil {
		cfg.Transport = &TransportConfig{}
	}
}

// applyEnvClusterOverrides applies the registration, HA, cluster storage,
// audit sink and cluster CA vault overrides.
func applyEnvClusterOverrides(cfg *Config) {
	// Registration configuration environment variables (Issue #1695).
	// CFGMS_REGISTRATION_WORKFLOW selects the approval workflow ("ip-trust",
	// "manual-review", "auto-approve"). Test/dev environments use this to opt
	// into "auto-approve" without mounting a config file.
	if regWorkflow := os.Getenv("CFGMS_REGISTRATION_WORKFLOW"); regWorkflow != "" {
		if cfg.Registration == nil {
			cfg.Registration = &RegistrationConfig{}
		}
		cfg.Registration.Workflow = regWorkflow
	}

	// HA mode environment variable (Issue #2119).
	// CFGMS_HA_MODE overrides ha.mode from the config file.
	// Valid values: "single", "blue-green", "cluster".
	if haMode := os.Getenv("CFGMS_HA_MODE"); haMode != "" {
		if cfg.HA == nil {
			cfg.HA = &HAConfig{}
		}
		cfg.HA.Mode = strings.ToLower(haMode)
	}

	applyEnvClusterStorageOverrides(cfg)

	// Audit sink environment variable (Issue #4036, ADR-033).
	// CFGMS_AUDIT_SINK overrides audit.sink ("local" or "worm").
	if auditSink := os.Getenv("CFGMS_AUDIT_SINK"); auditSink != "" {
		if cfg.Audit == nil {
			cfg.Audit = &AuditSinkConfig{}
		}
		cfg.Audit.Sink = strings.ToLower(auditSink)
	}

	applyEnvClusterCAOverrides(cfg)
}

// applyEnvClusterStorageOverrides applies the cluster storage DSN and session
// HMAC key overrides (Issue #2119).
func applyEnvClusterStorageOverrides(cfg *Config) {
	clusterStorage := func() *ClusterStorageConfig {
		storage := materializeStorage(cfg)
		if storage.Cluster == nil {
			storage.Cluster = &ClusterStorageConfig{}
		}
		return storage.Cluster
	}

	// CFGMS_STORAGE_CLUSTER_POSTGRES_DSN overrides storage.cluster.postgres_dsn.
	if pgDSN := os.Getenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN"); pgDSN != "" {
		clusterStorage().PostgresDSN = pgDSN
	}

	// CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY overrides storage.cluster.session_hmac_key.
	if hmacKey := os.Getenv("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY"); hmacKey != "" {
		clusterStorage().SessionHMACKey = hmacKey
	}
}

// applyEnvClusterCAOverrides applies the cluster CA vault overrides (Issue #2018).
// Vault token is intentionally NOT configurable here — it must come from
// OPENBAO_TOKEN or BAO_TOKEN environment variables, never from a config file.
func applyEnvClusterCAOverrides(cfg *Config) {
	clusterCA := func() *ClusterCAConfig {
		cc := materializeCertificate(cfg)
		if cc.ClusterCA == nil {
			cc.ClusterCA = &ClusterCAConfig{}
		}
		return cc.ClusterCA
	}

	if vaultAddr := os.Getenv("CFGMS_CLUSTER_CA_VAULT_ADDRESS"); vaultAddr != "" {
		clusterCA().VaultAddress = vaultAddr
	}
	if vaultKeyPath := os.Getenv("CFGMS_CLUSTER_CA_VAULT_KEY_PATH"); vaultKeyPath != "" {
		clusterCA().VaultKeyPath = vaultKeyPath
	}
}

// validateLoadedConfig runs the post-override validations in their fixed order.
func validateLoadedConfig(cfg *Config) error {
	if err := cfg.ValidateExecutionSecurity(); err != nil {
		return err
	}

	if err := validateLoadedCertificate(cfg.Certificate); err != nil {
		return err
	}

	if err := cfg.ValidateWebAuthn(); err != nil {
		return err
	}

	if err := cfg.ValidateSessionKeyAlgorithms(); err != nil {
		return err
	}

	if err := cfg.ValidateNotifications(); err != nil {
		return err
	}

	if err := cfg.ValidateStewardBinaryDownload(); err != nil {
		return err
	}

	return cfg.ValidateModuleTrust()
}

// validateLoadedCertificate checks the certificate section; nil passes.
func validateLoadedCertificate(cc *CertificateConfig) error {
	if cc != nil && cc.CAPath != "" {
		if err := ValidateCAPath(cc.CAPath); err != nil {
			return err
		}
	}
	return cc.ValidatePublicAPISource()
}

// ValidateCAPath returns an error when caPath's final component is not "ca".
// cert.NewManager always derives its real CA directory as filepath.Join(StoragePath,"ca"),
// so every caller must pass StoragePath = filepath.Dir(caPath). If the final component
// is not "ca", that derivation produces the wrong parent and the CA lands in the wrong
// place — or fails to load — without any obvious error message.
func ValidateCAPath(caPath string) error {
	clean := filepath.Clean(caPath)
	if filepath.Base(clean) != "ca" {
		return fmt.Errorf(
			"invalid certificate.ca_path %q: the final path component must be \"ca\" "+
				"(configured path would derive wrong CA storage parent %q; "+
				"rename the directory or update ca_path to end in /ca)",
			caPath, filepath.Dir(clean),
		)
	}
	return nil
}

// ValidateSessionKeyAlgorithms refuses a session_key_algorithms list that is empty
// (when set) or names an algorithm other than ES384 and ES256.
func (c *Config) ValidateSessionKeyAlgorithms() error {
	if c.SessionKeyAlgorithms == nil {
		return nil
	}
	if len(c.SessionKeyAlgorithms) == 0 {
		return fmt.Errorf("invalid session_key_algorithms: the list is empty; remove the setting for the default (%s, %s)",
			session.KeyAlgorithmES384, session.KeyAlgorithmES256)
	}
	for _, alg := range c.SessionKeyAlgorithms {
		if alg != session.KeyAlgorithmES256 && alg != session.KeyAlgorithmES384 {
			return fmt.Errorf("invalid session_key_algorithms entry %q: must be %s or %s",
				alg, session.KeyAlgorithmES384, session.KeyAlgorithmES256)
		}
	}
	return nil
}

// ValidateExecutionSecurity enforces the public-beta connected-execution
// contract after all file and environment paths have been resolved.
func (c *Config) ValidateExecutionSecurity() error {
	switch c.SecurityProfile {
	case "", SecurityProfileDevelopment, SecurityProfileTest:
		return nil
	case SecurityProfilePublicBeta:
		if !c.Execution.RequireSignedAdhoc {
			return fmt.Errorf("public-beta security profile requires execution.require_signed_adhoc: true")
		}
		if c.Transport == nil {
			return fmt.Errorf("public-beta security profile requires connected transport configuration")
		}
		if c.Certificate == nil || !c.Certificate.EnableCertManagement {
			return fmt.Errorf("public-beta security profile requires certificate management and signing roots")
		}
		if !c.Transport.UseCertManager {
			return fmt.Errorf("public-beta security profile requires transport.use_cert_manager: true")
		}
		return nil
	default:
		return fmt.Errorf("invalid security_profile %q: must be development, test, or public-beta", c.SecurityProfile)
	}
}

// ValidatePrivateListenerAddress requires a fixed numeric loopback or private
// address. Hostnames are rejected so DNS changes cannot turn a listener that
// passed startup validation into an Internet-facing listener later.
func ValidatePrivateListenerAddress(address string) error {
	if address == "" {
		return fmt.Errorf("address is required")
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("must be a host:port address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("host must be an explicit loopback or private IP address")
	}
	if !ip.IsLoopback() && !ip.IsPrivate() {
		return fmt.Errorf("host %q is not a loopback or private IP address", host)
	}

	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("a fixed numeric port from 1 to 65535 is required")
	}
	return nil
}

// Load loads the configuration using default search paths.
// This is a convenience wrapper around LoadWithPath("") for backward compatibility.
//
// Config file search order:
// 1. CFGMS_CONTROLLER_CONFIG environment variable
// 2. /etc/cfgms/controller.cfg (Unix) or C:\ProgramData\cfgms\controller.cfg (Windows)
// 3. ./controller.cfg
//
// If no config file is found, uses default configuration with environment variable overrides.
func Load() (*Config, error) {
	return LoadWithPath("")
}

// ToLoggingManagerConfig converts the controller logging config to pkg/logging config
func (lc *LoggingConfig) ToLoggingManagerConfig() *loggingPkg.LoggingConfig {
	if lc == nil {
		return loggingPkg.DefaultLoggingConfig("cfgms-controller", "controller")
	}

	// Parse flush interval duration
	flushInterval := 5 * time.Second
	if lc.FlushInterval != "" {
		if duration, err := time.ParseDuration(lc.FlushInterval); err == nil {
			flushInterval = duration
		}
	}

	// Convert subscribers configuration
	var subscribers []loggingPkg.SubscriberConfig
	for _, sub := range lc.Subscribers {
		subscribers = append(subscribers, loggingPkg.SubscriberConfig{
			Type:    sub.Type,
			Config:  sub.Config,
			Enabled: sub.Enabled,
		})
	}

	return &loggingPkg.LoggingConfig{
		Provider:          lc.Provider,
		Config:            lc.Config,
		Level:             lc.Level,
		ServiceName:       lc.ServiceName,
		Component:         lc.Component,
		BatchSize:         lc.BatchSize,
		FlushInterval:     flushInterval,
		AsyncWrites:       lc.AsyncWrites,
		BufferSize:        lc.BufferSize,
		RetentionDays:     lc.RetentionDays,
		CompressLogs:      lc.CompressLogs,
		TenantIsolation:   lc.TenantIsolation,
		EnableCorrelation: lc.EnableCorrelation,
		EnableTracing:     lc.EnableTracing,
		Subscribers:       subscribers,
	}
}

// ValidateCertificateArchitecture returns an error if the config explicitly requests
// the removed unified-mode architecture. Separated architecture is mandatory.
// See docs/security/certificate-architecture.md.
func (cc *CertificateConfig) ValidateCertificateArchitecture() error {
	if cc != nil && cc.Architecture == "unified" {
		return fmt.Errorf(
			"certificate architecture \"unified\" is no longer supported; " +
				"separated architecture is mandatory; " +
				"remove 'architecture: unified' from your configuration; " +
				"see docs/security/certificate-architecture.md#migrating-from-unified-mode",
		)
	}
	return nil
}

// ServerOrDefault returns the certificate.server section, or the default one when the
// section is null.
func (cc *CertificateConfig) ServerOrDefault() *ServerCertificateConfig {
	if cc.Server == nil {
		return defaultServerCertificate()
	}
	return cc.Server
}

// ValidatePublicAPISource refuses every certificate.public_api.source other than
// "internal". Stewards and cfg trust only the controller CA, so they cannot use a
// listener whose certificate comes from anywhere else. An unset source means internal.
func (cc *CertificateConfig) ValidatePublicAPISource() error {
	if cc == nil || cc.PublicAPI == nil {
		return nil
	}
	switch cc.PublicAPI.Source {
	case "", "internal":
		return nil
	default:
		return fmt.Errorf(
			"invalid certificate.public_api.source %q: use \"internal\"; "+
				"the controller CA issues the public API certificate",
			cc.PublicAPI.Source,
		)
	}
}

// GetIPTrustThreshold returns the IP-trust establishment threshold, defaulting
// to 30 minutes when not configured (Issue #1694).
func (rc *RegistrationConfig) GetIPTrustThreshold() time.Duration {
	if rc == nil || rc.IPTrustThreshold == 0 {
		return 30 * time.Minute
	}
	return rc.IPTrustThreshold.AsDuration()
}

// GetIPTrustDarkWindow returns the inactivity period after which a non-pre-seeded
// trusted IP range is auto-revoked, defaulting to 30 days (Issue #1697).
func (rc *RegistrationConfig) GetIPTrustDarkWindow() time.Duration {
	if rc == nil || rc.IPTrustDarkWindow == 0 {
		return 30 * 24 * time.Hour
	}
	return rc.IPTrustDarkWindow.AsDuration()
}

// GetPendingReviewTimeout returns the maximum time a pending registration may
// wait for operator action before it is auto-expired, defaulting to 5 days (Issue #1697).
func (rc *RegistrationConfig) GetPendingReviewTimeout() time.Duration {
	if rc == nil || rc.PendingReviewTimeout == 0 {
		return 5 * 24 * time.Hour
	}
	return rc.PendingReviewTimeout.AsDuration()
}

// GetEnrollmentLinkTTL returns the validity window for a single-use passkey
// enrollment magic link, defaulting to 72 hours when not configured (Issue #2966).
func (rc *RegistrationConfig) GetEnrollmentLinkTTL() time.Duration {
	if rc == nil || rc.EnrollmentLinkTTL == 0 {
		return 72 * time.Hour
	}
	return rc.EnrollmentLinkTTL.AsDuration()
}
