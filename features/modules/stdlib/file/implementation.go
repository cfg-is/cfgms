// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package file

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/security"
)

// fileModule implements the Module interface for file, directory, and symlink management.
type fileModule struct {
	// Embed default logging support for automatic injection capability
	modules.DefaultLoggingSupport
	// configuredBasePath is populated by Set() from the operator's AllowedBasePath YAML field.
	// It has no default — Get() returns ErrAllowedBasePathRequired until Set() or Configure() is called.
	configuredBasePath string
}

// New creates a new instance of the file module
func New() modules.Module {
	return &fileModule{}
}

// Configure extracts AllowedBasePath from the operator config so that Get() can
// safely read the current resource state before Set() is called.
// This implements modules.Configurable and is called by the execution engine
// before the Get→Compare→Set→Verify cycle begins.
func (m *fileModule) Configure(config modules.ConfigState) error {
	if config == nil {
		return ErrAllowedBasePathRequired
	}
	configMap := config.AsMap()
	basePath, _ := configMap["allowed_base_path"].(string)
	if basePath == "" || !filepath.IsAbs(basePath) {
		return ErrAllowedBasePathRequired
	}
	m.configuredBasePath = basePath
	return nil
}

// Get returns the current state of the resource at resourceID.
//
// The returned FileConfig reflects the on-disk type:
//   - Regular file → Type "file" with content, permissions, ownership
//   - Directory    → Type "directory" with permissions, ownership
//   - Absent       → State "absent"
func (m *fileModule) Get(ctx context.Context, resourceID string) (modules.ConfigState, error) {
	if resourceID == "" {
		return nil, modules.ErrInvalidResourceID
	}

	if m.configuredBasePath == "" {
		return nil, ErrAllowedBasePathRequired
	}

	cleanPath, err := security.ValidateAndCleanPath(m.configuredBasePath, resourceID)
	if err != nil {
		return nil, err
	}

	// #nosec G304 -- path validated by security.ValidateAndCleanPath above
	info, err := os.Stat(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &FileConfig{
				State:           "absent",
				AllowedBasePath: m.configuredBasePath,
			}, nil
		}
		return nil, err
	}

	if info.IsDir() {
		return m.getDirectory(cleanPath, resourceID)
	}
	return m.getFile(cleanPath, resourceID)
}

func (m *fileModule) getFile(cleanPath, resourceID string) (modules.ConfigState, error) {
	content, err := security.SecureReadFile(m.configuredBasePath, resourceID)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}

	owner, group, err := getFileOwnership(info)
	if err != nil {
		return nil, err
	}

	aclData, err := getFileACL(cleanPath)
	if err != nil {
		return nil, err
	}

	return &FileConfig{
		Type:            "file",
		State:           "present",
		Content:         string(content),
		Permissions:     getFilePermissions(info),
		Owner:           owner,
		Group:           group,
		AllowedBasePath: m.configuredBasePath,
		WindowsACL:      aclData,
	}, nil
}

func (m *fileModule) getDirectory(cleanPath, resourceID string) (modules.ConfigState, error) {
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}

	perms := getFilePermissions(info)

	ownerName, groupName, err := getFileOwnership(info)
	if err != nil {
		return nil, fmt.Errorf("failed to get directory ownership: %w", err)
	}

	aclData, err := getFileACL(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("getDirectoryACL: %w", err)
	}

	return &FileConfig{
		Type:            "directory",
		State:           "present",
		Path:            resourceID,
		Permissions:     perms,
		Owner:           ownerName,
		Group:           groupName,
		AllowedBasePath: m.configuredBasePath,
		WindowsACL:      aclData,
	}, nil
}

// Set creates or updates the resource described by config at resourceID.
// Dispatches to the file, directory, or symlink implementation based on config.Type.
func (m *fileModule) Set(ctx context.Context, resourceID string, config modules.ConfigState) error {
	if resourceID == "" {
		return modules.ErrInvalidResourceID
	}
	if config == nil {
		return modules.ErrInvalidInput
	}

	fileConfig, err := extractFileConfig(config.AsMap())
	if err != nil {
		return err
	}

	if fileConfig.AllowedBasePath == "" || !filepath.IsAbs(fileConfig.AllowedBasePath) {
		return ErrAllowedBasePathRequired
	}

	cleanPath, err := security.ValidateAndCleanPath(fileConfig.AllowedBasePath, resourceID)
	if err != nil {
		return err
	}
	m.configuredBasePath = fileConfig.AllowedBasePath

	// Local steward settings live in the boot config; a delivered resource
	// must never create, modify, delete or chmod them (Issue #5146).
	if security.IsProtectedBootConfigPath(cleanPath) {
		return ErrProtectedBootConfig
	}

	switch fileConfig.resolvedType() {
	case "symlink":
		return ErrSymlinkNotSupported
	case "directory":
		return m.setDirectory(ctx, resourceID, cleanPath, fileConfig)
	default: // "file"
		return m.setFile(ctx, resourceID, cleanPath, fileConfig)
	}
}

// extractFileConfig builds a FileConfig from the config map produced by AsMap().
// It refuses a declared mode the module cannot use.
func extractFileConfig(configMap map[string]interface{}) (*FileConfig, error) {
	mode, err := declaredMode(configMap)
	if err != nil {
		return nil, err
	}
	fc := &FileConfig{Permissions: mode}

	if v, ok := configMap["type"].(string); ok {
		fc.Type = v
	}
	if v, ok := configMap["state"].(string); ok {
		fc.State = v
	}
	if v, ok := configMap["content"].(string); ok {
		fc.Content = v
	}
	if v, ok := configMap["owner"].(string); ok {
		fc.Owner = v
	}
	if v, ok := configMap["group"].(string); ok {
		fc.Group = v
	}
	if v, ok := configMap["allowed_base_path"].(string); ok {
		fc.AllowedBasePath = v
	}
	if v, ok := configMap["windows_acl"].(*modules.WindowsACL); ok {
		fc.WindowsACL = v
	}
	if v, ok := configMap["path"].(string); ok {
		fc.Path = v
	}
	if v, ok := configMap["recursive"].(bool); ok {
		fc.Recursive = v
	}

	return fc, nil
}

// setFile writes or removes a regular file.
func (m *fileModule) setFile(ctx context.Context, resourceID, cleanPath string, fileConfig *FileConfig) error {
	logger := m.GetEffectiveLogger(logging.ForModule("file"))
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)

	logger.InfoCtx(ctx, "Starting file configuration",
		"operation", "file_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"tenant_id", tenantID,
		"resource_type", "file")

	if fileConfig.State == "absent" {
		return m.removeFile(ctx, logger, resourceID, cleanPath)
	}

	// Unix permission bits are not enforced on NTFS. Reject them explicitly rather than
	// silently dropping a security-relevant field — Windows targets use windows_acl.
	if !platformSupportsPermissions() && fileConfig.Permissions != 0 {
		logger.ErrorCtx(ctx, "unix-style permissions are not supported on this platform",
			"operation", "file_set",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "PERMISSIONS_NOT_SUPPORTED")
		return ErrPermissionsNotSupportedOnPlatform
	}

	exactMode, err := prepareFileConfig(ctx, logger, resourceID, fileConfig)
	if err != nil {
		return err
	}
	expectation, actual, err := writeConfiguredFile(ctx, logger, resourceID, cleanPath, fileConfig, exactMode)
	if err != nil {
		return err
	}

	logger.InfoCtx(ctx, "File configuration completed successfully", completionFields(resourceID, fileConfig, expectation, actual)...)

	return nil
}

// prepareFileConfig fills in the default mode when none is declared and validates
// the config. It reports whether the declared mode is to be enforced exactly.
func prepareFileConfig(ctx context.Context, logger logging.Logger, resourceID string, fileConfig *FileConfig) (bool, error) {
	// Only a declared mode is enforced exactly. Without one the create mode stays
	// umask-reduced and an existing mode is kept, so the module never makes a file
	// more open than the host's umask or the file's current mode allows.
	exactMode := fileConfig.Permissions != 0
	if fileConfig.Permissions == 0 && fileConfig.WindowsACL == nil {
		fileConfig.Permissions = int(defaultFileMode())
	}

	if err := fileConfig.Validate(); err != nil {
		logger.ErrorCtx(ctx, "File configuration validation failed",
			"operation", "file_set",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "CONFIG_VALIDATION_FAILED",
			"error_details", logging.SanitizeLogValue(err.Error()))
		return false, err
	}
	return exactMode, nil
}

// writeConfiguredFile writes the content, applies ownership and the Windows ACL,
// and then, without a declared mode on Unix, checks a newly created file against
// the umask expectation. The check runs last so that a reported mode mismatch
// leaves the file fully configured.
func writeConfiguredFile(ctx context.Context, logger logging.Logger, resourceID, cleanPath string, fileConfig *FileConfig, exactMode bool) (*umaskExpectation, os.FileMode, error) {
	expectation := noteUmaskExpectation(ctx, logger, resourceID, cleanPath, exactMode)
	// #nosec G115 -- FileConfig.Validate bounds permissions to the portable
	// 0000..0777 mode range before converting to os.FileMode.
	if err := writeFileContent(fileConfig.AllowedBasePath, resourceID, []byte(fileConfig.Content), os.FileMode(fileConfig.Permissions), exactMode); err != nil {
		return nil, 0, err
	}
	if err := applyFileMetadata(ctx, logger, resourceID, cleanPath, fileConfig); err != nil {
		return nil, 0, err
	}
	actual, err := expectation.check(ctx, logger, resourceID, cleanPath)
	return expectation, actual, err
}

// applyFileMetadata applies ownership and, when declared, the Windows ACL.
func applyFileMetadata(ctx context.Context, logger logging.Logger, resourceID, cleanPath string, fileConfig *FileConfig) error {
	if err := setOwnership(ctx, cleanPath, fileConfig.Owner, fileConfig.Group, logger, resourceID); err != nil {
		return err
	}

	if fileConfig.WindowsACL != nil {
		if err := setFileACL(cleanPath, fileConfig.WindowsACL); err != nil {
			logger.ErrorCtx(ctx, "Failed to set Windows ACL",
				"operation", "file_set",
				"resource_id", logging.SanitizeLogValue(resourceID),
				"error_code", "WINDOWS_ACL_FAILED",
				"error_details", logging.SanitizeLogValue(err.Error()))
			return err
		}
	}
	return nil
}

// completionFields returns the fields of the completion line. Without a declared
// mode on Unix it reports the mode on disk, and the umask expectation when this
// write created the file.
func completionFields(resourceID string, fileConfig *FileConfig, expectation *umaskExpectation, actual os.FileMode) []interface{} {
	permissions := fmt.Sprintf("0%o", fileConfig.Permissions)
	if expectation != nil {
		permissions = fmt.Sprintf("0%o", uint32(actual))
	}
	fields := []interface{}{
		"operation", "file_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"file_size", len(fileConfig.Content),
		"permissions", permissions,
	}
	if expectation != nil && expectation.isNew {
		fields = append(fields, "umask", octalMode(expectation.umask), "expected_mode", octalMode(expectation.expected))
	}
	return append(fields, "status", "completed")
}

// removeFile removes the regular file at cleanPath; an already absent file is not an error.
func (m *fileModule) removeFile(ctx context.Context, logger logging.Logger, resourceID, cleanPath string) error {
	// #nosec G304 -- path validated by security.ValidateAndCleanPath in Set
	if err := os.Remove(cleanPath); err != nil {
		if os.IsNotExist(err) {
			logger.InfoCtx(ctx, "File already absent",
				"operation", "file_set",
				"resource_id", logging.SanitizeLogValue(resourceID),
				"status", "no_change")
			return nil
		}
		logger.ErrorCtx(ctx, "Failed to remove file",
			"operation", "file_set",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "FILE_REMOVAL_FAILED",
			"error_details", logging.SanitizeLogValue(err.Error()))
		return err
	}
	logger.InfoCtx(ctx, "File removed successfully",
		"operation", "file_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"status", "completed")
	return nil
}

// writeFileContent writes data with exactly perm when exactMode, otherwise with
// perm as the create mode only.
func writeFileContent(basePath, resourceID string, data []byte, perm os.FileMode, exactMode bool) error {
	if exactMode {
		return security.SecureWriteFileExactPerms(basePath, resourceID, data, perm)
	}
	return security.SecureWriteFileWithPerms(basePath, resourceID, data, perm)
}

// setDirectory creates or updates a directory.
func (m *fileModule) setDirectory(ctx context.Context, resourceID, cleanPath string, fileConfig *FileConfig) error {
	logger := m.GetEffectiveLogger(logging.ForModule("file"))
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)

	logger.InfoCtx(ctx, "Starting directory configuration",
		"operation", "directory_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"tenant_id", tenantID,
		"resource_type", "directory")

	if fileConfig.State == "absent" {
		return ErrDirectoryDeletionNotSupported
	}

	// Unix permission bits are not enforced on NTFS. Reject them explicitly rather than
	// silently dropping a security-relevant field — Windows targets use windows_acl.
	if !platformSupportsPermissions() && fileConfig.Permissions != 0 {
		logger.ErrorCtx(ctx, "unix-style permissions are not supported on this platform",
			"operation", "directory_set",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "PERMISSIONS_NOT_SUPPORTED")
		return ErrPermissionsNotSupportedOnPlatform
	}

	exactMode := fileConfig.Permissions != 0
	if fileConfig.Permissions == 0 && fileConfig.WindowsACL == nil {
		fileConfig.Permissions = int(defaultDirectoryMode())
	}

	if err := fileConfig.Validate(); err != nil {
		logger.ErrorCtx(ctx, "Directory configuration validation failed",
			"operation", "directory_set",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "CONFIG_VALIDATION_FAILED",
			"error_details", err.Error())
		return err
	}
	// #nosec G115 -- FileConfig.Validate bounds permissions to the portable
	// 0000..0777 mode range before converting to os.FileMode.
	mode, err := ensureDirectory(cleanPath, os.FileMode(fileConfig.Permissions), exactMode, fileConfig.Recursive)
	if err != nil {
		return err
	}

	if err := setOwnership(ctx, cleanPath, fileConfig.Owner, fileConfig.Group, logger, resourceID); err != nil {
		return err
	}

	if fileConfig.WindowsACL != nil {
		if err := setFileACL(cleanPath, fileConfig.WindowsACL); err != nil {
			logger.ErrorCtx(ctx, "Failed to set Windows ACL",
				"operation", "directory_set",
				"resource_id", logging.SanitizeLogValue(resourceID),
				"error_code", "WINDOWS_ACL_FAILED",
				"error_details", err.Error())
			return fmt.Errorf("setDirectoryACL: %w", err)
		}
	}

	logger.InfoCtx(ctx, "Directory configuration completed successfully",
		"operation", "directory_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"tenant_id", tenantID,
		"resource_type", "directory",
		"path", logging.SanitizeLogValue(cleanPath),
		"permissions", fmt.Sprintf("0%o", uint32(mode)),
		"status", "completed")

	return nil
}

// ensureDirectory creates the directory at cleanPath when it is missing. A new
// directory gets exactly mode, whatever the umask; an existing one gets it only when
// exactMode, and otherwise keeps its own. It returns the mode the directory then has.
func ensureDirectory(cleanPath string, mode os.FileMode, exactMode, recursive bool) (os.FileMode, error) {
	info, err := os.Stat(cleanPath)
	switch {
	case os.IsNotExist(err):
		if err := createDirectory(cleanPath, mode, recursive); err != nil {
			return 0, err
		}
	case err != nil:
		return 0, fmt.Errorf("failed to stat path: %w", err)
	case !info.IsDir():
		return 0, ErrNotADirectory
	case !exactMode && platformSupportsPermissions():
		// The no-follow open refuses a path that is no longer a directory, as the
		// chmod below does, before the caller changes the ownership.
		kept, err := modeNoFollow(cleanPath, true)
		if err != nil {
			return 0, fmt.Errorf("failed to read directory mode: %w", err)
		}
		return kept, nil
	}

	if platformSupportsPermissions() {
		if err := chmodNoFollow(cleanPath, mode, true); err != nil {
			return 0, fmt.Errorf("failed to set permissions: %w", err)
		}
	}
	return mode, nil
}

// createDirectory creates the directory at cleanPath and, when recursive, its missing
// parents. It fails when cleanPath exists by then: os.MkdirAll would accept a
// directory that somebody else just made, and the caller would change its mode.
func createDirectory(cleanPath string, mode os.FileMode, recursive bool) error {
	parent := filepath.Dir(cleanPath)
	if recursive {
		if err := os.MkdirAll(parent, mode); err != nil {
			return fmt.Errorf("failed to create parent directory: %w", err)
		}
	} else if _, err := os.Stat(parent); err != nil {
		if os.IsNotExist(err) {
			return ErrRecursiveRequired
		}
		return fmt.Errorf("failed to stat parent directory: %w", err)
	}
	if err := os.Mkdir(cleanPath, mode); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}
	return nil
}

// setOwnership applies the owner and group to cleanPath. No-op when both are empty.
func setOwnership(ctx context.Context, cleanPath, owner, group string, logger logging.Logger, resourceID string) error {
	if owner == "" && group == "" {
		return nil
	}

	switch runtime.GOOS {
	case "linux", "darwin":
		uid, gid := -1, -1
		if owner != "" {
			u, err := user.Lookup(owner)
			if err != nil {
				return ErrInvalidOwner
			}
			parsedUID, err := strconv.Atoi(u.Uid)
			if err != nil {
				return fmt.Errorf("failed to parse UID for owner %q: %w", owner, err)
			}
			uid = parsedUID
		}
		if group != "" {
			g, err := user.LookupGroup(group)
			if err != nil {
				return ErrInvalidGroup
			}
			parsedGID, err := strconv.Atoi(g.Gid)
			if err != nil {
				return fmt.Errorf("failed to parse GID for group %q: %w", group, err)
			}
			gid = parsedGID
		}
		// #nosec G304 -- cleanPath validated by security.ValidateAndCleanPath before this call
		if err := chownNoFollow(cleanPath, uid, gid, false); err != nil {
			logger.ErrorCtx(ctx, "Failed to set ownership",
				"resource_id", logging.SanitizeLogValue(resourceID),
				"error_code", "OWNERSHIP_FAILED",
				"path", logging.SanitizeLogValue(cleanPath),
				"owner", logging.SanitizeLogValue(owner),
				"group", logging.SanitizeLogValue(group),
				"error_details", err.Error())
			return fmt.Errorf("failed to set ownership: %w", err)
		}

	case "windows":
		if owner != "" {
			if _, err := user.Lookup(owner); err != nil {
				return ErrInvalidOwner
			}
		}

	default:
		logger.ErrorCtx(ctx, "Unsupported platform for ownership",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error_code", "UNSUPPORTED_PLATFORM",
			"platform", runtime.GOOS)
		return modules.ErrUnsupportedPlatform
	}

	return nil
}

// defaultDirectoryMode returns the default directory mode for this platform.
func defaultDirectoryMode() os.FileMode {
	if platformSupportsPermissions() {
		return 0755
	}
	return 0777
}

// umaskExpectation is the mode a file written without declared permissions is
// expected to get, noted before the write.
type umaskExpectation struct {
	umask    os.FileMode
	expected os.FileMode
	isNew    bool
}

// noteUmaskExpectation logs the umask and the mode a new file is expected to get.
// It returns nil for a declared mode and on platforms without a umask.
func noteUmaskExpectation(ctx context.Context, logger logging.Logger, resourceID, cleanPath string, exactMode bool) *umaskExpectation {
	if exactMode {
		return nil
	}
	umask, ok := processUmask()
	if !ok {
		return nil
	}
	_, err := os.Lstat(cleanPath)
	e := &umaskExpectation{umask: umask, expected: defaultFileMode() &^ umask, isNew: errors.Is(err, os.ErrNotExist)}
	logger.DebugCtx(ctx, "No permissions declared; a new file gets the default mode reduced by the process umask, an existing file keeps its mode",
		"operation", "file_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"umask", octalMode(e.umask),
		"default_mode", octalMode(defaultFileMode()),
		"expected_mode", octalMode(e.expected),
		"file_exists", !e.isNew)
	return e
}

// check returns the mode of the written file and, when the file was created by
// this write, ErrUnexpectedFileMode if that mode is not the expected one. A nil
// expectation checks nothing.
func (e *umaskExpectation) check(ctx context.Context, logger logging.Logger, resourceID, cleanPath string) (os.FileMode, error) {
	if e == nil {
		return 0, nil
	}
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return 0, err
	}
	actual := info.Mode().Perm()
	if !e.isNew || actual == e.expected {
		return actual, nil
	}
	logger.ErrorCtx(ctx, "New file does not have the default mode reduced by the process umask",
		"operation", "file_set",
		"resource_id", logging.SanitizeLogValue(resourceID),
		"error_code", "UNEXPECTED_FILE_MODE",
		"umask", octalMode(e.umask),
		"expected_mode", octalMode(e.expected),
		"actual_mode", octalMode(actual))
	return actual, fmt.Errorf("%w: mode %s, expected %s (default mode %s, umask %s); declare permissions to enforce a mode",
		ErrUnexpectedFileMode, octalMode(actual), octalMode(e.expected), octalMode(defaultFileMode()), octalMode(e.umask))
}

func octalMode(mode os.FileMode) string {
	return fmt.Sprintf("%04o", uint32(mode))
}
