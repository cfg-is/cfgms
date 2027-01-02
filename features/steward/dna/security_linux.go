//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

const linuxSecCmdTimeout = 30 * time.Second
const linuxSUIDTimeout = 10 * time.Second

// CollectUsers gathers user account information on Linux.
// Parses /etc/passwd (getent passwd fallback). Emits: local_user_count,
// root_account_locked, domain_joined, domain_name.
func (l *LinuxSecurityCollector) CollectUsers(ctx context.Context, attributes map[string]string) error {
	userCount, err := linuxParsePasswdCount()
	if err != nil {
		userCount = linuxGetentUserCount(ctx)
	}
	attributes["local_user_count"] = fmt.Sprintf("%d", userCount)

	l.checkRootLocked(ctx, attributes)
	if err := l.collectDomainMembership(ctx, attributes); err != nil {
		// The slow read reports "false" when no source shows a membership;
		// what CollectDomain last read for certain wins over it.
		if attributes["domain_joined"] == "" {
			attributes["domain_joined"] = "false"
		}
	}
	return nil
}

// CollectDomain reads the domain membership. Nothing is set when it is not
// certain.
func (l *LinuxSecurityCollector) CollectDomain(ctx context.Context, attributes map[string]string) error {
	read := make(map[string]string)
	if err := l.collectDomainMembership(ctx, read); err != nil {
		return err
	}
	mergeAttributes(attributes, read)
	return nil
}

// CollectGroups gathers group and local admin counts on Linux.
// Emits: local_group_count, local_admins_count (members of sudo/wheel — count only).
func (l *LinuxSecurityCollector) CollectGroups(_ context.Context, attributes map[string]string) error {
	groupCount, adminsCount := linuxParseGroupFile()
	attributes["local_group_count"] = fmt.Sprintf("%d", groupCount)
	attributes["local_admins_count"] = fmt.Sprintf("%d", adminsCount)
	return nil
}

// CollectPermissions gathers file permission and system security state on Linux.
// Emits: sudo_installed, suid_binary_count, luks_encrypted_devices, luks_device_names,
// av_products_detected.
func (l *LinuxSecurityCollector) CollectPermissions(ctx context.Context, attributes map[string]string) error {
	l.checkSudoInstalled(attributes)
	l.collectSUIDBinaries(ctx, attributes)
	l.collectLUKSState(ctx, attributes)
	l.collectAVProducts(ctx, attributes)
	return nil
}

// CollectCertificates is not specifically implemented for Linux; delegates to the generic stub.
func (l *LinuxSecurityCollector) CollectCertificates(ctx context.Context, attributes map[string]string) error {
	return (&GenericSecurityCollector{}).CollectCertificates(ctx, attributes)
}

// linuxParsePasswdCount counts user entries in /etc/passwd.
func linuxParsePasswdCount() (int, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line != "" && !strings.HasPrefix(line, "#") {
			count++
		}
	}
	return count, scanner.Err()
}

// linuxGetentUserCount uses getent passwd as a fallback user counter.
func linuxGetentUserCount(ctx context.Context) int {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSecCmdTimeout)
	defer cancel()

	output, err := exec.CommandContext(cmdCtx, "getent", "passwd").Output()
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(output), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

// checkRootLocked checks whether the root account is locked using passwd -S root (argv form only).
// Defaults to "false" (unlocked) when the command is unavailable (requires root).
func (l *LinuxSecurityCollector) checkRootLocked(ctx context.Context, attributes map[string]string) {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSecCmdTimeout)
	defer cancel()

	output, err := exec.CommandContext(cmdCtx, "passwd", "-S", "root").Output()
	if err != nil {
		attributes["root_account_locked"] = "false"
		return
	}

	// Output: "root L|P|NP date min max warn inact"
	// L=locked, P=password set, NP=no password
	fields := strings.Fields(strings.TrimSpace(string(output)))
	if len(fields) >= 2 && fields[1] == "L" {
		attributes["root_account_locked"] = "true"
	} else {
		attributes["root_account_locked"] = "false"
	}
}

// Sources of the domain membership. Variables so that tests can point them at
// their own files.
var (
	linuxRealmCommand      = "realm"
	linuxSSSDConfPath      = "/etc/sssd/sssd.conf"
	linuxWinbindConfigPath = "/etc/winbind.conf"
)

// collectDomainMembership checks AD/LDAP domain membership on Linux.
// Priority: realm list → /etc/sssd/sssd.conf → /etc/winbind.conf presence.
// An error means that a source could not be asked: a membership that another
// source shows is still set, but "false" never is.
func (l *LinuxSecurityCollector) collectDomainMembership(ctx context.Context, attributes map[string]string) error {
	realm, realmErr := linuxRealmDomain(ctx)
	if realm != "" {
		attributes["domain_joined"] = "true"
		attributes["domain_name"] = logging.SanitizeLogValue(realm)
		return nil
	}

	// Fallback: /etc/sssd/sssd.conf
	domain, sssdErr := linuxSSSDDomain()
	if domain != "" {
		attributes["domain_joined"] = "true"
		attributes["domain_name"] = logging.SanitizeLogValue(domain)
		return realmErr
	}

	// Fallback: /etc/winbind.conf presence (winbind/Samba)
	_, winbindErr := os.Stat(linuxWinbindConfigPath)
	if winbindErr == nil {
		attributes["domain_joined"] = "true"
		return errors.Join(realmErr, sssdErr)
	}
	if errors.Is(winbindErr, fs.ErrNotExist) {
		winbindErr = nil
	}

	if err := errors.Join(realmErr, sssdErr, winbindErr, ctx.Err()); err != nil {
		return fmt.Errorf("domain membership is not certain: %w", err)
	}
	attributes["domain_joined"] = "false"
	return nil
}

// linuxRealmDomain returns the first realm that "realm list" names. A host
// without the command has no realm and no error.
func linuxRealmDomain(ctx context.Context) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSecCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, linuxRealmCommand, "list") // #nosec G204 -- fixed command name
	// A child of the command that keeps the pipe open must not outlast the limit.
	cmd.WaitDelay = time.Second
	output, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("realm list: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		// First non-indented non-empty line is the realm name
		if line != "" && !strings.HasPrefix(line, " ") {
			return strings.TrimSpace(line), nil
		}
	}
	return "", nil
}

// linuxSSSDDomain extracts the first domain from /etc/sssd/sssd.conf. A missing
// file gives no domain and no error.
func linuxSSSDDomain() (string, error) {
	f, err := os.Open(linuxSSSDConfPath)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if domain := sssdDomainsLine(scanner.Text()); domain != "" {
			return domain, nil
		}
	}
	return "", scanner.Err()
}

// sssdDomainsLine returns the first domain of a "domains = a, b" line.
func sssdDomainsLine(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "domains") {
		return ""
	}
	_, domains, found := strings.Cut(line, "=")
	if !found {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimSpace(domains), ",")
	return strings.TrimSpace(first)
}

// linuxParseGroupFile counts groups and sudo/wheel member counts from /etc/group.
// Returns (total group count, admin member count). Names are never stored.
func linuxParseGroupFile() (int, int) {
	f, err := os.Open("/etc/group")
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()

	groupCount := 0
	adminsCount := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		groupCount++

		// Format: name:password:gid:member1,member2,...
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		name := parts[0]
		if name != "sudo" && name != "wheel" {
			continue
		}
		members := strings.TrimSpace(parts[3])
		if members != "" {
			adminsCount += len(strings.Split(members, ","))
		}
	}
	return groupCount, adminsCount
}

// checkSudoInstalled sets sudo_installed=true/false by checking common binary paths.
func (l *LinuxSecurityCollector) checkSudoInstalled(attributes map[string]string) {
	sudoPaths := []string{"/usr/bin/sudo", "/usr/local/bin/sudo", "/bin/sudo"}
	for _, p := range sudoPaths {
		if _, err := os.Stat(p); err == nil {
			attributes["sudo_installed"] = "true"
			return
		}
	}
	attributes["sudo_installed"] = "false"
}

// collectSUIDBinaries enumerates SUID binaries in standard system bin directories.
// Bounded to /usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin with -xdev
// -maxdepth 3 and a hard 10-second exec.CommandContext timeout. Omits the
// attribute silently on permission denied or timeout.
func (l *LinuxSecurityCollector) collectSUIDBinaries(ctx context.Context, attributes map[string]string) {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSUIDTimeout)
	defer cancel()

	output, err := exec.CommandContext(cmdCtx,
		"find",
		"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"-xdev", "-maxdepth", "3",
		"-perm", "/4000",
		"-type", "f",
	).Output()
	if err != nil {
		// Permission denied or timeout — omit attribute per spec
		return
	}

	count := 0
	for _, line := range strings.Split(string(output), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	attributes["suid_binary_count"] = fmt.Sprintf("%d", count)
}

// collectLUKSState detects LUKS-encrypted block devices via lsblk.
// Emits luks_encrypted_devices (count) and luks_device_names (comma-separated).
func (l *LinuxSecurityCollector) collectLUKSState(ctx context.Context, attributes map[string]string) {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSecCmdTimeout)
	defer cancel()

	output, err := exec.CommandContext(cmdCtx, "lsblk", "-o", "NAME,FSTYPE").Output()
	if err != nil {
		attributes["luks_encrypted_devices"] = "0"
		return
	}

	var luksNames []string
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "crypto_LUKS" {
			// Strip lsblk tree-drawing characters from the NAME column
			name := strings.TrimLeft(fields[0], "└├─│ ")
			luksNames = append(luksNames, name)
		}
	}

	attributes["luks_encrypted_devices"] = fmt.Sprintf("%d", len(luksNames))
	if len(luksNames) > 0 {
		attributes["luks_device_names"] = strings.Join(luksNames, ",")
	}
}

// collectAVProducts detects common Linux AV agents by process presence and binary path.
// Best-effort: absence does not imply absence of AV.
func (l *LinuxSecurityCollector) collectAVProducts(ctx context.Context, attributes map[string]string) {
	avChecks := []struct {
		proc    string
		paths   []string
		product string
	}{
		{"clamd", []string{"/usr/sbin/clamd", "/usr/bin/clamd"}, "ClamAV"},
		{"falcond", []string{"/opt/CrowdStrike/falcond"}, "CrowdStrike Falcon"},
		{"ds_agent", []string{"/opt/ds_agent/ds_agent"}, "TrendMicro DSA"},
	}

	var detected []string
	for _, av := range avChecks {
		if linuxIsProcessRunning(ctx, av.proc) || linuxAnyPathExists(av.paths) {
			detected = append(detected, av.product)
		}
	}

	if len(detected) == 0 {
		attributes["av_products_detected"] = "none"
	} else {
		attributes["av_products_detected"] = strings.Join(detected, ",")
	}
}

// linuxIsProcessRunning checks whether a named process is running via pgrep -c.
func linuxIsProcessRunning(ctx context.Context, name string) bool {
	cmdCtx, cancel := context.WithTimeout(ctx, linuxSecCmdTimeout)
	defer cancel()

	// #nosec G204 -- name comes only from the compile-time avChecks table and is
	// passed as a single pgrep argv under a fixed timeout, without a shell.
	output, err := exec.CommandContext(cmdCtx, "pgrep", "-c", name).Output()
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(output)))
	return err == nil && n > 0
}

// linuxAnyPathExists returns true if at least one path in the list exists on disk.
func linuxAnyPathExists(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
