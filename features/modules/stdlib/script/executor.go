// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/security"
)

// reapGracePeriod bounds how long Execute waits for cmd.Wait to return after it
// has terminated a timed-out process tree. A successful tree kill closes the
// inherited pipe handles and Wait returns almost immediately, well within this
// window; the timer only fires in the pathological case where a handle lingers,
// guaranteeing Execute returns rather than wedging the steward's exec channel
// indefinitely (Issue #2715).
const reapGracePeriod = 10 * time.Second

// Executor handles cross-platform script execution
type Executor struct {
	config         *ScriptConfig
	logger         logging.Logger
	secretStore    interfaces.SecretStore
	secretBindings []ParamBinding

	// stagingBase is the directory scripts are staged in before they run. Empty
	// means the platform default (platformScriptStagingBase): the system
	// temporary directory on Unix, %ProgramData%\cfgms\script-staging on
	// Windows. Tests set it.
	stagingBase string

	// onStart, when set, is called once the script's root process has started
	// (and on Windows has been assigned to its Job Object), before Execute
	// waits for it. See SetOnStart.
	onStart func(StartedProcess)
}

// SetOnStart sets fn to be called with the script's root process right after
// it has started and, on Windows, has been assigned to the Job Object that
// holds every process of the run. fn runs on the goroutine that called
// Execute, before Execute waits for the script; it must return promptly. The
// per-run API relay uses it to learn which process tree it serves.
func (e *Executor) SetOnStart(fn func(StartedProcess)) {
	e.onStart = fn
}

// NewExecutor creates a new script executor with the given configuration
func NewExecutor(config *ScriptConfig) *Executor {
	return &Executor{
		config: config,
		logger: logging.NewLogger("info"),
	}
}

// NewExecutorWithSecrets creates a script executor that resolves secret
// bindings from the provided store at execution time. Secrets are delivered
// via process-scoped environment variables and cleared after the script exits.
func NewExecutorWithSecrets(config *ScriptConfig, store interfaces.SecretStore, bindings []ParamBinding) *Executor {
	return &Executor{
		config:         config,
		logger:         logging.NewLogger("info"),
		secretStore:    store,
		secretBindings: bindings,
	}
}

// Execute runs the script and returns the execution result
func (e *Executor) Execute(ctx context.Context) (*ExecutionResult, error) {
	startTime := time.Now()

	// Enhanced security monitoring: Log script execution details
	e.logger.Info("Script execution initiated",
		"shell", e.config.Shell,
		"working_dir", e.config.WorkingDir,
		"timeout", e.config.Timeout,
		"content_hash", hashScriptContent(e.config.Content),
		"env_vars", len(e.config.Environment),
		"execution_context", string(e.config.ExecutionContext))

	// Resolve param bindings before building the command. All params — both
	// secret-store and literal — are injected exclusively into cmd.Env on the
	// child process; the parent process environment is never modified, eliminating
	// race conditions at 50k+ steward scale and preventing value leakage via
	// /proc/pid/cmdline (Linux), ps output, or Windows Event 4688.
	//
	// Env var naming by binding type:
	//   secret-store  → SecretEnvVarName(): CFGMS_SECRET_<PARAM> on Windows (avoids
	//                   Event 4688 cmdline logging), <PARAM> on Unix (12-factor)
	//   literal       → ParamEnvVarName(): CFGMS_PARAM_<PARAM> on all platforms —
	//                   namespaced to prevent shadowing standard env vars (e.g. PATH)
	secretEnvEntries, err := e.resolveParamEnv(ctx)
	if err != nil {
		return nil, err
	}

	// Create timeout context
	timeoutCtx, cancel := context.WithTimeout(ctx, e.config.Timeout)
	defer cancel()

	// The account a logged_in_user script runs as, resolved once (nil for the
	// system context). The staged script is made readable by it, and on
	// Windows applyExecutionContext refuses a session token of another user.
	runAs, err := resolveRunAs(e.config)
	if err != nil {
		return nil, fmt.Errorf("failed to apply execution context: %w", err)
	}

	// Build command based on shell type and platform. cleanup removes the temp
	// script file after execution completes.
	cmd, cleanup, err := e.buildCommand(timeoutCtx, runAs)
	if err != nil {
		return nil, fmt.Errorf("failed to build command: %w", err)
	}
	defer cleanup()

	// Apply execution context: sets the user's credentials and identity
	// environment (Linux, macOS) or attaches the session user's token (Windows).
	// This must happen before Dir/Env are set so those values land on the final
	// command regardless of which platform path is taken.
	cmd, actualUser, cleanupToken, err := applyExecutionContext(timeoutCtx, e.config, cmd, runAs)
	if err != nil {
		return nil, fmt.Errorf("failed to apply execution context: %w", err)
	}

	// Set working directory on the (potentially wrapped) command
	if e.config.WorkingDir != "" {
		cmd.Dir = e.config.WorkingDir
	}

	// Build child process environment from the parent snapshot (or the one
	// applyExecutionContext set, which carries the logged-in user's HOME, USER
	// and LOGNAME) plus any configured env vars and resolved secrets. Always set
	// cmd.Env explicitly when there is anything to add so secrets are isolated
	// to the child.
	e.applyChildEnv(cmd, secretEnvEntries)

	// Execute the command
	result := &ExecutionResult{
		StartTime:  startTime,
		ActualUser: actualUser,
	}

	// Capture stdout and stderr into buffers. Assigning *bytes.Buffer directly to
	// cmd.Stdout/cmd.Stderr lets exec.Cmd own the output-copy goroutines: cmd.Wait
	// blocks until that copying finishes, so there is no race between draining the
	// output and Wait closing the underlying pipes. The StdoutPipe/StderrPipe
	// contract explicitly forbids reading the pipe concurrently with Wait, which
	// silently truncated output from fast-exiting scripts.
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	// Prepare process-tree tracking BEFORE Start so the Job Object exists and the
	// process can be assigned to it as the very first post-Start action. On Windows
	// this closes Issue #2715: a detached grandchild (e.g. a `--runasservice` step)
	// that inherited the stdout/stderr pipe would otherwise keep cmd.Wait() — and
	// this goroutine, plus the steward's per-device execution slot — blocked forever
	// after a top-level-only cmd.Process.Kill().
	tree := newProcessTree(e.logger)
	tree.prepare(cmd)
	defer tree.close()

	// Start the command
	if err := cmd.Start(); err != nil {
		cleanupToken()
		return nil, fmt.Errorf("failed to start command: %w", err)
	}
	// Assign the process to its Job Object immediately, before any other work, so
	// it becomes a job member before it can spawn descendants.
	tree.track(cmd)
	// Token (Windows) or no-op (Unix): release the handle after the process is created.
	cleanupToken()

	result.PID = cmd.Process.Pid
	if e.onStart != nil {
		e.onStart(StartedProcess{PID: cmd.Process.Pid, Job: tree.jobHandle()})
	}

	// Wait for command completion or timeout.
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		// Command completed; cmd.Wait has flushed all output into the buffers.
		result.EndTime = time.Now()
		result.Duration = result.EndTime.Sub(result.StartTime)
		result.Stdout = stdoutBuf.String()
		result.Stderr = stderrBuf.String()

		if err != nil {
			if exitError, ok := err.(*exec.ExitError); ok {
				result.ExitCode = exitError.ExitCode()
			} else {
				return nil, fmt.Errorf("command execution failed: %w", err)
			}
		} else {
			result.ExitCode = 0
		}

		return result, nil

	case <-timeoutCtx.Done():
		// Timeout occurred. Terminate the ENTIRE process tree (Issue #2715), not
		// just the top-level process — otherwise a grandchild holding an inherited
		// stdout/stderr pipe keeps cmd.Wait() blocked forever below.
		tree.terminate(cmd)

		// Reap the killed process so cmd.Wait returns and its output-copy
		// goroutines exit; partial output is discarded on timeout. With the tree
		// terminated the inherited pipe handles close and done fires promptly. The
		// grace timer is a bounded backstop so Execute can never block the exec
		// channel indefinitely even in the pathological case where the tree kill
		// did not release every handle (AC2). A working tree kill always reaches
		// done first, so the executor goroutine exits and is not leaked.
		select {
		case doneErr := <-done:
			_ = doneErr
		case <-time.After(reapGracePeriod):
			e.logger.Warn("script process tree did not reap within grace period after termination",
				"grace", reapGracePeriod, "pid", result.PID)
		}
		result.EndTime = time.Now()
		result.Duration = result.EndTime.Sub(result.StartTime)
		result.ExitCode = -1
		result.Stderr = "Script execution timed out"

		return result, fmt.Errorf("script execution timed out after %v", e.config.Timeout)
	}
}

// resolveParamEnv resolves the executor's param bindings into the
// KEY=value entries Execute adds to the child process environment (nil when
// there are no bindings). Secret-store params are named by SecretEnvVarName,
// literal params by ParamEnvVarName.
func (e *Executor) resolveParamEnv(ctx context.Context) ([]string, error) {
	if len(e.secretBindings) == 0 {
		return nil, nil
	}
	resolved, err := ResolveSecretBindings(ctx, e.secretStore, e.secretBindings)
	if err != nil {
		return nil, fmt.Errorf("secret injection blocked: %w", err)
	}
	secretEnvEntries := make([]string, 0, len(resolved))
	for _, param := range resolved {
		var envKey string
		if param.IsSecret {
			envKey = SecretEnvVarName(e.config.Shell, param.Name)
		} else {
			envKey = ParamEnvVarName(e.config.Shell, param.Name)
		}
		secretEnvEntries = append(secretEnvEntries, fmt.Sprintf("%s=%s", envKey, param.Value))
	}
	return secretEnvEntries, nil
}

// applyChildEnv sets cmd.Env to its current environment (the parent snapshot
// when cmd.Env is nil) plus the configured env vars and secretEnvEntries. It
// leaves cmd.Env unchanged when there is nothing to add.
func (e *Executor) applyChildEnv(cmd *exec.Cmd, secretEnvEntries []string) {
	if len(e.config.Environment) == 0 && len(secretEnvEntries) == 0 {
		return
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	for key, value := range e.config.Environment {
		env = append(env, fmt.Sprintf("%s=%s", key, value))
	}
	env = append(env, secretEnvEntries...)
	cmd.Env = env
}

// hashScriptContent creates a secure hash of script content for audit logging
func hashScriptContent(content string) string {
	hash := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%x", hash[:8]) // First 8 bytes for logging
}

// buildCommand creates the appropriate command for the shell type and platform.
// The returned cleanup function removes any temporary script file created; callers
// must call it after the command has finished executing.
//
// runAs is the account a logged_in_user script runs as (nil otherwise): the
// script is then staged in a directory shared with it (stageSharedScript).
func (e *Executor) buildCommand(ctx context.Context, runAs *ExecutionUser) (*exec.Cmd, func(), error) {
	switch runtime.GOOS {
	case "windows":
		return e.buildWindowsCommand(ctx, runAs)
	case "linux", "darwin":
		return e.buildUnixCommand(ctx, runAs)
	default:
		return nil, func() {}, fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
}

// windowsStagingMu serializes, within this process, securing a Windows staging
// base and creating a script or a staging directory (NewStagingDir) in it, and
// removing an admin-only one. It is not what keeps a removal from failing a
// stage: other processes (the steward and the script module binary, or test
// binaries sharing %ProgramData%\cfgms\script-staging) stage and remove in the
// same admin-only base without it, so a stage never opens another run's entry.
// The base is checked by itself (security.EnsureAdminOnlyStagingBase), and
// only the run's own script or directory is checked below it
// (security.CheckAdminOnlyTree). The lock still keeps this process's own
// removals out of the full walk EnsureAdminOnlyStagingBase runs while the base
// is first secured. A directory shared with the logged-in user is removed
// without it (sharedDirRemover).
var windowsStagingMu sync.Mutex

// scriptStagingBase returns the directory this executor stages system-context
// scripts in.
func (e *Executor) scriptStagingBase() string {
	return e.scriptStagingBaseFor(nil)
}

// scriptStagingBaseFor returns the base this executor stages a script run as
// runAs in: the test override when set, else stagingBaseFor(runAs).
func (e *Executor) scriptStagingBaseFor(runAs *ExecutionUser) string {
	if e.stagingBase != "" {
		return e.stagingBase
	}
	return stagingBaseFor(runAs)
}

// stageSharedScript stages the script content in a new directory of the
// staging base for runAs that is shared with runAs (newStagingDir,
// ShareWithUser), as a file named from pattern with mode when mode is not 0. It
// returns the script's path and the cleanup that removes the directory. If
// staging fails nothing is left behind.
func (e *Executor) stageSharedScript(pattern string, runAs *ExecutionUser, mode os.FileMode) (string, func(), error) {
	var path string
	_, cleanup, err := newStagingDir(e.scriptStagingBaseFor(runAs), "cfgms-run-*", runAs, func(dir string) error {
		p, _, werr := writeTempScript(dir, pattern, e.config.Content, mode)
		path = p
		return werr
	})
	if err != nil {
		return "", cleanup, err
	}
	return path, cleanup, nil
}

// stageWindowsScript stages the script content. For the system context it
// secures the staging base with security.EnsureAdminOnlyStagingBase, so only
// SYSTEM and Administrators can write it, stages the content in a new file in
// it and checks that file (security.CheckAdminOnlyTree); if the base cannot be
// secured nothing is staged, if the file fails its check it is removed, and an
// error is returned. Other runs' entries in the base are not opened. For a
// logged_in_user script (runAs set) the content is staged in its own directory
// of the user staging base, readable by runAs only (stageSharedScript).
func (e *Executor) stageWindowsScript(pattern string, runAs *ExecutionUser) (string, func(), error) {
	if runAs != nil {
		return e.stageSharedScript(pattern, runAs, 0)
	}
	noop := func() {}
	base := e.scriptStagingBase()

	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	if err := security.EnsureAdminOnlyStagingBase(base); err != nil {
		return "", noop, fmt.Errorf("secure script staging directory: %w", err)
	}
	path, remove, err := writeTempScript(base, pattern, e.config.Content, 0)
	if err != nil {
		return "", noop, err
	}
	if err := security.CheckAdminOnlyTree(path); err != nil {
		remove()
		return "", noop, fmt.Errorf("secure staged script: %w", err)
	}
	cleanup := func() {
		windowsStagingMu.Lock()
		defer windowsStagingMu.Unlock()
		remove()
	}
	return path, cleanup, nil
}

// writeTempScript writes content to a new file in base, created exclusively
// from the name pattern (mode 0600), and returns the path and a cleanup function
// that removes the file. Before any content is written the file's mode is set
// to mode when mode is not 0.
func writeTempScript(base, pattern, content string, mode os.FileMode) (string, func(), error) {
	noop := func() {}
	f, err := os.CreateTemp(base, pattern)
	if err != nil {
		return "", noop, fmt.Errorf("create temp script: %w", err)
	}
	tmpPath := f.Name()
	if mode != 0 {
		// #nosec G302 -- 0700 for a shell script: only the steward process user may use it.
		if err := f.Chmod(mode); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return "", noop, fmt.Errorf("chmod temp script: %w", err)
		}
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", noop, fmt.Errorf("write temp script: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", noop, fmt.Errorf("close temp script: %w", err)
	}
	cleanup := func() { _ = os.Remove(tmpPath) }
	return tmpPath, cleanup, nil
}

// buildWindowsCommand creates commands for Windows platforms.
// Scripts are staged in the secured staging base (stageWindowsScript) and executed
// by file path — no inline content is passed to the interpreter, eliminating -ExecutionPolicy Bypass, -Command <string>,
// and python -c <string> injection vectors. runAs is the account a
// logged_in_user script runs as (nil for the system context).
func (e *Executor) buildWindowsCommand(ctx context.Context, runAs *ExecutionUser) (*exec.Cmd, func(), error) {
	switch e.config.Shell {
	case ShellPowerShell:
		return e.stagedWindowsCommand("cfgms-script-*.ps1", runAs, func(tmpPath string) *exec.Cmd {
			// -NoProfile: profile code is not part of the approved script.
			// #nosec G204 - tmpPath is a temp file created by this process; not user input
			return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-File", tmpPath)
		})

	case ShellPwsh:
		return e.stagedWindowsCommand("cfgms-script-*.ps1", runAs, func(tmpPath string) *exec.Cmd {
			// PowerShell Core (pwsh.exe). Same temp-script / -File pattern as Windows
			// PowerShell — no -Command string, no inline composition (CLAUDE.md banned patterns).
			// #nosec G204 - tmpPath is a temp file created by this process; not user input
			return exec.CommandContext(ctx, "pwsh.exe", "-NoProfile", "-NonInteractive", "-File", tmpPath)
		})

	case ShellCmd:
		return e.stagedWindowsCommand("cfgms-script-*.cmd", runAs, func(tmpPath string) *exec.Cmd {
			// buildCmdExeCommand (executor_windows.go) sets SysProcAttr.CmdLine so that
			// the path is quoted before cmd.exe /c sees it. This is required when %TEMP%
			// contains a space (e.g. a user-profile directory under logged_in_user context).
			return buildCmdExeCommand(ctx, tmpPath)
		})

	case ShellPython:
		return e.stagedWindowsCommand("cfgms-script-*.py", runAs, func(tmpPath string) *exec.Cmd {
			// #nosec G204 - tmpPath is a temp file created by this process; not user input
			// -I: isolated mode, so no user site directory or PYTHON* variable
			// adds code to the approved script.
			return exec.CommandContext(ctx, "python.exe", "-I", tmpPath)
		})

	case ShellPython3:
		return e.stagedWindowsCommand("cfgms-script-*.py", runAs, func(tmpPath string) *exec.Cmd {
			// #nosec G204 - tmpPath is a temp file created by this process; not user input
			return exec.CommandContext(ctx, "python3.exe", "-I", tmpPath)
		})

	default:
		return nil, func() {}, fmt.Errorf("unsupported shell on Windows: %s", e.config.Shell)
	}
}

// stagedWindowsCommand stages the script from pattern for runAs
// (stageWindowsScript) and returns the command build makes for the staged path,
// with the cleanup that removes it. If staging fails no command is built.
func (e *Executor) stagedWindowsCommand(pattern string, runAs *ExecutionUser, build func(tmpPath string) *exec.Cmd) (*exec.Cmd, func(), error) {
	tmpPath, cleanup, err := e.stageWindowsScript(pattern, runAs)
	if err != nil {
		return nil, func() {}, err
	}
	return build(tmpPath), cleanup, nil
}

// buildUnixCommand creates commands for Unix-like platforms (Linux/macOS).
// Scripts are staged to a temp file and executed by file path — no inline content
// is passed via -c flags, eliminating the bash -c <string> injection vector.
//
// For the system context the file is staged directly in the staging base,
// private to the steward process user (0700 shell scripts, 0600 otherwise). For
// a logged_in_user script (runAs set) it is staged in a new directory of the
// staging base that is then shared with runAs (stageSharedScript):
// the directory stays the steward's (0755) and the file becomes runAs's,
// read-only (0400, 0500 for a shell script), so no other account can read it
// and no entry can be replaced. The base must be reachable by runAs.
//
// No interpreter reads code from the user's home before the script: zsh runs
// with -f (no startup files), python with -I (isolated mode), pwsh with
// -NoProfile.
func (e *Executor) buildUnixCommand(ctx context.Context, runAs *ExecutionUser) (*exec.Cmd, func(), error) {
	noop := func() {}

	var (
		program string
		args    []string
		name    = "cfgms-script-*"
		execBit bool
	)
	switch e.config.Shell {
	case ShellBash:
		program, execBit = "/bin/bash", true
	case ShellZsh:
		program, args, execBit = "/bin/zsh", []string{"-f"}, true
	case ShellSh:
		program, execBit = "/bin/sh", true
	case ShellPwsh:
		// PowerShell Core (pwsh) is cross-platform. Same safe temp-script / -File
		// pattern as on Windows — no -Command string, no inline composition
		// (CLAUDE.md banned patterns). Resolved via PATH since the install location
		// varies across distributions. -NoProfile: profile code is not part of the
		// approved script.
		program, args, name = "pwsh", []string{"-NoProfile", "-NonInteractive", "-File"}, "cfgms-script-*.ps1"
	case ShellPython:
		program, args = "/usr/bin/python", []string{"-I"}
	case ShellPython3:
		program, args = "/usr/bin/python3", []string{"-I"}
	default:
		return nil, noop, fmt.Errorf("unsupported shell on Unix: %s", e.config.Shell)
	}

	mode := os.FileMode(0)
	if execBit {
		mode = 0o700
	}
	var (
		tmpPath string
		cleanup func()
		err     error
	)
	if runAs == nil {
		tmpPath, cleanup, err = writeTempScript(e.scriptStagingBase(), name, e.config.Content, mode)
	} else {
		tmpPath, cleanup, err = e.stageSharedScript(name, runAs, mode)
	}
	if err != nil {
		return nil, noop, err
	}
	// #nosec G204 - program is a fixed interpreter and tmpPath a temp file created by this process; not user input
	return exec.CommandContext(ctx, program, append(args, tmpPath)...), cleanup, nil
}

// ValidateShellAvailability checks if the required shell is available on the system
func (e *Executor) ValidateShellAvailability() error {
	switch runtime.GOOS {
	case "windows":
		return e.validateWindowsShell()
	case "linux", "darwin":
		return e.validateUnixShell()
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
}

// validateWindowsShell checks Windows shell availability
func (e *Executor) validateWindowsShell() error {
	switch e.config.Shell {
	case ShellPowerShell:
		if _, err := exec.LookPath("powershell.exe"); err != nil {
			return fmt.Errorf("PowerShell is not available: %w", err)
		}
	case ShellPwsh:
		if _, err := exec.LookPath("pwsh.exe"); err != nil {
			return fmt.Errorf("PowerShell Core (pwsh) is not available: %w", err)
		}
	case ShellCmd:
		if _, err := exec.LookPath("cmd.exe"); err != nil {
			return fmt.Errorf("command prompt is not available: %w", err)
		}
	case ShellPython:
		if _, err := exec.LookPath("python"); err != nil {
			return fmt.Errorf("python is not available: %w", err)
		}
	case ShellPython3:
		if _, err := exec.LookPath("python3"); err != nil {
			return fmt.Errorf("python 3 is not available: %w", err)
		}
	default:
		return fmt.Errorf("unsupported shell on Windows: %s", e.config.Shell)
	}
	return nil
}

// validateUnixShell checks Unix shell availability
func (e *Executor) validateUnixShell() error {
	var shellPath string

	switch e.config.Shell {
	case ShellBash:
		shellPath = "/bin/bash"
	case ShellZsh:
		shellPath = "/bin/zsh"
	case ShellSh:
		shellPath = "/bin/sh"
	case ShellPwsh:
		// PowerShell Core has no canonical install path on Unix; resolve via PATH.
		if _, err := exec.LookPath("pwsh"); err != nil {
			return fmt.Errorf("PowerShell Core (pwsh) is not available: %w", err)
		}
		return nil
	case ShellPython:
		shellPath = "/usr/bin/python"
	case ShellPython3:
		shellPath = "/usr/bin/python3"
	default:
		return fmt.Errorf("unsupported shell on Unix: %s", e.config.Shell)
	}

	if _, err := os.Stat(shellPath); os.IsNotExist(err) {
		// Try to find in PATH as fallback
		shellName := strings.TrimPrefix(shellPath, "/usr/bin/")
		shellName = strings.TrimPrefix(shellName, "/bin/")
		if _, err := exec.LookPath(shellName); err != nil {
			return fmt.Errorf("shell %s is not available at %s or in PATH: %w", e.config.Shell, shellPath, err)
		}
	}

	return nil
}
