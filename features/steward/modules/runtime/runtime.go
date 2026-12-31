// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package runtime implements the steward module runtime: fork/exec, gRPC client,
// lifecycle management, and trust mode enforcement for out-of-process modules.
//
// Only steward-kind modules may be started by this runtime. Outpost and workflow
// modules are handled by separate runtimes (not in scope for this story).
package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	proto "github.com/cfgis/cfgms/api/proto/modules"
	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/contract"
	stewardtrust "github.com/cfgis/cfgms/pkg/modules/trust"
)

// ErrWrongModuleKind is returned by Start when the bundle's module kind is not
// "steward". The steward runtime hosts only steward-kind modules.
var ErrWrongModuleKind = errors.New("wrong module kind: steward runtime hosts only steward-kind modules")

// ErrNoInstallRoot is returned by Start when the bundle carries no InstallRoot.
// The runtime resolves and re-verifies the binary relative to the installation
// root; a bundle that was not read from one has nothing to verify and is refused.
var ErrNoInstallRoot = errors.New("bundle has no installation root: refusing to execute an unverifiable binary")

// handleSeq generates unique monotonic IDs for socket path generation.
var handleSeq atomic.Int64

// ModuleRuntime manages the lifecycle of out-of-process steward module binaries.
// Create one per steward instance with NewModuleRuntime.
type ModuleRuntime struct {
	runtimeDir string
	logger     logging.Logger
	enforcer   *stewardtrust.StewardTrustEnforcer
}

// NewModuleRuntime returns a ModuleRuntime that creates sockets under runtimeDir.
// runtimeDir must be a writable directory; use t.TempDir() in tests.
func NewModuleRuntime(runtimeDir string) *ModuleRuntime {
	return &ModuleRuntime{
		runtimeDir: runtimeDir,
		logger:     logging.ForComponent("module-runtime"),
		enforcer:   stewardtrust.NewStewardTrustEnforcer(),
	}
}

// NewModuleRuntimeWithEnforcer returns a ModuleRuntime using the provided trust
// enforcer. Use in tests to inject a custom enforcer with a known key pair;
// use NewModuleRuntime in production code.
func NewModuleRuntimeWithEnforcer(runtimeDir string, enforcer *stewardtrust.StewardTrustEnforcer) *ModuleRuntime {
	return &ModuleRuntime{
		runtimeDir: runtimeDir,
		logger:     logging.ForComponent("module-runtime"),
		enforcer:   enforcer,
	}
}

// SetLogger replaces the logger the runtime reports module starts to. Call it
// before Start; it is not safe to call concurrently with Start.
func (r *ModuleRuntime) SetLogger(l logging.Logger) {
	if l != nil {
		r.logger = l
	}
}

// Start verifies trust, fork/execs the module binary for the current OS/arch,
// waits for it to start listening, dials gRPC, and returns a ModuleHandle ready
// for RPC calls.
//
// additionalPublisherNames is steward.cfg's module_trust.additional_publishers
// list (plain publisher names). It is resolved to key material only when mode
// is strict — the only mode that consults it — matching where
// StewardTrustEnforcer.VerifyForLoad itself consults the list.
//
// Verification order (each step must pass before the next runs, and nothing is
// executed until all have):
//  1. kind gate — only steward-kind modules
//  2. trust verification (strict mode: additional_publishers resolution, then
//     publisher signatures; controller and bypass: no signature check)
//  3. declared env names
//  4. install root and binary lookup — the bundle must carry an InstallRoot and
//     a binary for the running os-arch, resolved under that root
//  5. bundle.VerifyInstalledPinned, immediately before exec and in every trust
//     mode: the root holds no extra entries, and the binary's streamed SHA-256
//     matches the digest recorded for the running platform, with the recomputed
//     content hash equal to the one trust verification covered
//  6. fork/exec, socket, handshake
//
// Error precedence:
//  1. ErrWrongModuleKind — bundle.Manifest.Kind != "steward"
//  2. stewardtrust.ErrAdditionalPublisherUnresolvable — an additional_publishers
//     entry has no known key material (strict mode only)
//  3. pkgtrust.ErrPublisherNotTrusted — trust verification failed (strict mode)
//  4. ErrNoInstallRoot, or binary not found in bundle.Binaries for current os-arch
//  5. bundle.ErrContentHashMismatch / bundle.ErrUnexpectedEntry — the installed
//     tree changed since it was loaded
//  6. fork/exec, socket, or gRPC errors
func (r *ModuleRuntime) Start(
	b *bundle.Bundle,
	mode stewardtypes.ModuleTrustMode,
	additionalPublisherNames []string,
) (*ModuleHandle, error) {
	// 1. Kind gate — must be first; steward runtime hosts only steward-kind modules.
	if b.Manifest == nil || b.Manifest.Kind != "steward" {
		got := ""
		if b.Manifest != nil {
			got = b.Manifest.Kind
		}
		return nil, fmt.Errorf("%w: got %q", ErrWrongModuleKind, got)
	}

	// 2. Trust enforcement — must happen before any fork/exec. Resolution runs
	// only in strict mode: controller and bypass modes never consult
	// additional_publishers, so an unresolvable name must not block a load that
	// wouldn't have looked at the list anyway.
	var additionalPublishers []stewardtrust.PublisherIdentity
	if mode == stewardtypes.ModuleTrustModeStrict {
		resolved, err := r.enforcer.ResolveAdditionalPublishers(additionalPublisherNames)
		if err != nil {
			return nil, err
		}
		additionalPublishers = resolved
	}
	if err := r.enforcer.VerifyForLoad(b, mode, additionalPublishers); err != nil {
		return nil, err
	}

	// Declared env names are validated before anything is created: an invalid
	// name must leave no socket directory entry and no process behind.
	if err := contract.ValidateEnvNames(b.Manifest.Env); err != nil {
		return nil, fmt.Errorf("module %q: %w", b.Manifest.Name, err)
	}

	// 3. Locate the binary for the current platform.
	if b.InstallRoot == "" {
		return nil, ErrNoInstallRoot
	}
	osArch := goruntime.GOOS + "-" + goruntime.GOARCH
	relPath, ok := b.Binaries[osArch]
	if !ok {
		return nil, fmt.Errorf("no binary for %q in bundle %q (available: %v)",
			osArch, b.Manifest.Name, binaryKeys(b.Binaries))
	}
	binPath, err := bundle.InstalledBinaryPath(b.InstallRoot, relPath)
	if err != nil {
		return nil, fmt.Errorf("module %q: %w", b.Manifest.Name, err)
	}
	// Re-verify the installed tree immediately before exec, in every trust mode:
	// a binary or sidecar changed since the bundle was loaded must not run.
	if err := bundle.VerifyInstalledPinned(b.InstallRoot, osArch, b.ContentHash, relPath); err != nil {
		return nil, fmt.Errorf("module %q: installed bundle failed pre-exec verification: %w", b.Manifest.Name, err)
	}

	// 4. Construct a unique socket path for this module instance. makeSocketPath
	// also creates the steward-private socket directory (mode 0700).
	id := handleSeq.Add(1)
	socketPath, err := makeSocketPath(r.runtimeDir, b.Manifest.Name, id)
	if err != nil {
		return nil, fmt.Errorf("socket path for module %q: %w", b.Manifest.Name, err)
	}

	// 5. Fork/exec the module binary with the baseline, its declared env and the
	// socket path — never the parent's full environment.
	modEnv, err := contract.BuildModuleEnvFromProcess(b.Manifest.Env, socketPath)
	if err != nil {
		return nil, fmt.Errorf("module %q: %w", b.Manifest.Name, err)
	}
	// #nosec G204 — binPath comes from the bundle manifest, not user-supplied input.
	cmd := exec.Command(binPath)
	cmd.Env = modEnv.Env

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("fork/exec module %q (%s): %w", b.Manifest.Name, binPath, err)
	}

	// Names only — an environment value is never logged.
	for _, name := range modEnv.MissingDeclared {
		r.logger.Warn("declared module env variable is not set in the parent", "module", logging.SanitizeLogValue(b.Manifest.Name), "env_name", name)
	}
	r.logger.Info("module process started", "module", logging.SanitizeLogValue(b.Manifest.Name), "env_names", modEnv.PassedNames)

	// 6. Reap the child from the moment it exists — not after the handshake — so
	// every later step can tell "not listening yet" from "already dead". A module
	// fails closed when it cannot create its own listener (a Windows pipe-name
	// collision, for instance, which is exactly the case where something else
	// holds the name); without this the runtime would poll, handshake and trust
	// whatever else answers on that address.
	waitCh := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitCh)
	}()

	// childExited reports the child's exit as an error if it has already been
	// reaped, or nil if it is still running. Safe to read waitErr: waitCh's
	// close orders the reaping goroutine's write before this read.
	childExited := func() error {
		select {
		case <-waitCh:
			if waitErr != nil {
				return fmt.Errorf("module %q exited before it was ready: %w", b.Manifest.Name, waitErr)
			}
			return fmt.Errorf("module %q exited before it was ready", b.Manifest.Name)
		default:
			return nil
		}
	}

	// terminate kills the child (no-op if already reaped), waits for the
	// reaping goroutine, and removes the socket.
	terminate := func() {
		_ = cmd.Process.Kill()
		<-waitCh
		_ = os.Remove(socketPath)
	}

	// 7. Wait for the module to start listening on its socket (up to 30 s).
	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Cut the wait short when the child dies, so a module that failed to listen
	// reports that instead of burning the whole deadline.
	go func() {
		select {
		case <-waitCh:
			cancel()
		case <-startCtx.Done():
		}
	}()

	if err := waitForSocket(startCtx, socketPath, cmd.Process.Pid); err != nil {
		exitErr := childExited()
		terminate()
		if exitErr != nil {
			return nil, exitErr
		}
		return nil, fmt.Errorf("module %q did not start listening: %w", b.Manifest.Name, err)
	}

	// 8. Dial gRPC over the local socket.
	conn, err := dialGRPCSocket(socketPath, cmd.Process.Pid)
	if err != nil {
		terminate()
		return nil, fmt.Errorf("dial gRPC for module %q: %w", b.Manifest.Name, err)
	}

	client := proto.NewModuleServiceClient(conn)

	// 9. Perform the module handshake to confirm the gRPC session.
	hsCtx, hsCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer hsCancel()

	if _, err := client.Handshake(hsCtx, &proto.HandshakeRequest{
		ModuleName:    b.Manifest.Name,
		ModuleVersion: b.Manifest.Version,
		Publisher:     b.Manifest.Publisher,
		HostRuntime:   "steward",
	}); err != nil {
		_ = conn.Close()
		// Read the exit state before terminate kills the child, or the kill
		// would make every handshake failure look like an early exit.
		exitErr := childExited()
		terminate()
		if exitErr != nil {
			return nil, exitErr
		}
		return nil, fmt.Errorf("handshake with module %q: %w", b.Manifest.Name, err)
	}

	h := &ModuleHandle{
		Name:       b.Manifest.Name,
		Client:     client,
		conn:       conn,
		cmd:        cmd,
		socketPath: socketPath,
		state:      StateRunning,
		waitCh:     waitCh,
	}
	return h, nil
}

// Stop sends the Shutdown RPC, waits for the module process to exit, and kills
// the process if it has not exited within 10 seconds. Stop is idempotent.
func (r *ModuleRuntime) Stop(h *ModuleHandle) error {
	return r.StopContext(context.Background(), h)
}

// StopContext is Stop that kills the process as soon as ctx ends.
func (r *ModuleRuntime) StopContext(ctx context.Context, h *ModuleHandle) error {
	h.mu.Lock()
	if h.state >= StateStopping {
		h.mu.Unlock()
		return nil
	}
	h.state = StateStopping
	h.mu.Unlock()

	// Send Shutdown RPC (best-effort: process may already have exited).
	shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, _ = h.Client.Shutdown(shutCtx, &proto.ShutdownRequest{})
	cancel()

	// Wait for process exit with a 10-second deadline.
	exitCtx, cancelExit := context.WithTimeout(ctx, 10*time.Second)
	defer cancelExit()
	select {
	case <-h.waitCh:
	case <-exitCtx.Done():
		_ = h.cmd.Process.Kill()
		<-h.waitCh
	}

	h.mu.Lock()
	h.state = StateStopped
	h.mu.Unlock()

	_ = h.conn.Close()
	_ = os.Remove(h.socketPath)
	return nil
}

// sanitizeName replaces characters that are unsafe in socket/pipe names with
// hyphens so module names like "publisher/name" produce valid path components.
func sanitizeName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
}

// binaryKeys returns the keys of the binaries map for use in error messages.
func binaryKeys(binaries map[string]string) []string {
	keys := make([]string, 0, len(binaries))
	for k := range binaries {
		keys = append(keys, k)
	}
	return keys
}
