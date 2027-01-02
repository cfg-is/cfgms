// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/cfgis/cfgms/features/modules"
)

// Compile-time assertion: osqueryModule satisfies modules.Module.
var _ modules.Module = (*osqueryModule)(nil)

// TestIsActiveAndHealthy_NoInstallation verifies that IsActiveAndHealthy returns
// false when the module has no bundle installation. This is the fail-closed
// case: a zero-value Installation must not be treated as "active".
func TestIsActiveAndHealthy_NoInstallation(t *testing.T) {
	m := newForTesting(NewPreExecVerifier(), Installation{})
	if m.IsActiveAndHealthy() {
		t.Error("IsActiveAndHealthy() = true with no installation; want false — " +
			"must not claim healthy when no verified bundle is configured")
	}
}

// TestIsActiveAndHealthy_NilVerifier verifies that IsActiveAndHealthy returns
// false when the verifier is nil — the nil-verifier case is equivalent to no
// installation and must fail closed.
func TestIsActiveAndHealthy_NilVerifier(t *testing.T) {
	m := newForTesting(nil, Installation{})
	if m.IsActiveAndHealthy() {
		t.Error("IsActiveAndHealthy() = true with nil verifier; want false — " +
			"must not claim healthy when verifier is absent")
	}
}

func TestSet_ReturnsErrNotImplemented(t *testing.T) {
	// Set never touches the installation, so the zero value is sufficient here.
	m := New(Installation{})
	err := m.Set(context.Background(), "host:cpu", nil)
	if !errors.Is(err, modules.ErrNotImplemented) {
		t.Errorf("Set() = %v, want modules.ErrNotImplemented — osquery is read-only and Set must never converge state", err)
	}
}

func TestSet_ReturnsErrNotImplemented_AllResourceIDs(t *testing.T) {
	// Set never touches the installation, so the zero value is sufficient here.
	m := New(Installation{})
	ctx := context.Background()
	resourceIDs := []string{"host:cpu", "host:memory", "host:os", "host:bios", "", "arbitrary"}
	for _, rid := range resourceIDs {
		err := m.Set(ctx, rid, nil)
		if !errors.Is(err, modules.ErrNotImplemented) {
			t.Errorf("Set(%q) = %v, want modules.ErrNotImplemented unconditionally", rid, err)
		}
	}
}

// TestModuleYAML_ParsesViaParseModuleMetadata verifies that module.yaml is
// valid per modules.ParseModuleMetadata and declares steward executor.
func TestModuleYAML_ParsesViaParseModuleMetadata(t *testing.T) {
	f, err := os.Open("module.yaml")
	if err != nil {
		t.Fatalf("open module.yaml: %v", err)
	}
	defer func() { _ = f.Close() }()

	meta, err := modules.ParseModuleMetadata(f)
	if err != nil {
		t.Fatalf("ParseModuleMetadata(module.yaml): %v", err)
	}

	if meta.Name != "osquery" {
		t.Errorf("name = %q, want %q", meta.Name, "osquery")
	}
	if len(meta.Executors) != 1 || meta.Executors[0] != "steward" {
		t.Errorf("executors = %v, want [steward]", meta.Executors)
	}
	if meta.Kind != "steward" {
		t.Errorf("kind = %q, want %q", meta.Kind, "steward")
	}
	if meta.Publisher != "cfgms" {
		t.Errorf("publisher = %q, want %q", meta.Publisher, "cfgms")
	}
}

// TestModuleYAML_BehavioralEnvelope verifies what the manifest says about the
// runner: it starts no program of the host, sends no request, and names the wide
// read scope of the safe tables. The private folder of a run has no fixed path,
// so writes_paths is left out.
func TestModuleYAML_BehavioralEnvelope(t *testing.T) {
	f, err := os.Open("module.yaml")
	if err != nil {
		t.Fatalf("open module.yaml: %v", err)
	}
	defer func() { _ = f.Close() }()

	meta, err := modules.ParseModuleMetadata(f)
	if err != nil {
		t.Fatalf("ParseModuleMetadata: %v", err)
	}
	envelope := meta.BehavioralEnvelope
	if envelope == nil {
		t.Fatal("module.yaml has no behavioral_envelope, which a security review needs")
	}
	if envelope.ShellsOutTo == nil || len(envelope.ShellsOutTo) != 0 {
		t.Errorf("shells_out_to = %v, want an explicit empty list: only the binary of the bundle is started", envelope.ShellsOutTo)
	}
	if envelope.NetworkEgress == nil || len(envelope.NetworkEgress) != 0 {
		t.Errorf("network_egress = %v, want an explicit empty list", envelope.NetworkEgress)
	}
	if len(envelope.WritesPaths) != 0 {
		t.Errorf("writes_paths = %v, want none: nothing on the host is changed", envelope.WritesPaths)
	}
	if want := []string{"/", `C:\`}; !slices.Equal(envelope.ReadsPaths, want) {
		t.Errorf("reads_paths = %v, want %v", envelope.ReadsPaths, want)
	}
}

func TestPinnedVersion_IsNonEmpty(t *testing.T) {
	if pinnedVersion == "" {
		t.Error("pinnedVersion is empty — a named constant is required for version auditability")
	}
}
