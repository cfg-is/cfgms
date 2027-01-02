// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package types

import (
	"errors"
	"sort"
)

// Capability states of one steward connection. They are the same values the
// durable record stores (business.StewardCapability*).
const (
	// CapabilityPending means the connection has not declared its capabilities
	// and the grace period has not ended. Nothing is known about the steward.
	CapabilityPending = "pending"
	// CapabilityDeclared means the steward declared its capability sets on this
	// connection.
	CapabilityDeclared = "declared"
	// CapabilityFloor means no declaration arrived within the grace period, so
	// the profile is the baseline every steward build handles.
	CapabilityFloor = "floor"
)

// Declaration bounds. A declaration is steward input and untrusted: the lists
// are capped before they are stored, so a hostile steward cannot grow a record.
const (
	// MaxDeclaredCommandTypes caps the command type numbers kept per declaration.
	MaxDeclaredCommandTypes = 64
	// MaxDeclaredSigningPayloadVersions caps the payload versions kept per
	// declaration.
	MaxDeclaredSigningPayloadVersions = 16
	// MaxDeclaredFeatures caps the feature names kept per declaration.
	MaxDeclaredFeatures = 32
	// MaxDeclaredFeatureNameLength caps the length of one kept feature name.
	MaxDeclaredFeatureNameLength = 64
)

// Named features a steward declares. A feature names a behaviour of the build
// that no command type or signing payload version shows.
const (
	// FeatureLockedLibraryRun means a locked steward runs a library script that
	// carries a person's signature over that exact run (Epic #6900). A steward
	// without it refuses every library script while locked.
	FeatureLockedLibraryRun = "locked_library_run_v1"

	// FeaturePersonRunVerified means an unlocked steward verifies a person's
	// signature over a library-script run when the command carries one, in
	// addition to the publisher signature, and refuses the run when it does not
	// verify (Epic #6900). The signed run may name parameters the controller
	// fills at dispatch. A steward without it ignores the proof while unlocked.
	FeaturePersonRunVerified = "person_run_verified_v1"

	// FeatureRemoteRemoval means the steward can remove itself from the device on
	// the steward_action verb steward.remove. A steward declares it only when it
	// was built with the means to do so.
	FeatureRemoteRemoval = "remote_removal_v1"
)

// maxRawDeclaredEntries bounds how many entries of a declared list are examined
// at all, so a hostile list is not walked in full before it is capped.
const maxRawDeclaredEntries = 1024

// floorCommandTypeMax is the highest CommandType number every steward build
// handles. Command types 1..13 are the set the wire carried before capability
// declarations existed.
const floorCommandTypeMax = 13

// probeSigningPayloadVersionMax bounds the probe SupportedSigningPayloadVersions
// runs to find the versions CommandSigningBytesVersion accepts.
const probeSigningPayloadVersionMax = 32

// StewardCapabilities is what a steward declares on the control channel: the
// command type numbers (the wire CommandType enum values) and the signing
// payload versions its build handles.
type StewardCapabilities struct {
	// StewardID is the steward making the declaration. The controller checks it
	// against the authenticated identity of the stream.
	StewardID string

	// CommandTypes are CommandType enum numbers.
	CommandTypes []int32

	// SigningPayloadVersions are the signing payload versions the steward can
	// verify.
	SigningPayloadVersions []uint32

	// Features are the named features the steward's build has
	// (FeatureLockedLibraryRun, FeaturePersonRunVerified, ...).
	Features []string
}

// CapabilityProfile is the capability set the controller works with for one
// steward connection, with the state it is in. CommandTypes and
// SigningPayloadVersions are meaningful only when State is CapabilityDeclared or
// CapabilityFloor.
type CapabilityProfile struct {
	// State is CapabilityPending, CapabilityDeclared or CapabilityFloor.
	State string

	// CommandTypes are CommandType enum numbers the steward handles.
	CommandTypes []int32

	// SigningPayloadVersions are the payload versions the steward verifies.
	SigningPayloadVersions []uint32

	// Features are the named features the steward declared. The floor and
	// pending profiles have none.
	Features []string
}

// FloorProfile is the baseline profile: command types 1..13 and signing payload
// version 1. It is what the controller assumes for a steward that did not
// declare, and what every steward build handles.
func FloorProfile() CapabilityProfile {
	cmds := make([]int32, 0, floorCommandTypeMax)
	for i := int32(1); i <= floorCommandTypeMax; i++ {
		cmds = append(cmds, i)
	}
	return CapabilityProfile{
		State:                  CapabilityFloor,
		CommandTypes:           cmds,
		SigningPayloadVersions: []uint32{SigningPayloadV1},
	}
}

// SupportsFeature reports whether the profile lists the named feature. A floor or
// pending profile lists none.
func (p CapabilityProfile) SupportsFeature(name string) bool {
	for _, f := range p.Features {
		if f == name {
			return true
		}
	}
	return false
}

// SupportsCommandType reports whether the profile lists the command type number.
func (p CapabilityProfile) SupportsCommandType(n int32) bool {
	for _, c := range p.CommandTypes {
		if c == n {
			return true
		}
	}
	return false
}

// commandTypeNumbers maps each CommandType the controller sends to its wire
// CommandType enum number. The gRPC provider's own table is checked against this
// one by a test, so the two cannot drift.
var commandTypeNumbers = map[CommandType]int32{
	CommandSyncConfig:                1,
	CommandSyncDNA:                   2,
	CommandReconnect:                 7,
	CommandExecuteScript:             8,
	CommandPushSigningCert:           9,
	CommandPushStewardBinary:         10,
	CommandRelayResponse:             11,
	CommandOpenTerminal:              12,
	CommandObserveModules:            13,
	CommandStewardAction:             14,
	CommandAdvertiseTransportAddress: 15,
}

// CommandTypeNumber returns the wire CommandType enum number of t. ok is false
// for a type this controller does not know.
func CommandTypeNumber(t CommandType) (n int32, ok bool) {
	n, ok = commandTypeNumbers[t]
	return n, ok
}

// KnownCommandTypes returns every CommandType the controller sends.
func KnownCommandTypes() []CommandType {
	out := make([]CommandType, 0, len(commandTypeNumbers))
	for t := range commandTypeNumbers {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return commandTypeNumbers[out[i]] < commandTypeNumbers[out[j]] })
	return out
}

// SupportsSigningPayloadVersion reports whether the profile lists the version.
func (p CapabilityProfile) SupportsSigningPayloadVersion(v uint32) bool {
	for _, c := range p.SigningPayloadVersions {
		if c == v {
			return true
		}
	}
	return false
}

// SupportedSigningPayloadVersions returns, ascending, the signing payload
// versions this build's CommandSigningBytesVersion accepts. It asks the signing
// code instead of listing versions, so a declaration cannot drift from the build.
func SupportedSigningPayloadVersions() []uint32 {
	var out []uint32
	for v := uint32(1); v <= probeSigningPayloadVersionMax; v++ {
		if _, err := CommandSigningBytesVersion(&Command{}, nil, v); !errors.Is(err, ErrUnknownSigningPayloadVersion) {
			out = append(out, v)
		}
	}
	return out
}

// NormalizeCapabilityLists returns the declared lists in the form the
// controller stores: command types and versions sorted, deduplicated and capped,
// with every value for which known reports false dropped. A nil known keeps all
// positive command types. Declarations are untrusted, so an oversized list is
// truncated after sorting rather than rejected.
func NormalizeCapabilityLists(commandTypes []int32, versions []uint32, knownCommand func(int32) bool) ([]int32, []uint32) {
	cmds := normalizeList(commandTypes, MaxDeclaredCommandTypes, func(c int32) bool {
		return c > 0 && (knownCommand == nil || knownCommand(c))
	})
	vers := normalizeList(versions, MaxDeclaredSigningPayloadVersions, func(v uint32) bool { return v > 0 })
	return cmds, vers
}

// NormalizeDeclaredFeatures returns the declared feature names in the form the
// controller stores: sorted, deduplicated and capped at MaxDeclaredFeatures, with
// every name that is empty, longer than MaxDeclaredFeatureNameLength or holds a
// character outside [a-z0-9_] dropped. A name this build does not know is kept;
// it is only never asked about. Declarations are untrusted, so at most
// maxRawDeclaredEntries names are examined.
func NormalizeDeclaredFeatures(features []string) []string {
	if len(features) > maxRawDeclaredEntries {
		features = features[:maxRawDeclaredEntries]
	}
	seen := make(map[string]struct{}, len(features))
	out := make([]string, 0, len(features))
	for _, f := range features {
		if _, dup := seen[f]; dup || !validFeatureName(f) {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	sort.Strings(out)
	if len(out) > MaxDeclaredFeatures {
		out = out[:MaxDeclaredFeatures]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// validFeatureName reports whether f is a non-empty, bounded [a-z0-9_] name.
func validFeatureName(f string) bool {
	if f == "" || len(f) > MaxDeclaredFeatureNameLength {
		return false
	}
	for i := 0; i < len(f); i++ {
		c := f[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// normalizeList examines at most maxRawDeclaredEntries of in, keeps the distinct
// values keep accepts, and returns them ascending and capped at limit.
func normalizeList[T int32 | uint32](in []T, limit int, keep func(T) bool) []T {
	if len(in) > maxRawDeclaredEntries {
		in = in[:maxRawDeclaredEntries]
	}
	out := make([]T, 0, len(in))
	seen := make(map[T]struct{}, len(in))
	for _, v := range in {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		if keep(v) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
