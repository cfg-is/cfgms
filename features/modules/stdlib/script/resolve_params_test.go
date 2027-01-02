// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sampleScriptMeta returns a ScriptMetadata with three parameters for testing resolution.
func sampleScriptMeta() *ScriptMetadata {
	return &ScriptMetadata{
		ID:       "script-test",
		Name:     "Test Script",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{
				Name:     "runtime_param",
				Type:     "string",
				Required: true,
				Default:  nil,
				DNAPath:  "device.runtime",
			},
			{
				Name:    "dna_param",
				Type:    "string",
				DNAPath: "device.os",
			},
			{
				Name:    "default_param",
				Type:    "string",
				Default: "fallback-value",
			},
		},
	}
}

// [REQUIRED TEST] Verifies that runtime overrides, DNA bindings, and static defaults
// each resolve correctly for the parameter they own.
func TestResolveParams_ThreeSourceCombined(t *testing.T) {
	meta := sampleScriptMeta()

	runtimeParams := map[string]string{
		"runtime_param": "runtime-value",
	}
	// Admin binding: for "dna_param", use path "device.operating_system" (overrides DNAPath)
	platformBindings := map[string]string{
		"dna_param": "device.operating_system",
	}
	stewardDNA := map[string]string{
		"device.os":               "linux",        // matches DNAPath (but admin binding takes precedence)
		"device.operating_system": "ubuntu-20.04", // matches admin binding path
		"device.runtime":          "go-1.21",
	}

	resolved, err := ResolveParams(meta, platformBindings, runtimeParams, stewardDNA)
	require.NoError(t, err)

	// Priority 1: runtime override wins for runtime_param
	assert.Equal(t, "runtime-value", resolved["runtime_param"],
		"runtime_param must come from runtimeParams")

	// Priority 2a: admin binding wins for dna_param (uses device.operating_system, not device.os)
	assert.Equal(t, "ubuntu-20.04", resolved["dna_param"],
		"dna_param must use admin-configured binding path, not DNAPath")

	// Priority 3: default for default_param
	assert.Equal(t, "fallback-value", resolved["default_param"],
		"default_param must come from ScriptParameter.Default")
}

// [REQUIRED TEST] A required parameter with no value from any source returns an error.
func TestResolveParams_MissingRequired_ReturnsError(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-req",
		Name:     "Required Param Script",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "required_field", Type: "string", Required: true},
		},
	}

	_, err := ResolveParams(meta, nil, nil, nil)
	require.Error(t, err, "should fail when required parameter has no value")
	assert.Contains(t, err.Error(), "required_field",
		"error must name the missing required parameter")
}

// TestResolveParams_RuntimeOverrideTakesPriority verifies the runtime override wins
// over both DNA binding and the static default for the same parameter.
func TestResolveParams_RuntimeOverrideTakesPriority(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-prio",
		Name:     "Priority Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "p", Type: "string", DNAPath: "dna.p", Default: "default-p"},
		},
	}

	resolved, err := ResolveParams(
		meta,
		map[string]string{"p": "dna.p"}, // admin binding
		map[string]string{"p": "runtime-wins"},
		map[string]string{"dna.p": "dna-value"},
	)
	require.NoError(t, err)
	assert.Equal(t, "runtime-wins", resolved["p"],
		"runtime override must win over DNA and default")
}

// TestResolveParams_AdminBindingTakesPriorityOverDNAPath verifies that
// ParamPlatformBindings overrides ScriptParameter.DNAPath for the same parameter.
func TestResolveParams_AdminBindingTakesPriorityOverDNAPath(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-binding",
		Name:     "Binding Priority Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "param", Type: "string", DNAPath: "dna.author_path"},
		},
	}

	stewardDNA := map[string]string{
		"dna.author_path": "author-value",
		"dna.admin_path":  "admin-value",
	}
	// Admin binding overrides the author's DNAPath
	platformBindings := map[string]string{
		"param": "dna.admin_path",
	}

	resolved, err := ResolveParams(meta, platformBindings, nil, stewardDNA)
	require.NoError(t, err)
	assert.Equal(t, "admin-value", resolved["param"],
		"admin-configured DNA path must take precedence over author DNAPath")
}

// TestResolveParams_DNAPathFallback verifies the author-defined DNAPath is used
// when no admin binding is configured for that parameter.
func TestResolveParams_DNAPathFallback(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-dnapath",
		Name:     "DNA Path Fallback Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "os", Type: "string", DNAPath: "device.os"},
		},
	}

	stewardDNA := map[string]string{"device.os": "linux"}

	resolved, err := ResolveParams(meta, nil, nil, stewardDNA)
	require.NoError(t, err)
	assert.Equal(t, "linux", resolved["os"],
		"parameter must resolve from ScriptParameter.DNAPath when no admin binding")
}

// TestResolveParams_StaticDefault verifies the static default is used when no
// runtime override or DNA binding exists.
func TestResolveParams_StaticDefault(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-default",
		Name:     "Default Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "timeout", Type: "int", Default: 30},
		},
	}

	resolved, err := ResolveParams(meta, nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "30", resolved["timeout"],
		"parameter must resolve to string representation of Default value")
}

// TestResolveParams_OptionalParam_NoValueOmitted verifies that optional parameters
// with no value from any source are omitted from the resolved map (not an error).
func TestResolveParams_OptionalParam_NoValueOmitted(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-optional",
		Name:     "Optional Param Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "opt", Type: "string", Required: false},
		},
	}

	resolved, err := ResolveParams(meta, nil, nil, nil)
	require.NoError(t, err)
	_, present := resolved["opt"]
	assert.False(t, present, "optional param with no value must be omitted, not an error")
}

// TestResolveParams_NilMetadata_PassesThroughRuntimeParams verifies that when
// no script metadata is available (e.g. inline command runs), runtime params
// are returned unchanged.
func TestResolveParams_NilMetadata_PassesThroughRuntimeParams(t *testing.T) {
	runtimeParams := map[string]string{"key": "value", "env": "prod"}

	resolved, err := ResolveParams(nil, nil, runtimeParams, nil)
	require.NoError(t, err)
	assert.Equal(t, runtimeParams, resolved,
		"nil metadata must pass runtime params through unchanged")
}

// TestResolveParams_AdminBindingPathMissing_FallsBackToDNAPath verifies that when
// the admin-configured DNA path key is not present in the steward's DNA attributes,
// resolution falls back to the author's DNAPath.
func TestResolveParams_AdminBindingPathMissing_FallsBackToDNAPath(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-fallback",
		Name:     "Admin Binding Fallback",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "p", Type: "string", DNAPath: "dna.fallback"},
		},
	}

	// Admin path is configured but not present in steward DNA
	platformBindings := map[string]string{"p": "dna.admin_missing"}
	stewardDNA := map[string]string{"dna.fallback": "fallback-from-dnapath"}

	resolved, err := ResolveParams(meta, platformBindings, nil, stewardDNA)
	require.NoError(t, err)
	assert.Equal(t, "fallback-from-dnapath", resolved["p"],
		"when admin binding path is missing from DNA, must fall back to DNAPath")
}

// TestResolveParams_ExtraRuntimeParams_PassedThrough verifies that runtime params
// that are not declared in the script metadata are still included in the output.
func TestResolveParams_ExtraRuntimeParams_PassedThrough(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-extra",
		Name:     "Extra Params Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "declared", Type: "string", Default: "default-val"},
		},
	}

	runtimeParams := map[string]string{
		"declared":   "runtime-override",
		"undeclared": "extra-value",
	}

	resolved, err := ResolveParams(meta, nil, runtimeParams, nil)
	require.NoError(t, err)
	assert.Equal(t, "runtime-override", resolved["declared"])
	assert.Equal(t, "extra-value", resolved["undeclared"],
		"undeclared runtime params must pass through to resolved map")
}

// TestResolveParams_EmptyRuntimeAndDNA_UsesDefault verifies that with empty runtime
// params and empty DNA, only the static default is used.
func TestResolveParams_EmptyRuntimeAndDNA_UsesDefault(t *testing.T) {
	meta := &ScriptMetadata{
		ID:       "script-empty",
		Name:     "Empty Sources Test",
		Version:  &Version{Major: 1},
		Shell:    ShellBash,
		Platform: []string{"linux"},
		Parameters: []ScriptParameter{
			{Name: "p", Type: "string", Default: "static-default"},
		},
	}

	resolved, err := ResolveParams(meta, map[string]string{}, map[string]string{}, map[string]string{})
	require.NoError(t, err)
	assert.Equal(t, "static-default", resolved["p"])
}

// TestResolveParams_AllowedValuesEnforcedPerSource verifies that a declared
// parameter with AllowedValues accepts only one of them whichever source supplies
// the value, and that the refusal names the parameter but never the value.
func TestResolveParams_AllowedValuesEnforcedPerSource(t *testing.T) {
	const (
		allowed   = "region-east"
		rejected  = "zz-not-allowed-9f3c"
		authorKey = "dna.author_region"
		adminKey  = "dna.admin_region"
	)
	meta := func(def interface{}) *ScriptMetadata {
		return &ScriptMetadata{
			ID: "script-allowed", Name: "Allowed Values", Version: &Version{Major: 1},
			Shell: ShellBash, Platform: []string{"linux"},
			Parameters: []ScriptParameter{{
				Name: "region", Type: "string", DNAPath: authorKey, Default: def,
				AllowedValues: []string{allowed, "region-west"},
			}},
		}
	}
	// Each source supplies v as the only value of "region".
	sources := map[string]func(v string) (map[string]string, error){
		"runtime literal": func(v string) (map[string]string, error) {
			return ResolveParams(meta(nil), nil, map[string]string{"region": v}, nil)
		},
		"admin binding": func(v string) (map[string]string, error) {
			return ResolveParams(meta(nil), map[string]string{"region": adminKey}, nil, map[string]string{adminKey: v})
		},
		"dna_path": func(v string) (map[string]string, error) {
			return ResolveParams(meta(nil), nil, nil, map[string]string{authorKey: v})
		},
		"default": func(v string) (map[string]string, error) {
			return ResolveParams(meta(v), nil, nil, nil)
		},
	}
	for name, resolve := range sources {
		t.Run(name, func(t *testing.T) {
			resolved, err := resolve(allowed)
			require.NoError(t, err)
			assert.Equal(t, allowed, resolved["region"])

			resolved, err = resolve(rejected)
			require.Error(t, err, "a value outside AllowedValues must be refused")
			assert.Nil(t, resolved, "a refusal resolves nothing")
			assert.Contains(t, err.Error(), `"region"`, "the error names the parameter")
			assert.NotContains(t, err.Error(), rejected, "the error must never carry the value")
		})
	}
}

// TestResolveParams_AllowedValuesHigherPriorityRejectedDoesNotFallThrough
// verifies that a value outside AllowedValues from a higher-priority source is
// refused rather than skipped in favour of a lower-priority source that would pass.
func TestResolveParams_AllowedValuesHigherPriorityRejectedDoesNotFallThrough(t *testing.T) {
	meta := &ScriptMetadata{
		ID: "script-allowed", Name: "Allowed Values", Version: &Version{Major: 1},
		Shell: ShellBash, Platform: []string{"linux"},
		Parameters: []ScriptParameter{{
			Name: "mode", Type: "string", DNAPath: "dna.mode", Default: "safe",
			AllowedValues: []string{"safe", "full"},
		}},
	}
	_, err := ResolveParams(meta, nil, nil, map[string]string{"dna.mode": "rm-rf-secret"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "rm-rf-secret")
}

// Issue #7477: a parameter without a runtime value is refused when the DNA or the tags that
// decide its value cannot be read for the device. It is never given its default, and never
// the incomplete list of tags.
func TestResolveDeviceParams(t *testing.T) {
	fromPath := ScriptParameter{Name: "p", Type: "string", DNAPath: "device.os", Default: "fallback"}
	fromTags := ScriptParameter{Name: "p", Type: "string", DNAPath: "tags", Default: "fallback"}
	noDefault := ScriptParameter{Name: "p", Type: "string", DNAPath: "tags"}
	plain := ScriptParameter{Name: "p", Type: "string", Default: "fallback"}
	bound := map[string]string{"p": "device.admin_os"}
	boundToTags := map[string]string{"p": "tags"}
	given := map[string]string{"p": "given"}

	unread := DeviceDNA{Unread: true}
	tagsUnread := DeviceDNA{TagsUnread: true}
	tagsUnreadWithDNA := DeviceDNA{TagsUnread: true, Attributes: map[string]string{
		"tags": "from-dna", "device.os": "linux", "device.admin_os": "admin-linux"}}
	for _, tc := range []struct {
		name     string
		param    ScriptParameter
		bindings map[string]string
		runtime  map[string]string
		device   DeviceDNA
		want     string
		refused  string // the source the error names; empty: want is the value
	}{
		{"unread with a dna_path", fromPath, nil, nil, unread, "", "DNA"},
		{"unread with an admin binding", plain, bound, nil, unread, "", "DNA"},
		{"unread and the controller tags known", fromTags, nil, nil,
			DeviceDNA{Unread: true, Attributes: map[string]string{"tags": "from-controller"}}, "", "DNA"},
		{"unread with a runtime value", fromPath, bound, given, unread, "given", ""},
		{"unread without a DNA source", plain, nil, nil, unread, "fallback", ""},
		{"read and the key absent", fromPath, bound, nil, DeviceDNA{}, "fallback", ""},

		{"tags unread with a dna_path on tags", fromTags, nil, nil, tagsUnread, "", "tags"},
		{"tags unread and no default", noDefault, nil, nil, tagsUnread, "", "tags"},
		{"tags unread with an admin binding on tags", plain, boundToTags, nil, tagsUnread, "", "tags"},
		{"tags unread and tags in the DNA", fromTags, nil, nil, tagsUnreadWithDNA, "", "tags"},
		{"tags unread and the admin binding on tags wins over a known path", fromPath, boundToTags, nil, tagsUnreadWithDNA, "", "tags"},
		{"tags unread and the admin path absent before tags", fromTags, bound, nil, tagsUnread, "", "tags"},
		{"tags unread and the admin path known before tags", fromTags, bound, nil, tagsUnreadWithDNA, "admin-linux", ""},
		{"tags unread with a runtime value", fromTags, boundToTags, given, tagsUnread, "given", ""},
		{"tags unread and another known path", fromPath, nil, nil, tagsUnreadWithDNA, "linux", ""},
		{"tags unread and another absent path", fromPath, nil, nil, tagsUnread, "fallback", ""},
		{"tags unread without a DNA source", plain, nil, nil, tagsUnread, "fallback", ""},
		{"DNA and tags unread", fromTags, nil, nil, DeviceDNA{Unread: true, TagsUnread: true}, "", "DNA"},
		{"tags read", fromTags, nil, nil, DeviceDNA{Attributes: map[string]string{"tags": "a,b"}}, "a,b", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := &ScriptMetadata{Parameters: []ScriptParameter{tc.param}}

			resolved, err := ResolveDeviceParams(meta, tc.bindings, tc.runtime, tc.device)

			if tc.refused != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), `parameter "p" takes its value from the `+tc.refused+` of the device`)
				assert.Nil(t, resolved)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"p": tc.want}, resolved)
		})
	}
}
