// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"fmt"
	"slices"
)

// ResolveParams resolves script parameters from three sources in priority order:
//
//  1. runtimeParams — operator-supplied at call time (highest priority)
//  2. DNA bindings — first checks paramPlatformBindings[name] for an admin-configured
//     DNA key path; if the path is absent or not found in stewardDNA, falls back to
//     ScriptParameter.DNAPath resolved against stewardDNA
//  3. Static default — ScriptParameter.Default cast to string
//
// A required parameter (ScriptParameter.Required == true) with no value from any
// source is an error at synthesis time, before the execution is enqueued.
//
// A declared parameter with AllowedValues accepts only one of them, whichever
// source supplied the value (runtime literal, admin binding, dna_path or default);
// any other value is an error. Errors name the parameter, never a value, because
// parameters may carry secrets.
func ResolveParams(
	scriptMeta *ScriptMetadata,
	paramPlatformBindings map[string]string,
	runtimeParams map[string]string,
	stewardDNA map[string]string,
) (map[string]string, error) {
	resolved := make(map[string]string, len(runtimeParams))
	if scriptMeta != nil {
		for _, param := range scriptMeta.Parameters {
			value, ok := resolveParam(param, paramPlatformBindings, runtimeParams, stewardDNA)
			if ok {
				if !param.AllowsValue(value) {
					return nil, fmt.Errorf("the value of parameter %q is not one of its allowed values", param.Name)
				}
				resolved[param.Name] = value
				continue
			}
			// Required parameter with no value from any source is a synthesis-time error.
			if param.Required {
				return nil, fmt.Errorf("required parameter %q has no value from any source (runtime, DNA binding, or default)", param.Name)
			}
		}
	}

	// Carry through runtime params not declared in script metadata.
	for k, v := range runtimeParams {
		if _, already := resolved[k]; !already {
			resolved[k] = v
		}
	}

	return resolved, nil
}

// tagsDNAPath is the DNA path of the tags of a device. Its value is the list of the tags
// in the DNA together with the tags the controller keeps.
const tagsDNAPath = "tags"

// DeviceDNA is what the controller knows of one device of a fleet selection when it
// resolves the parameters of a script.
type DeviceDNA struct {
	// Attributes are the DNA attributes by path, with the tags the controller keeps in
	// "tags".
	Attributes map[string]string
	// Unread says that the stored DNA of the device cannot be read, so that a missing
	// attribute is not known to be absent.
	Unread bool
	// TagsUnread says that the tags the controller keeps for the device cannot be read, so
	// that the "tags" attribute is not known to be complete.
	TagsUnread bool
}

// unreadSource names the part of the device, "DNA" or "tags", that decides the value of a
// parameter and cannot be read. paths are the DNA paths of the parameter in the order
// resolveParam tries them. It is empty when what can be read decides the value.
func (d DeviceDNA) unreadSource(paths ...string) string {
	for _, path := range paths {
		if path == "" {
			continue
		}
		if d.Unread {
			return "DNA"
		}
		if d.TagsUnread && path == tagsDNAPath {
			return "tags"
		}
		if _, found := d.Attributes[path]; found {
			return ""
		}
	}
	return ""
}

// ResolveDeviceParams is ResolveParams for one device of a fleet selection. A declared
// parameter without a runtime value is an error when it has a DNA source and the DNA of the
// device cannot be read, or when its value depends on the tags of the device and the
// controller cannot read them: its default, no value, or the tags of the DNA alone could be
// wrong for the device.
func ResolveDeviceParams(
	scriptMeta *ScriptMetadata,
	paramPlatformBindings map[string]string,
	runtimeParams map[string]string,
	device DeviceDNA,
) (map[string]string, error) {
	if scriptMeta != nil {
		for _, param := range scriptMeta.Parameters {
			if _, given := runtimeParams[param.Name]; given {
				continue
			}
			if source := device.unreadSource(paramPlatformBindings[param.Name], param.DNAPath); source != "" {
				return nil, fmt.Errorf("parameter %q takes its value from the %s of the device, which cannot be read", param.Name, source)
			}
		}
	}
	return ResolveParams(scriptMeta, paramPlatformBindings, runtimeParams, device.Attributes)
}

// resolveParam resolves one declared parameter from the first source that has a
// value, in the priority order ResolveParams documents. ok is false when no source
// has one.
func resolveParam(
	param ScriptParameter,
	paramPlatformBindings map[string]string,
	runtimeParams map[string]string,
	stewardDNA map[string]string,
) (value string, ok bool) {
	// Priority 1: runtime override.
	if v, found := runtimeParams[param.Name]; found {
		return v, true
	}

	// Priority 2a: admin-configured DNA path (ParamPlatformBindings). A path that
	// is absent from the device's DNA falls through to 2b.
	if dnaPath := paramPlatformBindings[param.Name]; dnaPath != "" {
		if v, found := stewardDNA[dnaPath]; found {
			return v, true
		}
	}

	// Priority 2b: author-defined DNA path from ScriptParameter.DNAPath.
	if param.DNAPath != "" {
		if v, found := stewardDNA[param.DNAPath]; found {
			return v, true
		}
	}

	// Priority 3: static default.
	if param.Default != nil {
		return fmt.Sprintf("%v", param.Default), true
	}
	return "", false
}

// LockedRunParameters returns the parameter values a person signs for a run of a
// script version, which are exactly the values a locked steward is given: for each
// declared parameter the run input when one is given, else its static default;
// never a DNA value or an admin binding. Inputs for undeclared names are carried
// through, as ResolveParams carries them. A required parameter with no value is
// left out: the run itself refuses it when it starts.
func LockedRunParameters(scriptMeta *ScriptMetadata, runtimeParams map[string]string) map[string]string {
	out := make(map[string]string, len(runtimeParams))
	if scriptMeta != nil {
		for _, param := range scriptMeta.Parameters {
			if value, ok := resolveParam(param, nil, runtimeParams, nil); ok {
				out[param.Name] = value
			}
		}
	}
	for k, v := range runtimeParams {
		if _, already := out[k]; !already {
			out[k] = v
		}
	}
	return out
}

// PersonRunParameters splits a person's run of a script version with the run
// inputs runtimeParams into what the person signs and what the controller fills at
// dispatch (Epic #6900). controller names, sorted, every declared parameter that is
// DNA-bound (a dna_path, or an admin binding in paramPlatformBindings) and given no
// run input: its value is per device, so the person signs that the controller fills
// it, never the value. signed is LockedRunParameters without those names: the run
// inputs, the static defaults of the other declared parameters and the undeclared
// inputs. ResolveParams with the same inputs and bindings gives each device exactly
// signed plus one value per controller-filled name the device resolves, so a steward
// is given the values an unsigned run gets: a device that resolves no value for a
// controller-filled name (an optional DNA-bound parameter it lacks) is given none,
// and its steward runs the signed run without it. controller is nil when there are
// none.
func PersonRunParameters(scriptMeta *ScriptMetadata, paramPlatformBindings, runtimeParams map[string]string) (signed map[string]string, controller []string) {
	signed = LockedRunParameters(scriptMeta, runtimeParams)
	if scriptMeta == nil {
		return signed, nil
	}
	for _, param := range scriptMeta.Parameters {
		if _, given := runtimeParams[param.Name]; given {
			continue
		}
		if param.DNAPath != "" || paramPlatformBindings[param.Name] != "" {
			controller = append(controller, param.Name)
			delete(signed, param.Name)
		}
	}
	slices.Sort(controller)
	return signed, slices.Compact(controller)
}

// DeclaresDNABoundParameter reports whether a declared parameter of scriptMeta can
// take its value from the steward's DNA: it names a dna_path, or an admin binding
// (paramPlatformBindings) binds it. Such a value is per device and is not known
// when a person signs the run, so it cannot be signed for a locked steward.
func DeclaresDNABoundParameter(scriptMeta *ScriptMetadata, paramPlatformBindings map[string]string) bool {
	if scriptMeta == nil {
		return false
	}
	for _, param := range scriptMeta.Parameters {
		if param.DNAPath != "" || paramPlatformBindings[param.Name] != "" {
			return true
		}
	}
	return false
}
