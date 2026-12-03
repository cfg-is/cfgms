// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"errors"
	"fmt"
)

// ErrScriptAPIKeyRemoved is the refusal of a script step whose config sets
// generate_api_key or api_key_ttl. The workflow API refuses such a definition when
// it is saved, and the script step executor refuses such a step when it runs.
var ErrScriptAPIKeyRemoved = errors.New("a script run is never given an API key; a script reaches the cfg API only through the steward relay (CFGMS_API_SOCKET) with the access granted to its run")

// scriptAPIKeyFields are the script step config keys that asked for an API key for
// the script run, in the order they are reported. A config that sets any of them,
// with any value, is refused.
var scriptAPIKeyFields = []string{"generate_api_key", "api_key_ttl"}

// ScriptAPIKeyRefusal returns the refusal of a script step config that sets key:
// "script step sets <key>: " followed by ErrScriptAPIKeyRemoved, which errors.Is
// matches.
func ScriptAPIKeyRefusal(key string) error {
	return fmt.Errorf("script step sets %q: %w", key, ErrScriptAPIKeyRemoved)
}

// CheckScriptStepAPIKey refuses one raw script step config that sets a key in
// scriptAPIKeyFields. It reads the raw map, so it runs before anything that drops
// keys it does not know.
func CheckScriptStepAPIKey(config map[string]interface{}) error {
	if key := scriptAPIKeyField(config); key != "" {
		return ScriptAPIKeyRefusal(key)
	}
	return nil
}

// ScriptAPIKeyFieldInDefinition returns the first key in scriptAPIKeyFields that a
// script step of w sets, at any depth, or "" when none does. It walks the same
// definition tree as ContainsFilesystemWorkflowReference, in its fixed order.
func ScriptAPIKeyFieldInDefinition(w Workflow) (string, error) {
	tree, err := definitionTree(w)
	if err != nil {
		return "", err
	}
	return walkDefinition(tree, scriptStepAPIKeyField), nil
}

// ScriptAPIKeyIssues returns the refusal of w's script step that sets a key in
// scriptAPIKeyFields as a validation issue, for a dry run; nil when there is none
// or the definition cannot be inspected.
func ScriptAPIKeyIssues(w Workflow) []ValidationIssue {
	key, err := ScriptAPIKeyFieldInDefinition(w)
	if err != nil || key == "" {
		return nil
	}
	refusal := ScriptAPIKeyRefusal(key)
	return []ValidationIssue{{Path: "steps", Message: refusal.Error(), err: refusal}}
}

// scriptAPIKeyField returns the first key in scriptAPIKeyFields that config sets,
// or "".
func scriptAPIKeyField(config map[string]interface{}) string {
	for _, key := range scriptAPIKeyFields {
		if _, set := config[key]; set {
			return key
		}
	}
	return ""
}

// scriptStepAPIKeyField returns the first key in scriptAPIKeyFields set in the
// config of obj when obj is a script step, and "" otherwise.
func scriptStepAPIKeyField(obj map[string]interface{}) string {
	if t, _ := obj["type"].(string); t != string(StepTypeScript) {
		return ""
	}
	cfg, _ := obj["config"].(map[string]interface{})
	return scriptAPIKeyField(cfg)
}
