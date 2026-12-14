// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"errors"
	"regexp"
	"strings"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// maxScriptParameters bounds how many resolved parameters one execute_script
// command may carry. A library script declares a handful; the cap keeps a
// malformed or hostile command from building an unbounded environment block.
const maxScriptParameters = 64

// scriptParamNamePattern is the identifier form a parameter name must have so
// that CFGMS_PARAM_<NAME> is a valid environment variable name in every shell.
var scriptParamNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// errInvalidScriptParameters is the fixed refusal text; it never echoes a name
// or value from the command.
var errInvalidScriptParameters = errors.New("invalid script parameters")

// bindScriptParameters passes the command's resolved "parameters" (name -> string
// value) to the script as CFGMS_PARAM_<NAME> environment variables on cfg. The set
// arrives as map[string]interface{} after a JSON decode, or as map[string]string
// when an in-process transport hands the dispatcher's map over without a JSON
// round trip; both forms get the same checks. Only library scripts take
// parameters; an inline command carrying the key has it ignored with a warning. A
// malformed set is refused as a whole, before anything runs. Names and values are
// never logged.
func (h *Handler) bindScriptParameters(cmd *cpTypes.Command, cfg *script.ScriptConfig, isLibrary bool, executionID string) error {
	raw, present := cmd.Params["parameters"]
	if !present {
		return nil
	}
	if !isLibrary {
		h.logger.Warn("execute_script: ignoring parameters on inline command — parameters are library-script only",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"execution_id", logging.SanitizeLogValue(executionID))
		return nil
	}
	params, ok := scriptParameterStrings(raw)
	if !ok || len(params) > maxScriptParameters {
		return errInvalidScriptParameters
	}
	env := make(map[string]string, len(params))
	for name, value := range params {
		// A NUL byte cannot be carried in an environment block on any platform.
		if strings.ContainsRune(value, 0) || !scriptParamNamePattern.MatchString(name) {
			return errInvalidScriptParameters
		}
		key := script.ParamEnvVarName(cfg.Shell, name)
		if _, dup := env[key]; dup {
			return errInvalidScriptParameters
		}
		env[key] = value
	}
	cfg.Environment = mergeEnv(cfg.Environment, env)
	return nil
}

// scriptParameterStrings returns the parameter set as name -> string value. ok is
// false unless raw is a map[string]string, or a map[string]interface{} of at most
// maxScriptParameters entries whose every value is a string. The caller applies the
// count bound to both forms.
func scriptParameterStrings(raw interface{}) (map[string]string, bool) {
	switch params := raw.(type) {
	case map[string]string:
		return params, true
	case map[string]interface{}:
		if len(params) > maxScriptParameters {
			return nil, false
		}
		out := make(map[string]string, len(params))
		for name, v := range params {
			value, isString := v.(string)
			if !isString {
				return nil, false
			}
			out[name] = value
		}
		return out, true
	}
	return nil, false
}
