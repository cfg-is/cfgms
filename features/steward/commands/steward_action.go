// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// Result codes carried in the completion event's Details["result_code"].
const (
	ActionResultOK          = "ok"
	ActionResultSelfProtect = "self_protect"
	ActionResultUnsupported = "unsupported"
	ActionResultNotFound    = "not_found"
	// ActionResultProcessChanged means the PID now belongs to a process whose image name
	// differs from the one the operator saw (the PID was reused).
	ActionResultProcessChanged = "process_changed"
	ActionResultDenied         = "permission_denied"
	ActionResultFailed         = "failed"
)

// actionTargetKindService is the target kind of the service verbs.
const actionTargetKindService = "service"

// actionTargetKindProcess is the target kind of the process verbs. The target name is
// the decimal PID and the single parameter "image" is the image name the operator saw.
const actionTargetKindProcess = "process"

// actionImageParam is the only parameter of the process verbs.
const actionImageParam = "image"

// actionImagePattern bounds the image name: no control characters or path separators.
var actionImagePattern = regexp.MustCompile(`^[^\x00-\x1f/\\]{1,256}$`)

// actionTargetNamePattern bounds a target name before it reaches any OS API.
var actionTargetNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,256}$`)

// actionVerb describes one entry of the closed verb allowlist.
type actionVerb struct {
	targetKind string
	serviceOp  ServiceOp
	processOp  ProcessOp
}

// stewardActionVerbs is the closed allowlist. Anything else is rejected outright.
var stewardActionVerbs = map[string]actionVerb{
	"service.start":   {targetKind: actionTargetKindService, serviceOp: ServiceOpStart},
	"service.stop":    {targetKind: actionTargetKindService, serviceOp: ServiceOpStop},
	"service.restart": {targetKind: actionTargetKindService, serviceOp: ServiceOpRestart},

	"process.end":     {targetKind: actionTargetKindProcess, processOp: ProcessOpEnd},
	"process.suspend": {targetKind: actionTargetKindProcess, processOp: ProcessOpSuspend},
	"process.resume":  {targetKind: actionTargetKindProcess, processOp: ProcessOpResume},

	verbStewardRemove: {targetKind: actionTargetKindSteward},
}

// stewardActionParamKeys are the only keys a steward_action command may carry: the
// action itself plus the operator envelope proof. Any other key rejects the command.
var stewardActionParamKeys = map[string]bool{
	"execution_id": true, "verb": true, "target": true, "parameters": true,
	"targets": true, "nonce": true, "expires_at": true,
	"signature_algorithm": true, "signature_value": true, "signature_public_key": true,
	"webauthn_authenticator_data": true, "webauthn_client_data_json": true,
	"webauthn_signature": true, "webauthn_credential_id": true, "webauthn_manifest": true,
}

// RegisterStewardActionHandler registers the steward_action command handler on h,
// backed by the platform's in-process service and process controllers.
func (h *Handler) RegisterStewardActionHandler() {
	h.registerStewardAction(newPlatformServiceController(), newPlatformProcessController())
}

func (h *Handler) registerStewardAction(ctrl ServiceController, procs ProcessController) {
	h.RegisterHandler(cpTypes.CommandStewardAction, func(ctx context.Context, cmd *cpTypes.Command) error {
		return h.handleStewardAction(ctx, cmd, ctrl, procs)
	})
}

// handleStewardAction authenticates, validates and performs one structured action.
//
// Order is fixed: the operator envelope is rebuilt from the command's own verb, target
// and parameters and verified with exactly operatorpayload.ActionShell before anything
// else (the one exception is removalNeedsNoProof); then the params are decoded strictly
// and checked against the allowlist; then the self-protect guard runs; only then is an
// OS call made. Rejections before the OS call return an error and perform nothing. Outcomes (ok, self_protect, unsupported,
// not_found, failed) are reported through EventScriptCompleted.
func (h *Handler) handleStewardAction(ctx context.Context, cmd *cpTypes.Command, ctrl ServiceController, procs ProcessController) error {
	verb, _ := cmd.Params["verb"].(string)
	kind, name, targetErr := decodeActionTarget(cmd.Params["target"])
	parameters, paramsErr := decodeActionParameters(cmd.Params["parameters"])

	// Content the operator signed is rebuilt from what this command claims. A mismatch
	// with the signed bytes fails verification.
	content, err := operatorpayload.ActionContent(operatorpayload.Action{
		Verb: verb, TargetKind: kind, TargetName: name, Parameters: parameters,
	})
	if err != nil {
		return fmt.Errorf("%w: malformed steward_action: %v", ErrUnauthenticatedCommand, err)
	}
	if err := h.authorizeStewardAction(cmd, verb, content); err != nil {
		return err
	}

	if targetErr != nil {
		return rejectAction(h, cmd, "invalid target", targetErr)
	}
	if paramsErr != nil {
		return rejectAction(h, cmd, "invalid parameters", paramsErr)
	}
	spec, reason, err := checkStewardAction(cmd, verb, kind, name)
	if err != nil {
		return rejectAction(h, cmd, reason, err)
	}

	executionID, _ := cmd.Params["execution_id"].(string)

	if spec.targetKind == actionTargetKindSteward {
		return h.handleRemoval(ctx, cmd, name, parameters, executionID)
	}
	if spec.targetKind == actionTargetKindProcess {
		return h.handleProcessAction(ctx, cmd, procs, spec, verb, name, parameters, executionID)
	}
	if len(parameters) != 0 {
		return rejectAction(h, cmd, "unexpected param", errors.New("verb takes no parameters"))
	}

	if spec.serviceOp == ServiceOpStop || spec.serviceOp == ServiceOpRestart {
		self, err := ctrl.IsStewardService(ctx, name)
		if err != nil {
			// Fail closed: if the steward cannot tell whether this is its own service it
			// must not stop it.
			h.logger.Error("steward_action: self-protect check failed",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"target", logging.SanitizeLogValue(name),
				"error", logging.SanitizeLogValue(err.Error()))
			h.sendActionResult(ctx, cmd, executionID, ActionResultFailed)
			return nil
		}
		if self {
			h.logger.Warn("steward_action: refused to act on the steward's own service",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"verb", logging.SanitizeLogValue(verb),
				"target", logging.SanitizeLogValue(name))
			h.sendActionResult(ctx, cmd, executionID, ActionResultSelfProtect)
			return nil
		}
	}

	code := ActionResultOK
	if err := ctrl.Control(ctx, spec.serviceOp, name); err != nil {
		code = serviceActionResultCode(err)
		h.logger.Warn("steward_action: service operation did not complete",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"verb", logging.SanitizeLogValue(verb),
			"target", logging.SanitizeLogValue(name),
			"result_code", code,
			"error", logging.SanitizeLogValue(err.Error()))
	} else {
		h.logger.Info("steward_action: completed",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"verb", logging.SanitizeLogValue(verb),
			"target", logging.SanitizeLogValue(name))
	}
	h.sendActionResult(ctx, cmd, executionID, code)
	return nil
}

// checkStewardAction checks the param keys, the verb, the target kind and the target
// name of a decoded action against the allowlist. With an error it returns the reason
// for the log.
func checkStewardAction(cmd *cpTypes.Command, verb, kind, name string) (actionVerb, string, error) {
	for key := range cmd.Params {
		if !stewardActionParamKeys[key] {
			return actionVerb{}, "unexpected param", fmt.Errorf("unexpected param key %q", logging.SanitizeLogValue(key))
		}
	}
	spec, ok := stewardActionVerbs[verb]
	if !ok {
		return actionVerb{}, "unknown verb", fmt.Errorf("verb %q is not allowed", logging.SanitizeLogValue(verb))
	}
	if kind != spec.targetKind {
		return actionVerb{}, "wrong target kind", fmt.Errorf("verb requires target kind %s", spec.targetKind)
	}
	if !actionTargetNamePattern.MatchString(name) {
		return actionVerb{}, "invalid target name", errors.New("target name does not match the allowed pattern")
	}
	return spec, "", nil
}

// authorizeStewardAction verifies the operator envelope of a steward action over
// content, unless removalNeedsNoProof holds for cmd and verb.
func (h *Handler) authorizeStewardAction(cmd *cpTypes.Command, verb string, content []byte) error {
	if h.removalNeedsNoProof(cmd, verb) {
		return nil
	}
	// The shared verifier checks expiry but not a ceiling; an action envelope may not be
	// valid for longer than ActionEnvelopeMaxTTL. Checked first so a refused envelope
	// does not consume its nonce.
	if envelopeExceedsMaxTTL(cmd, operatorpayload.ActionEnvelopeMaxTTL) {
		return fmt.Errorf("%w: action envelope validity exceeds the maximum", ErrUnauthenticatedCommand)
	}
	if err := h.verifyOperatorEnvelope(cmd, content, operatorpayload.ActionShell); err != nil {
		h.logger.Warn("steward_action: operator envelope rejected",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return err
	}
	return nil
}

// handleProcessAction runs a process verb. The target name is the decimal PID; the one
// parameter is the image name the operator saw. System PIDs, the steward itself and its
// parent are refused with self_protect before any OS call; the controller then verifies
// the image name against the live process and reports process_changed on a mismatch.
func (h *Handler) handleProcessAction(ctx context.Context, cmd *cpTypes.Command, procs ProcessController,
	spec actionVerb, verb, name string, parameters map[string]string, executionID string) error {
	pid, err := strconv.ParseInt(name, 10, 32)
	if err != nil {
		return rejectAction(h, cmd, "invalid target name", errors.New("process target name must be a decimal PID"))
	}
	image, ok := parameters[actionImageParam]
	if len(parameters) != 1 || !ok || !actionImagePattern.MatchString(image) {
		return rejectAction(h, cmd, "invalid parameters", errors.New("process verbs take exactly one valid image parameter"))
	}

	if isProtectedPID(int(pid)) {
		h.logger.Warn("steward_action: refused to act on a protected process",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"verb", logging.SanitizeLogValue(verb),
			"pid", pid)
		h.sendActionResult(ctx, cmd, executionID, ActionResultSelfProtect)
		return nil
	}

	code := ActionResultOK
	if err := procs.Control(ctx, spec.processOp, int(pid), image); err != nil {
		code = processActionResultCode(err)
		h.logger.Warn("steward_action: process operation did not complete",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"verb", logging.SanitizeLogValue(verb),
			"pid", pid,
			"result_code", code,
			"error", logging.SanitizeLogValue(err.Error()))
	} else {
		h.logger.Info("steward_action: completed",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"verb", logging.SanitizeLogValue(verb),
			"pid", pid)
	}
	h.sendActionResult(ctx, cmd, executionID, code)
	return nil
}

// envelopeExceedsMaxTTL reports whether the command's expires_at lies further in the
// future than maxTTL. The shared operator-envelope verifier checks expiry but not a
// ceiling; an unparseable expires_at is left to that verifier to refuse.
func envelopeExceedsMaxTTL(cmd *cpTypes.Command, maxTTL time.Duration) bool {
	expiresAt, err := time.Parse(time.RFC3339, fmt.Sprint(cmd.Params["expires_at"]))
	return err == nil && expiresAt.After(time.Now().Add(maxTTL))
}

// serviceActionResultCode maps a ServiceController error to the reported result code.
func serviceActionResultCode(err error) string {
	switch {
	case errors.Is(err, ErrServiceUnsupported):
		return ActionResultUnsupported
	case errors.Is(err, ErrServiceNotFound):
		return ActionResultNotFound
	case errors.Is(err, ErrServicePermissionDenied):
		return ActionResultDenied
	default:
		return ActionResultFailed
	}
}

// processActionResultCode maps a ProcessController error to the reported result code.
func processActionResultCode(err error) string {
	switch {
	case errors.Is(err, ErrProcessUnsupported):
		return ActionResultUnsupported
	case errors.Is(err, ErrProcessNotFound):
		return ActionResultNotFound
	case errors.Is(err, ErrProcessChanged):
		return ActionResultProcessChanged
	case errors.Is(err, ErrProcessPermissionDenied):
		return ActionResultDenied
	default:
		return ActionResultFailed
	}
}

func rejectAction(h *Handler, cmd *cpTypes.Command, reason string, err error) error {
	h.logger.Warn("steward_action: rejected",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"reason", reason)
	return fmt.Errorf("steward_action: %s: %w", reason, err)
}

// sendActionResult reports the outcome through the existing EventScriptCompleted
// event, as execute_script does: exit_code is 0 for ok and 1 otherwise.
func (h *Handler) sendActionResult(ctx context.Context, cmd *cpTypes.Command, executionID, resultCode string) {
	h.sendStatus(ctx, h.actionResultEvent(cmd, executionID, resultCode))
}

// actionResultEvent builds the event sendActionResult sends.
func (h *Handler) actionResultEvent(cmd *cpTypes.Command, executionID, resultCode string) *cpTypes.Event {
	exitCode := 1
	if resultCode == ActionResultOK {
		exitCode = 0
	}
	return &cpTypes.Event{
		ID:        newEventID(),
		Type:      cpTypes.EventScriptCompleted,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": executionID,
			"exit_code":    exitCode,
			"result_code":  resultCode,
		},
	}
}

// decodeActionTarget strictly decodes the target param: an object (or its JSON text)
// with exactly the string keys "kind" and "name".
func decodeActionTarget(v interface{}) (kind, name string, err error) {
	m, err := decodeStringObject(v)
	if err != nil {
		return "", "", fmt.Errorf("target: %w", err)
	}
	if len(m) != 2 {
		return "", "", errors.New("target must have exactly kind and name")
	}
	kind, okK := m["kind"]
	name, okN := m["name"]
	if !okK || !okN {
		return "", "", errors.New("target must have exactly kind and name")
	}
	return kind, name, nil
}

// decodeActionParameters strictly decodes the parameters param: an object (or its JSON
// text) whose values are all strings. Absent or empty means no parameters.
func decodeActionParameters(v interface{}) (map[string]string, error) {
	if v == nil {
		return map[string]string{}, nil
	}
	if s, ok := v.(string); ok && s == "" {
		return map[string]string{}, nil
	}
	m, err := decodeStringObject(v)
	if err != nil {
		return map[string]string{}, fmt.Errorf("parameters: %w", err)
	}
	return m, nil
}

func decodeStringObject(v interface{}) (map[string]string, error) {
	switch t := v.(type) {
	case map[string]string:
		return t, nil
	case map[string]interface{}:
		out := make(map[string]string, len(t))
		for k, val := range t {
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("value for %q is not a string", logging.SanitizeLogValue(k))
			}
			out[k] = s
		}
		return out, nil
	case string:
		var out map[string]string
		if err := json.Unmarshal([]byte(t), &out); err != nil || out == nil {
			return nil, errors.New("not a JSON object of strings")
		}
		return out, nil
	default:
		return nil, errors.New("not an object")
	}
}
