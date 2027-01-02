// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"fmt"
	"regexp/syntax"
	"slices"
	"strings"
)

// The values a definition may name; a trigger does nothing with any other.
var (
	settableStatuses = []TriggerStatus{TriggerStatusActive, TriggerStatusInactive, TriggerStatusPaused}
	// Notify is refused by refuseErrorNotify, which says why.
	errorActions = []TriggerErrorAction{"", TriggerErrorActionContinue, TriggerErrorActionPause, TriggerErrorActionDisable, TriggerErrorActionNotify}
	webhookAuths = []WebhookAuthType{WebhookAuthNone, WebhookAuthHMAC, WebhookAuthAPIKey, WebhookAuthBearer, WebhookAuthBasic}

	siemOperators = []SIEMOperator{SIEMOperatorEquals, SIEMOperatorNotEquals, SIEMOperatorContains, SIEMOperatorNotContains,
		SIEMOperatorStartsWith, SIEMOperatorEndsWith, SIEMOperatorRegex, SIEMOperatorGreaterThan, SIEMOperatorLessThan,
		SIEMOperatorExists, SIEMOperatorNotExists}
)

// refuseUnknownValues refuses a value in proposed that a trigger does nothing with. One that
// stored, the trigger an update replaces, already has is kept: an earlier release took it, and
// a change of something else must not be refused for it. bad is badExpressions(proposed); an
// expression that only stored has needs no check.
func refuseUnknownValues(proposed, stored *Trigger, bad map[string]string) error {
	var kept []string
	if stored != nil {
		kept = unknownValues(stored, bad)
	}
	for _, problem := range unknownValues(proposed, bad) {
		at := slices.Index(kept, problem)
		if at < 0 {
			return invalidDefinition("%s", problem)
		}
		kept = slices.Delete(kept, at, at+1) // it stands for one value
	}
	return nil
}

// unknownValues says, one sentence each, which values of t a trigger does nothing with. A
// sentence names the field and the value, and no position in a list, so that it stays the
// same when an update moves an entry.
func unknownValues(t *Trigger, bad map[string]string) []string {
	var out []string
	if strings.TrimSpace(t.Name) == "" {
		out = append(out, "trigger name is required: it has only spaces")
	}
	if !slices.Contains(settableStatuses, t.Status) {
		out = append(out, unknownValue("status", t.Status, settableStatuses))
	}
	out = append(out, unknownErrorHandling(t.ErrorHandling)...)
	switch t.Type {
	case TriggerTypeWebhook:
		out = append(out, unknownWebhookValues(t.Webhook)...)
	case TriggerTypeSIEM:
		out = append(out, unknownSIEMValues(t.SIEM, bad)...)
	}
	return out
}

func unknownErrorHandling(h *TriggerErrorHandling) []string {
	if h == nil {
		return nil
	}
	var out []string
	if !slices.Contains(errorActions, h.OnError) {
		out = append(out, unknownValue("error_handling.on_error", h.OnError, errorActions[1:4]))
	}
	if h.MaxConsecutiveFailures < 0 {
		out = append(out, fmt.Sprintf("error_handling.max_consecutive_failures must not be below 0: %d", h.MaxConsecutiveFailures))
	}
	return out
}

func unknownWebhookValues(config *WebhookConfig) []string {
	if config == nil || config.Authentication == nil || slices.Contains(webhookAuths, config.Authentication.Type) {
		return nil
	}
	return []string{unknownValue("webhook.authentication.type", config.Authentication.Type, webhookAuths)}
}

func unknownSIEMValues(config *SIEMConfig, bad map[string]string) []string {
	if config == nil {
		return nil
	}
	var out []string
	for _, name := range config.EventTypes {
		if strings.TrimSpace(name) == "" {
			out = append(out, "siem.event_types: an entry is empty")
		}
	}
	for _, c := range config.Conditions {
		if c == nil {
			continue // refused by validateSIEMConditions
		}
		if problem := unknownOperator(c, bad); problem != "" {
			out = append(out, problem)
		}
	}
	return append(out, negativeLimits(config.Threshold)...)
}

func negativeLimits(threshold *SIEMThreshold) []string {
	if threshold == nil {
		return nil
	}
	var out []string
	for _, limit := range []struct {
		field string
		value float64
	}{{"count", float64(threshold.Count)}, {"rate", threshold.Rate}, {"sum", threshold.Sum}, {"average", threshold.Average}} {
		if limit.value < 0 {
			out = append(out, fmt.Sprintf("siem.threshold.%s must not be below 0: %v", limit.field, limit.value))
		}
	}
	return out
}

// unknownOperator is the sentence about the operator of c, "" when it can be applied.
func unknownOperator(c *SIEMCondition, bad map[string]string) string {
	if !slices.Contains(siemOperators, c.Operator) {
		return unknownValue(fmt.Sprintf("siem.conditions, field %q: operator", c.Field), c.Operator, siemOperators)
	}
	if why := bad[regexPattern(c.Value, c.CaseSensitive)]; c.Operator == SIEMOperatorRegex && why != "" {
		return fmt.Sprintf("siem.conditions, field %q: value %q is not a regular expression: %s", c.Field, regexPattern(c.Value, true), why)
	}
	return ""
}

// badExpressions says, by pattern, why each expression of t's conditions is not a regular
// expression. A caller calls it before it takes the manager's lock, which every tenant's
// triggers share: a long expression takes time to parse. Parsing is the only part of
// regexp.Compile that refuses an expression, and does not expand its repeats.
func badExpressions(t *Trigger) map[string]string {
	if t.SIEM == nil {
		return nil
	}
	bad := map[string]string{}
	for _, c := range t.SIEM.Conditions {
		if c == nil || c.Operator != SIEMOperatorRegex {
			continue
		}
		pattern := regexPattern(c.Value, c.CaseSensitive)
		if _, err := syntax.Parse(pattern, syntax.Perl); err != nil {
			bad[pattern] = err.Error()
		}
	}
	return bad
}

// unknownValue is the sentence about a value of field that is not one of known.
func unknownValue[T ~string](field string, value T, known []T) string {
	names := make([]string, len(known))
	for i, k := range known {
		names[i] = string(k)
	}
	return fmt.Sprintf("%s %q is not known: use one of %s", field, string(value), strings.Join(names, ", "))
}
