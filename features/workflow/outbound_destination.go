// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ErrOutboundDestinationNotLiteral is the refusal of an http, webhook or notify step
// whose URL does not write its scheme, host and port literally, or whose rendered URL
// goes to a different origin than the one written. The workflow API refuses such a
// definition when it is saved, and the engine refuses such a step when it runs.
var ErrOutboundDestinationNotLiteral = errors.New("the scheme, host and port of an outbound step's URL must be written literally in the workflow; only the path, query and body may come from inputs, variables or earlier steps")

// outboundStepURL returns the raw (unrendered) URL of an http, webhook or notify step
// and whether step is one of those types.
func outboundStepURL(step Step) (string, bool) {
	switch step.Type {
	case StepTypeHTTP:
		if step.HTTP != nil {
			return step.HTTP.URL, true
		}
		return "", true
	case StepTypeWebhook:
		if step.Webhook != nil {
			return step.Webhook.URL, true
		}
		return "", true
	case StepTypeNotify:
		if step.Notify != nil {
			return step.Notify.URL, true
		}
		return "", true
	}
	return "", false
}

// LiteralOrigin returns the origin (scheme and host:port) written literally at the
// start of rawURL. The URL must begin with a literal http:// or https:// scheme and
// the authority (up to the first "/", "?" or "#") must be non-empty and hold no
// template. Anything else returns ErrOutboundDestinationNotLiteral.
func LiteralOrigin(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	lower := strings.ToLower(trimmed)
	var prefix string
	switch {
	case strings.HasPrefix(lower, "https://"):
		prefix = "https://"
	case strings.HasPrefix(lower, "http://"):
		prefix = "http://"
	default:
		return nil, ErrOutboundDestinationNotLiteral
	}
	rest := trimmed[len(prefix):]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	if authority == "" || strings.Contains(authority, "{{") || strings.Contains(authority, "}}") || strings.ContainsAny(authority, `\ `) {
		return nil, ErrOutboundDestinationNotLiteral
	}
	parsed, err := url.Parse(prefix + authority)
	if err != nil || parsed.Hostname() == "" {
		return nil, ErrOutboundDestinationNotLiteral
	}
	return parsed, nil
}

// originHost returns the lower-case host:port of u, with the scheme's default port
// made explicit so that "host" and "host:443" compare equal for https.
func originHost(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// CheckOutboundDestination applies the rule to one step about to run: a raw URL that is
// set must have a literal origin, and the rendered URL must go to that same origin (scheme and
// host:port, compared case-insensitively). Steps that are not http, webhook or notify
// pass. The error names the rule and never carries either URL.
func CheckOutboundDestination(step Step, renderedURL string) error {
	raw, outbound := outboundStepURL(step)
	if !outbound || strings.TrimSpace(raw) == "" {
		// No URL to judge: the step's own "url is required" refusal applies, and an
		// empty URL reaches no destination.
		return nil
	}
	literal, err := LiteralOrigin(raw)
	if err != nil {
		return err
	}
	rendered, err := url.Parse(strings.TrimSpace(renderedURL))
	if err != nil || !strings.EqualFold(rendered.Scheme, literal.Scheme) || originHost(rendered) != originHost(literal) {
		return ErrOutboundDestinationNotLiteral
	}
	return nil
}

// outboundRefusal wraps the rule for the step named name.
func outboundRefusal(name string) error {
	return fmt.Errorf("step %q: %w", truncateIssueValue(name), ErrOutboundDestinationNotLiteral)
}

// firstNonLiteralOutboundStep returns the name of the first http, webhook or notify
// step of w, at any depth, whose URL has no literal origin, whether one was found, and
// the JSON key of its URL's config ("http", "webhook" or "notify").
func firstNonLiteralOutboundStep(w Workflow) (name, kind string, found bool, err error) {
	tree, err := definitionTree(w)
	if err != nil {
		return "", "", false, err
	}
	walkDefinition(tree, func(obj map[string]interface{}) string {
		t, _ := obj["type"].(string)
		switch StepType(t) {
		case StepTypeHTTP, StepTypeWebhook, StepTypeNotify:
		default:
			return ""
		}
		cfg, _ := obj[t].(map[string]interface{})
		raw, _ := cfg["url"].(string)
		if strings.TrimSpace(raw) == "" {
			return "" // a missing URL is the parser's issue, not a destination
		}
		if _, lerr := LiteralOrigin(raw); lerr == nil {
			return ""
		}
		name, _ = obj["name"].(string)
		kind, found = t, true
		return "found"
	})
	return name, kind, found, nil
}

// CheckOutboundDestinationInDefinition returns the refusal of the first http, webhook
// or notify step of w, at any depth, whose URL does not write its scheme, host and port
// literally; nil when every one does. errors.Is matches ErrOutboundDestinationNotLiteral.
func CheckOutboundDestinationInDefinition(w Workflow) error {
	name, _, found, err := firstNonLiteralOutboundStep(w)
	if err != nil {
		return err
	}
	if found {
		return outboundRefusal(name)
	}
	return nil
}

// OutboundDestinationIssues returns the refusal of w's first outbound step with a
// non-literal origin as a validation issue, for a dry run; nil when there is none or
// the definition cannot be inspected.
func OutboundDestinationIssues(w Workflow) []ValidationIssue {
	name, kind, found, err := firstNonLiteralOutboundStep(w)
	if err != nil || !found {
		return nil
	}
	refusal := outboundRefusal(name)
	return []ValidationIssue{{Path: "steps." + kind + ".url", StepName: name, Message: refusal.Error(), err: refusal}}
}
