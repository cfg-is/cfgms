// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package build_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type claudePermissions struct {
	Allow []string `json:"allow"`
	Ask   []string `json:"ask"`
}

func loadClaudePermissions(t *testing.T) claudePermissions {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".claude", "settings.json"))
	require.NoError(t, err)
	var settings struct {
		Permissions claudePermissions `json:"permissions"`
	}
	require.NoError(t, json.Unmarshal(raw, &settings))
	return settings.Permissions
}

// bashRuleRegexps turns each Bash(<pattern>) rule into an anchored regexp in
// which `*` matches any run of characters, spaces included. Rules for other
// tools are ignored.
func bashRuleRegexps(t *testing.T, rules []string) []*regexp.Regexp {
	t.Helper()
	var out []*regexp.Regexp
	for _, rule := range rules {
		if !strings.HasPrefix(rule, "Bash(") || !strings.HasSuffix(rule, ")") {
			continue
		}
		pattern := strings.TrimSuffix(strings.TrimPrefix(rule, "Bash("), ")")
		parts := strings.Split(pattern, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		out = append(out, regexp.MustCompile(`\A`+strings.Join(parts, ".*")+`\z`))
	}
	return out
}

func matchesAny(res []*regexp.Regexp, command string) bool {
	for _, re := range res {
		if re.MatchString(command) {
			return true
		}
	}
	return false
}

// permissionOutcome applies ask before allow: a command that matches any ask
// rule asks, whatever the allow rules hold.
func permissionOutcome(ask, allow []*regexp.Regexp, command string) string {
	switch {
	case matchesAny(ask, command):
		return "ask"
	case matchesAny(allow, command):
		return "allow"
	default:
		return "none"
	}
}

func TestClaudeSettingsAskRulesMatchEveryPathForm(t *testing.T) {
	perms := loadClaudePermissions(t)
	ask := bashRuleRegexps(t, perms.Ask)
	allow := bashRuleRegexps(t, perms.Allow)
	require.NotEmpty(t, ask, "permissions.ask holds no Bash rule")

	hash := strings.Repeat("0123456789abcdef", 4)
	prefixes := []string{
		"./.claude/tooling/scripts/",
		".claude/tooling/scripts/",
		"/home/user/repo/.claude/tooling/scripts/",
	}
	var mustAsk []string
	for _, p := range prefixes {
		mustAsk = append(mustAsk,
			p+"pipeline-helper.sh approve-protected 1 "+hash,
			p+"po-act.sh dispatch --epic 1 --person-start",
			p+"po-act.sh dispatch --epic 1 --person-start --item-id PVTI_x",
		)
	}
	// A quoted script path puts the closing quote between the script name and
	// the subcommand; it must ask too.
	mustAsk = append(mustAsk,
		`"/home/user/repo/.claude/tooling/scripts/pipeline-helper.sh" approve-protected 1 `+hash,
		`'./.claude/tooling/scripts/po-act.sh' dispatch --epic 1 --person-start`,
	)
	for _, cmd := range mustAsk {
		assert.Equal(t, "ask", permissionOutcome(ask, allow, cmd), "command must ask: %s", cmd)
	}

	mustNotAsk := []string{
		"./.claude/tooling/scripts/pipeline-helper.sh protected-status 1",
		"./.claude/tooling/scripts/po-act.sh dispatch --epic 1",
	}
	for _, cmd := range mustNotAsk {
		assert.NotEqual(t, "ask", permissionOutcome(ask, allow, cmd), "command must not ask: %s", cmd)
	}

	for _, rule := range perms.Allow {
		assert.NotContains(t, rule, "approve-protected", "allow rule names approve-protected")
		assert.NotContains(t, rule, "--person-start", "allow rule names --person-start")
	}
}
