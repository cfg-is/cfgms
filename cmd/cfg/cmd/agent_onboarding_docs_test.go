// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Issue #6152: docs/administration/agent-onboarding.md tells an operator which
// cfg commands to run. These tests keep the guide honest: every cfg command in a
// code block resolves in rootCmd with every flag it uses defined (and every
// required flag present), and the guide carries no environment specifics.

const agentOnboardingGuide = "../../../docs/administration/agent-onboarding.md"

// agentGuideVendorDenylist holds real third-party vendor and product names the
// guide must not use as examples (CLAUDE.md: use vendor-a, acme-corp, ...).
var agentGuideVendorDenylist = []string{
	"microsoft", "azure", "entra", "okta", "google", "amazon", "aws", "cloudflare",
	"datto", "connectwise", "kaseya", "ninjaone", "salt", "terraform", "puppet", "ansible",
}

// Issue #6600: the guide's account-creation contract. agentGuideTenantAgent is
// the name the guide gives the tenant-scoped agent, as account and as local
// authenticator; the root agent account is root-agent-1.
const (
	agentGuideTenantAgent       = "agent-1"
	agentGuideRootScopeHeading  = "Account creation and module approval need a root-scope identity"
	cfgAccountCreateCommandPath = "cfg account create"
)

// agentGuideAccountCreationPhrases are the statements of the guide's root-scope
// identity section that TestAgentOnboardingGuide_AccountCreationNeedsRootScopeIdentity
// pins (matched on the lower-cased guide).
var agentGuideAccountCreationPhrases = []string{
	agentGuideRootScopeHeading,
	"webauthn:assert-presence",
	"403 INSUFFICIENT_PERMISSIONS",
	"presence tap",
	"tenant crossing",
}

var (
	ipv4LiteralRE     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	localHostnameRE   = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:local|internal)\b`)
	codeFenceRE       = regexp.MustCompile("^\\s*```")
	envAssignmentWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

func readAgentOnboardingGuide(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(agentOnboardingGuide)) // #nosec G304 -- fixed repo doc path
	require.NoError(t, err, "the agent onboarding guide must exist")
	return string(data)
}

// codeBlockLines returns the lines inside fenced code blocks, with a trailing
// backslash continuation joined to the next line.
func codeBlockLines(doc string) []string {
	var out []string
	inBlock := false
	var pending string
	for _, line := range strings.Split(doc, "\n") {
		if codeFenceRE.MatchString(line) {
			inBlock = !inBlock
			pending = ""
			continue
		}
		if !inBlock {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if pending != "" {
			trimmed = pending + " " + trimmed
			pending = ""
		}
		if strings.HasSuffix(trimmed, "\\") {
			pending = strings.TrimSpace(strings.TrimSuffix(trimmed, "\\"))
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// splitShellWords splits a line into words, honouring single and double quotes.
// An unterminated quote is an error.
func splitShellWords(line string) ([]string, error) {
	var words []string
	var cur strings.Builder
	var quote rune
	started := false
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			started = true
		case r == ' ' || r == '\t':
			if started || cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", line)
	}
	if started || cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words, nil
}

// cfgCall is one `cfg ...` invocation from a code line: the words after `cfg`
// and the VAR=value words that stood before `cfg` in the same pipeline stage.
type cfgCall struct {
	env  []string
	args []string
}

// String renders the call the way the guide would show it.
func (c cfgCall) String() string {
	words := append(append([]string{}, c.env...), "cfg")
	return strings.Join(append(words, c.args...), " ")
}

// cfgCalls extracts every `cfg ...` invocation from the code lines. A comment
// tail is dropped, a pipeline contributes each stage that runs cfg, and leading
// VAR=value words are kept apart from the command words.
func cfgCalls(lines []string) ([]cfgCall, error) {
	var out []cfgCall
	for _, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, stage := range strings.Split(line, "|") {
			words, err := splitShellWords(strings.TrimSpace(stage))
			if err != nil {
				return nil, err
			}
			var env []string
			for len(words) > 0 && envAssignmentWord.MatchString(words[0]) {
				env = append(env, words[0])
				words = words[1:]
			}
			if len(words) == 0 || words[0] != "cfg" {
				continue
			}
			args := []string{}
			for _, w := range words[1:] {
				if strings.HasPrefix(w, "#") {
					break
				}
				args = append(args, w)
			}
			out = append(out, cfgCall{env: env, args: args})
		}
	}
	return out, nil
}

// cfgInvocations returns the words after `cfg` of every invocation in the code
// lines (see cfgCalls); leading VAR=value words are skipped.
func cfgInvocations(lines []string) ([][]string, error) {
	calls, err := cfgCalls(lines)
	if err != nil {
		return nil, err
	}
	var out [][]string
	for _, call := range calls {
		out = append(out, call.args)
	}
	return out, nil
}

func findSubcommand(parent *cobra.Command, name string) *cobra.Command {
	for _, sub := range parent.Commands() {
		if sub.Name() == name || sub.HasAlias(name) {
			return sub
		}
	}
	return nil
}

func lookupFlag(c *cobra.Command, token string) (*pflag.Flag, error) {
	c.InitDefaultHelpFlag()
	name := strings.TrimLeft(token, "-")
	if i := strings.Index(name, "="); i >= 0 {
		name = name[:i]
	}
	if strings.HasPrefix(token, "--") {
		if f := c.Flag(name); f != nil {
			return f, nil
		}
		return nil, fmt.Errorf("flag --%s is not defined on %q", name, c.CommandPath())
	}
	if len(name) == 1 {
		if f := c.Flags().ShorthandLookup(name); f != nil {
			return f, nil
		}
		if f := c.InheritedFlags().ShorthandLookup(name); f != nil {
			return f, nil
		}
	}
	return nil, fmt.Errorf("flag -%s is not defined on %q", name, c.CommandPath())
}

// resolveCfgInvocation walks args (the words after `cfg`) through root: every
// command word must exist and every flag must be defined where it is used. It
// returns the command the words end at and the flags they set, by flag name,
// each with its value ("" for a flag that takes none).
func resolveCfgInvocation(root *cobra.Command, args []string) (*cobra.Command, map[string]string, error) {
	cur := root
	flags := map[string]string{}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if strings.HasPrefix(tok, "-") && tok != "-" {
			f, err := lookupFlag(cur, tok)
			if err != nil {
				return nil, nil, err
			}
			value := ""
			if eq := strings.Index(tok, "="); eq >= 0 {
				value = tok[eq+1:]
			} else if f.NoOptDefVal == "" {
				i++ // the flag takes its value from the next word
				if i < len(args) {
					value = args[i]
				}
			}
			flags[f.Name] = value
			continue
		}
		if cur.HasSubCommands() {
			sub := findSubcommand(cur, tok)
			if sub == nil {
				return nil, nil, fmt.Errorf("%q is not a subcommand of %q", tok, cur.CommandPath())
			}
			cur = sub
		}
	}
	return cur, flags, nil
}

// checkCfgInvocation resolves args (the words after `cfg`) against root: every
// command word must exist, the final command must be runnable, every flag must be
// defined on it and every flag it marks required must be present.
func checkCfgInvocation(root *cobra.Command, args []string) error {
	cur, seen, err := resolveCfgInvocation(root, args)
	if err != nil {
		return err
	}
	if !cur.Runnable() {
		return fmt.Errorf("%q is a command group, not a runnable command", cur.CommandPath())
	}
	var missing []string
	cur.Flags().VisitAll(func(f *pflag.Flag) {
		_, required := f.Annotations[cobra.BashCompOneRequiredFlag]
		if _, set := seen[f.Name]; required && !set {
			missing = append(missing, "--"+f.Name)
		}
	})
	if len(missing) > 0 {
		return fmt.Errorf("%q is missing required flag(s) %s", cur.CommandPath(), strings.Join(missing, ", "))
	}
	return nil
}

// TestAgentOnboardingGuide_EveryCfgCommandExists fails when the guide documents a
// cfg command or flag the CLI does not define.
func TestAgentOnboardingGuide_EveryCfgCommandExists(t *testing.T) {
	invocations, err := cfgInvocations(codeBlockLines(readAgentOnboardingGuide(t)))
	require.NoError(t, err)
	require.NotEmpty(t, invocations, "the guide must show cfg commands in code blocks")

	// The commands the onboarding sequence depends on must all be present.
	var joined []string
	for _, inv := range invocations {
		joined = append(joined, strings.Join(inv, " "))
	}
	all := "\n" + strings.Join(joined, "\n")
	for _, want := range []string{
		"account create", "account software-authenticator", "tenant break-glass",
		"authenticator create", "authenticator enroll", "authenticator list",
		"workflow publish", "module approve", "steward exec",
	} {
		assert.True(t, strings.Contains(all, want), "the guide must show `cfg %s`", want)
	}

	for _, inv := range invocations {
		t.Run(strings.Join(inv, " "), func(t *testing.T) {
			assert.NoError(t, checkCfgInvocation(rootCmd, inv))
		})
	}
}

// TestAgentOnboardingGuide_NoEnvironmentSpecifics keeps test-cell and vendor
// specifics out of the guide.
func TestAgentOnboardingGuide_NoEnvironmentSpecifics(t *testing.T) {
	doc := readAgentOnboardingGuide(t)
	assert.Empty(t, ipv4LiteralRE.FindAllString(doc, -1), "no IPv4 literal")
	assert.Empty(t, localHostnameRE.FindAllString(doc, -1), "no .local or .internal hostname")
	lower := strings.ToLower(doc)
	for _, vendor := range agentGuideVendorDenylist {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(vendor) + `\b`)
		assert.False(t, re.MatchString(lower), "the guide must not name %q", vendor)
	}
}

// TestAgentOnboardingGuide_StatesTheContract pins the statements the story
// requires: startup-only tenant list, the three limits, the root-scope
// exclusion, the bearer-secret handling and the step order.
func TestAgentOnboardingGuide_StatesTheContract(t *testing.T) {
	doc := readAgentOnboardingGuide(t)
	lower := strings.ToLower(doc)

	for _, phrase := range []string{
		"webauthn.allow_software_authenticators.tenants",
		"read at controller startup",
		"controller restart",
		"no `cfg` command writes",
		"self-asserted",
		"not a boundary",
		"not non-exportable",
		"counter is always 0",
		"bearer secret",
		"never argv",
		"root-scope",
		"exact match",
		"inert",
	} {
		assert.True(t, strings.Contains(lower, strings.ToLower(phrase)), "the guide must state %q", phrase)
	}

	// The flag is set before the link is redeemed.
	flagAt := strings.Index(doc, "cfg account software-authenticator")
	enrollAt := strings.Index(doc, "cfg authenticator enroll")
	require.GreaterOrEqual(t, flagAt, 0)
	require.GreaterOrEqual(t, enrollAt, 0)
	assert.Less(t, flagAt, enrollAt, "the account flag must be set before the enrollment link is redeemed")

	// No command line carries the enrollment link as an argument.
	invocations, err := cfgInvocations(codeBlockLines(doc))
	require.NoError(t, err)
	for _, inv := range invocations {
		if len(inv) >= 2 && inv[0] == "authenticator" && inv[1] == "enroll" {
			assert.True(t, containsAny(inv, "--link-file", "--link-stdin"),
				"enroll must read the link from a file or stdin: %v", inv)
		}
	}
}

// selectedAuthenticatorOf returns the authenticator a call selects, the way cfg
// resolves it (selectedAuthenticator): the --authenticator flag, else a
// CFGMS_AUTHENTICATOR=<name> word before `cfg`, else "".
func selectedAuthenticatorOf(call cfgCall, flags map[string]string) string {
	if name := flags["authenticator"]; name != "" {
		return name
	}
	name := ""
	for _, word := range call.env {
		if value, ok := strings.CutPrefix(word, authenticatorEnvVar+"="); ok {
			name = value // the shell keeps the last assignment
		}
	}
	return name
}

// tenantAgentAccountCreate returns every call that runs `cfg account create` as
// tenantAgent: with `--authenticator <tenantAgent>` or
// `--authenticator=<tenantAgent>`, before or after the command words, or with a
// CFGMS_AUTHENTICATOR=<tenantAgent> word before `cfg`. The command is resolved
// through root, so the value of another flag cannot hide the command words. A
// call that does not resolve is an error.
func tenantAgentAccountCreate(root *cobra.Command, calls []cfgCall, tenantAgent string) ([]cfgCall, error) {
	var found []cfgCall
	for _, call := range calls {
		cmd, flags, err := resolveCfgInvocation(root, call.args)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", call, err)
		}
		if cmd.CommandPath() == cfgAccountCreateCommandPath && selectedAuthenticatorOf(call, flags) == tenantAgent {
			found = append(found, call)
		}
	}
	return found, nil
}

// runsAsAuthenticator reports whether any call selects the authenticator name.
func runsAsAuthenticator(root *cobra.Command, calls []cfgCall, name string) bool {
	for _, call := range calls {
		if _, flags, err := resolveCfgInvocation(root, call.args); err == nil && selectedAuthenticatorOf(call, flags) == name {
			return true
		}
	}
	return false
}

// accountCreationContractProblems checks the text of the guide against the
// account-creation contract (features/controller/api/assurance.go:
// account:create needs a fresh presence proof, and the presence routes need
// webauthn:assert-presence, which only a root-scope identity holds). It returns
// one line for each way doc breaks it: the root-scope identity section or one of
// its statements is gone, or a code block has tenantAgent run `cfg account create`.
func accountCreationContractProblems(root *cobra.Command, doc, tenantAgent string) ([]string, error) {
	var problems []string

	heading := regexp.MustCompile(`(?im)^#{2,6}[ \t]+` + regexp.QuoteMeta(agentGuideRootScopeHeading) + `[ \t]*$`)
	if !heading.MatchString(doc) {
		problems = append(problems, fmt.Sprintf("the guide has no section headed %q", agentGuideRootScopeHeading))
	}
	lower := strings.ToLower(doc)
	for _, phrase := range agentGuideAccountCreationPhrases {
		if !strings.Contains(lower, strings.ToLower(phrase)) {
			problems = append(problems, fmt.Sprintf("the guide must state %q", phrase))
		}
	}

	calls, err := cfgCalls(codeBlockLines(doc))
	if err != nil {
		return nil, err
	}
	// The check below looks for tenantAgent by name, so the guide must still run
	// its tenant agent under that name; otherwise a renamed agent passes unseen.
	if !runsAsAuthenticator(root, calls, tenantAgent) {
		problems = append(problems, fmt.Sprintf("no cfg command in the guide runs as the tenant agent %q", tenantAgent))
	}
	offending, err := tenantAgentAccountCreate(root, calls, tenantAgent)
	if err != nil {
		return nil, err
	}
	for _, call := range offending {
		problems = append(problems, fmt.Sprintf("the tenant-scoped agent cannot create accounts, but the guide shows `%s`", call))
	}
	return problems, nil
}

// TestAgentOnboardingGuide_AccountCreationNeedsRootScopeIdentity pins the
// guide's account-creation contract (Issue #6600): no code block has the
// tenant-scoped agent run `cfg account create`, and the guide still says that
// account creation needs a presence tap only a root-scope identity can give.
func TestAgentOnboardingGuide_AccountCreationNeedsRootScopeIdentity(t *testing.T) {
	problems, err := accountCreationContractProblems(rootCmd, readAgentOnboardingGuide(t), agentGuideTenantAgent)
	require.NoError(t, err)
	for _, problem := range problems {
		t.Error(problem)
	}
}

// cutSection returns doc without the section that starts at the heading line and
// runs to the next line that starts with until.
func cutSection(t *testing.T, doc, heading, until string) string {
	t.Helper()
	start := strings.Index(doc, "\n"+heading+"\n")
	require.GreaterOrEqual(t, start, 0, "heading %q not found", heading)
	length := strings.Index(doc[start+1:], "\n"+until)
	require.GreaterOrEqual(t, length, 0, "no %q line after %q", until, heading)
	return doc[:start+1] + doc[start+1+length+1:]
}

func containsAny(words []string, wanted ...string) bool {
	for _, w := range words {
		for _, x := range wanted {
			if w == x {
				return true
			}
		}
	}
	return false
}

// TestAgentOnboardingDocChecks_RejectBadInput proves the checkers fail on what
// they exist to catch, so a green run is not vacuous.
func TestAgentOnboardingDocChecks_RejectBadInput(t *testing.T) {
	t.Run("unknown subcommand", func(t *testing.T) {
		assert.Error(t, checkCfgInvocation(rootCmd, []string{"account", "no-such-verb"}))
	})
	t.Run("unknown flag", func(t *testing.T) {
		err := checkCfgInvocation(rootCmd, []string{"authenticator", "list", "--no-such-flag"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--no-such-flag")
	})
	t.Run("missing required flag", func(t *testing.T) {
		err := checkCfgInvocation(rootCmd, []string{"account", "software-authenticator", "agent-admin"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--enabled")
	})
	t.Run("command group is not runnable", func(t *testing.T) {
		assert.Error(t, checkCfgInvocation(rootCmd, []string{"account"}))
	})
	t.Run("valid invocation with a flag value and a global flag", func(t *testing.T) {
		assert.NoError(t, checkCfgInvocation(rootCmd,
			[]string{"--authenticator", "agent-1", "account", "software-authenticator", "agent-admin", "--enabled=true"}))
	})
	t.Run("extraction", func(t *testing.T) {
		doc := "text\n```bash\n# comment\nprintf '%s' \"$LINK\" | cfg authenticator enroll agent-1 --link-stdin\nCFGMS_AUTHENTICATOR=a cfg token list # tail\ncfg tenant break-glass client-1 \\\n  --reason account_recovery\n```\ncfg not-in-a-block\n"
		got, err := cfgInvocations(codeBlockLines(doc))
		require.NoError(t, err)
		assert.Equal(t, [][]string{
			{"authenticator", "enroll", "agent-1", "--link-stdin"},
			{"token", "list"},
			{"tenant", "break-glass", "client-1", "--reason", "account_recovery"},
		}, got)
	})
	t.Run("unterminated quote", func(t *testing.T) {
		_, err := cfgInvocations([]string{`cfg account create --username "alice`})
		assert.Error(t, err)
	})
	t.Run("environment specifics are detected", func(t *testing.T) {
		assert.NotEmpty(t, ipv4LiteralRE.FindAllString("controller at 10.0.0.5:9443", -1))
		assert.NotEmpty(t, localHostnameRE.FindAllString("https://ctl-1.cell.internal:9443", -1))
		assert.NotEmpty(t, localHostnameRE.FindAllString("host.local", -1))
		assert.Empty(t, ipv4LiteralRE.FindAllString("version 1.2.3", -1))
	})

	// Issue #6600: the tenant-agent `account create` check.
	found := func(t *testing.T, line string) []string {
		t.Helper()
		calls, err := cfgCalls([]string{line})
		require.NoError(t, err)
		require.Len(t, calls, 1, "the line must hold one cfg call")
		offending, err := tenantAgentAccountCreate(rootCmd, calls, agentGuideTenantAgent)
		require.NoError(t, err)
		var out []string
		for _, call := range offending {
			out = append(out, call.String())
		}
		return out
	}
	for name, line := range map[string]string{
		"tenant agent account create, flag before the command":                "cfg --authenticator agent-1 account create --username x --tenant-id acme-corp",
		"tenant agent account create, flag=value after it":                    "cfg account create --authenticator=agent-1 --username x",
		"tenant agent account create, flag=value before it":                   "cfg --authenticator=agent-1 account create --username x",
		"tenant agent account create, flag after the command":                 "cfg account create --username x --authenticator agent-1",
		"tenant agent account create, a flag value between the command words": "cfg account --url https://controller.example.com create --authenticator agent-1 --username x",
		"tenant agent account create, environment variable":                   "CFGMS_AUTHENTICATOR=agent-1 cfg account create --username x --tenant-id acme-corp",
		"tenant agent account create, flag wins over the env":                 "CFGMS_AUTHENTICATOR=root-agent-1 cfg --authenticator agent-1 account create --username x",
		"tenant agent account create, last flag wins":                         "cfg --authenticator root-agent-1 account create --username x --authenticator agent-1",
		"tenant agent account create, quoted authenticator name":              `cfg --authenticator "agent-1" account create --username x`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{strings.ReplaceAll(line, `"`, "")}, found(t, line), "the check must report the line")
		})
	}
	for name, line := range map[string]string{
		"root agent account create is allowed":                 "cfg --authenticator root-agent-1 account create --username x --tenant-id acme-corp",
		"root agent account create by environment is allowed":  "CFGMS_AUTHENTICATOR=root-agent-1 cfg account create --username x --tenant-id acme-corp",
		"root agent flag wins over a tenant agent environment": "CFGMS_AUTHENTICATOR=agent-1 cfg --authenticator root-agent-1 account create --username x",
		"operator account create without an authenticator":     "cfg account create --username agent-1 --tenant-id acme-corp",
		"tenant agent running another command":                 "cfg --authenticator agent-1 account software-authenticator agent-admin --enabled=true",
		"tenant agent name as a value of another flag":         "cfg --authenticator root-agent-1 account create --username agent-1 --permission account:create",
		"another variable carrying the tenant agent name":      "OTHER_AUTHENTICATOR=agent-1 cfg account create --username x",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found(t, line))
		})
	}
	t.Run("a call that does not resolve is an error, not a pass", func(t *testing.T) {
		calls, err := cfgCalls([]string{"cfg --authenticator agent-1 account no-such-verb"})
		require.NoError(t, err)
		_, err = tenantAgentAccountCreate(rootCmd, calls, agentGuideTenantAgent)
		assert.Error(t, err)
	})

	// The contract check on the real guide, changed in the ways the test exists to
	// catch. TestAgentOnboardingGuide_AccountCreationNeedsRootScopeIdentity is the
	// check on the guide as it is.
	guide := readAgentOnboardingGuide(t)
	t.Run("guide without the root-scope identity section", func(t *testing.T) {
		cut := cutSection(t, guide, "#### "+agentGuideRootScopeHeading, "## ")
		require.NotEqual(t, guide, cut)
		problems, err := accountCreationContractProblems(rootCmd, cut, agentGuideTenantAgent)
		require.NoError(t, err)
		joined := strings.Join(problems, "\n")
		assert.Contains(t, joined, "no section headed")
		assert.Contains(t, joined, "webauthn:assert-presence")
		assert.Contains(t, joined, "403 INSUFFICIENT_PERMISSIONS")
	})
	t.Run("guide with a tenant agent account create line", func(t *testing.T) {
		line := "cfg --authenticator agent-1 account create --username x --tenant-id acme-corp"
		problems, err := accountCreationContractProblems(rootCmd, guide+"\n```bash\n"+line+"\n```\n", agentGuideTenantAgent)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], line)
	})
	t.Run("guide with the tenant agent account create line in the environment form", func(t *testing.T) {
		line := "CFGMS_AUTHENTICATOR=agent-1 cfg account create --username x --tenant-id acme-corp"
		problems, err := accountCreationContractProblems(rootCmd, guide+"\n```bash\n"+line+"\n```\n", agentGuideTenantAgent)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], line)
	})
	t.Run("guide whose tenant agent has another name", func(t *testing.T) {
		renamed := strings.ReplaceAll(guide, "--authenticator agent-1", "--authenticator agent-9")
		problems, err := accountCreationContractProblems(rootCmd, renamed, agentGuideTenantAgent)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "runs as the tenant agent")
	})
}
