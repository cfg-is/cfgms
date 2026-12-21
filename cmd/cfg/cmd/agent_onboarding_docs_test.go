// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// The guide's presence-tap contract (Issue #6600, reworked by epic #6576).
// agentGuideTenantAgent is the name the guide gives the tenant-scoped agent, as
// account and as local authenticator; the root agent account is root-agent-1.
const (
	agentGuideTenantAgent       = "agent-1"
	agentGuideTenant            = "acme-corp" // the tenant of agent-1, as the guide shows it
	agentGuideTapHeading        = "Account creation and module approval need a presence tap"
	cfgAccountCreateCommandPath = "cfg account create"
)

// agentGuideTapPhrases are the statements of the guide's presence-tap section that
// TestAgentOnboardingGuide_TenantAccountGivesItsOwnTap pins (matched on the
// lower-cased text of that section only): a tenant account with a passkey gives its own tap, the tap
// adds no permission, and the tenant stays the boundary.
var agentGuideTapPhrases = []string{
	agentGuideTapHeading,
	"gives that tap itself",
	"a tap adds no permission",
	"in its own tenant",
	"webauthn:assert-presence",
	"403 INSUFFICIENT_PERMISSIONS",
	"tenant crossing",
}

// agentGuideRetiredPhrases are statements of the retired root-only rule. The guide
// must not make them again (matched on the lower-cased guide).
var agentGuideRetiredPhrases = []string{
	"need a root-scope identity",
	"no tenant account can hold",
	"tenant-scoped account cannot give",
	"which no tenant-scoped account can",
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

// codeBlocks returns the lines of each fenced code block, one slice per block,
// with a trailing backslash continuation joined to the next line.
func codeBlocks(doc string) [][]string {
	var blocks [][]string
	inBlock := false
	var pending string
	for _, line := range strings.Split(doc, "\n") {
		if codeFenceRE.MatchString(line) {
			inBlock = !inBlock
			pending = ""
			if inBlock {
				blocks = append(blocks, nil)
			}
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
		blocks[len(blocks)-1] = append(blocks[len(blocks)-1], trimmed)
	}
	return blocks
}

// codeBlockLines returns the lines of every fenced code block as one list (see
// codeBlocks).
func codeBlockLines(doc string) []string {
	var out []string
	for _, block := range codeBlocks(doc) {
		out = append(out, block...)
	}
	return out
}

// shellCommand is one simple command of a code line: its words with the quotes
// removed, and the commands of every $(...) in those words. A $(...) also stays
// in its word as written; nothing is expanded.
type shellCommand struct {
	words         []string
	substitutions [][]shellCommand
}

// shellCommandList collects the commands of one level of a code line: the line
// itself, or the inside of one $(...).
type shellCommandList struct {
	done   []shellCommand
	cur    shellCommand
	word   strings.Builder
	inWord bool
	parens int // "(" still open inside a $(...)
}

func (l *shellCommandList) writeByte(c byte) {
	l.word.WriteByte(c)
	l.inWord = true
}

func (l *shellCommandList) endWord() {
	if l.inWord {
		l.cur.words = append(l.cur.words, l.word.String())
		l.word.Reset()
		l.inWord = false
	}
}

func (l *shellCommandList) endCommand() {
	l.endWord()
	if len(l.cur.words) > 0 {
		l.done = append(l.done, l.cur)
	}
	l.cur = shellCommand{}
}

// shellScanner reads one code line into commands; see shellCommands for the
// rules. It reads bytes: every character it gives a meaning to is ASCII.
type shellScanner struct {
	line string
	pos  int
}

// shellCommands splits a code line into the simple commands a shell would run
// from it. It is not a shell parser; it knows what the guide checks need:
//
//   - single and double quotes; an unterminated quote is an error;
//   - a # that starts a word outside quotes ends the line;
//   - |, ||, && and ; outside quotes separate commands (a single & does not, so
//     2>&1 stays one word);
//   - a $(...) outside single quotes holds commands of its own, with the same
//     rules; an unterminated $( is an error;
//   - a backtick outside single quotes is an error: the guide uses $(...).
//
// An error names the line.
func shellCommands(line string) ([]shellCommand, error) {
	s := shellScanner{line: line}
	commands, err := s.commands(false)
	if err != nil {
		return nil, fmt.Errorf("%w in %q", err, line)
	}
	return commands, nil
}

// commands reads commands up to the end of the line or, inside a $(...), up to
// the parenthesis that closes it.
func (s *shellScanner) commands(inSubstitution bool) ([]shellCommand, error) {
	var list shellCommandList
	for s.pos < len(s.line) {
		closed, err := s.step(&list, inSubstitution)
		if err != nil {
			return nil, err
		}
		if closed {
			list.endCommand()
			return list.done, nil
		}
	}
	if inSubstitution {
		return nil, errors.New("unterminated $(")
	}
	list.endCommand()
	return list.done, nil
}

// step reads what stands at s.pos into list. It reports true when that was the
// parenthesis that closes the $(...) the list is the inside of.
func (s *shellScanner) step(list *shellCommandList, inSubstitution bool) (bool, error) {
	c := s.line[s.pos]
	switch {
	case c == ' ' || c == '\t':
		list.endWord()
		s.pos++
	case c == '#' && !list.inWord:
		s.pos = len(s.line)
	case c == '\'' || c == '"':
		return false, s.quoted(list, c)
	case c == '`':
		return false, errBacktickSubstitution
	case s.atSubstitution():
		return false, s.substitution(list)
	case shellSeparatorLen(s.line[s.pos:]) > 0:
		list.endCommand()
		s.pos += shellSeparatorLen(s.line[s.pos:])
	case inSubstitution && (c == '(' || c == ')'):
		return s.parenthesis(list, c), nil
	default:
		list.writeByte(c)
		s.pos++
	}
	return false, nil
}

var errBacktickSubstitution = errors.New("backtick command substitution (write $(...))")

func (s *shellScanner) atSubstitution() bool {
	return strings.HasPrefix(s.line[s.pos:], "$(")
}

// shellSeparatorLen returns the length of the command separator rest starts
// with (||, &&, | or ;), or 0.
func shellSeparatorLen(rest string) int {
	switch {
	case strings.HasPrefix(rest, "||"), strings.HasPrefix(rest, "&&"):
		return 2
	case strings.HasPrefix(rest, "|"), strings.HasPrefix(rest, ";"):
		return 1
	}
	return 0
}

// quoted reads the quoted stretch that opens at s.pos into the current word.
// Double quotes keep $(...) and the backtick alive; single quotes keep nothing.
func (s *shellScanner) quoted(list *shellCommandList, quote byte) error {
	s.pos++
	list.inWord = true // "" is a word
	for s.pos < len(s.line) {
		c := s.line[s.pos]
		switch {
		case c == quote:
			s.pos++
			return nil
		case quote == '"' && c == '`':
			return errBacktickSubstitution
		case quote == '"' && s.atSubstitution():
			if err := s.substitution(list); err != nil {
				return err
			}
		default:
			list.writeByte(c)
			s.pos++
		}
	}
	return errors.New("unterminated quote")
}

// substitution reads the $(...) at s.pos: its commands go to the current
// command, and its text stays in the current word as written.
func (s *shellScanner) substitution(list *shellCommandList) error {
	start := s.pos
	s.pos += len("$(")
	inner, err := s.commands(true)
	if err != nil {
		return err
	}
	list.cur.substitutions = append(list.cur.substitutions, inner)
	list.word.WriteString(s.line[start:s.pos])
	list.inWord = true
	return nil
}

// parenthesis reads a ( or ) inside a $(...). A ) with no ( open before it
// closes the substitution: it reports true. Any other one stays in the word, so
// $((1 + 2)) and a nested ( ... ) do not end the substitution early.
func (s *shellScanner) parenthesis(list *shellCommandList, c byte) bool {
	s.pos++
	if c == ')' && list.parens == 0 {
		return true
	}
	if c == '(' {
		list.parens++
	} else {
		list.parens--
	}
	list.writeByte(c)
	return false
}

// cfgCall is one `cfg ...` invocation from a code line: the words after `cfg`
// and the VAR=value words that apply to it. Those are the words before `cfg` in
// the same command and, in front of them, the CFGMS_AUTHENTICATOR=<name> an
// earlier `export` of the code block set.
type cfgCall struct {
	env  []string
	args []string
}

// String renders the call as one line: its VAR=value words, `cfg`, its words.
func (c cfgCall) String() string {
	words := append(append([]string{}, c.env...), "cfg")
	return strings.Join(append(words, c.args...), " ")
}

// cfgCalls extracts every `cfg ...` invocation a shell would run from the lines
// of one code block, in the order it runs them (see shellCommands for how a
// line splits into commands, and cfgCallOf for what counts as a call). An
// `export CFGMS_AUTHENTICATOR=<name>` reaches the calls after it, so pass the
// lines of several blocks through cfgCallsInBlocks. It fails closed: a command
// that is not a cfg call, an export or an unset but names cfg or the
// authenticator variable among its words (see unfollowedCfgWord) is an error,
// not a line without calls. An error names the line.
func cfgCalls(lines []string) ([]cfgCall, error) {
	var out []cfgCall
	var exported []string
	for _, line := range lines {
		commands, err := shellCommands(line)
		if err != nil {
			return nil, err
		}
		calls, next, err := cfgCallsOf(commands, exported)
		if err != nil {
			return nil, fmt.Errorf("%w in %q", err, line)
		}
		out = append(out, calls...)
		exported = next
	}
	return out, nil
}

// cfgCallsInBlocks extracts the cfg calls of every code block (see cfgCalls).
// Each block starts with no exported authenticator.
func cfgCallsInBlocks(blocks [][]string) ([]cfgCall, error) {
	var out []cfgCall
	for _, block := range blocks {
		calls, err := cfgCalls(block)
		if err != nil {
			return nil, err
		}
		out = append(out, calls...)
	}
	return out, nil
}

// cfgCallsOf returns the cfg calls of commands in the order a shell runs them:
// the calls inside a command's $(...) come before the command itself. exported
// is the authenticator export in force before the first command (see
// authenticatorExportAfter); the second result is the one in force after the
// last. A $(...) runs in a subshell, so an export inside it ends with it.
// A command that is neither a cfg call nor an export or unset, yet has a word
// unfollowedCfgWord matches, is an error: the check cannot tell what a shell
// runs from it (`( cfg ... )`, `time cfg ...`, `true |& cfg ...`, `./cfg ...`,
// a plain CFGMS_AUTHENTICATOR=<name> line), so it does not guess.
func cfgCallsOf(commands []shellCommand, exported []string) ([]cfgCall, []string, error) {
	var out []cfgCall
	for _, command := range commands {
		for _, inner := range command.substitutions {
			calls, _, err := cfgCallsOf(inner, exported)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, calls...)
		}
		var err error
		if exported, err = authenticatorExportAfter(command.words, exported); err != nil {
			return nil, nil, err
		}
		call, ok, err := cfgCallOf(command.words, exported)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			out = append(out, call)
			continue
		}
		if err := unfollowedCfgWord(command.words); err != nil {
			return nil, nil, err
		}
	}
	return out, exported, nil
}

// unfollowedCfgWord returns an error when words, which are not a cfg call, run
// something other than export or unset and have a word that is `cfg`, ends in
// `/cfg`, is the authenticator variable or assigns it. Words are compared
// whole after quote removal, so `echo "run cfg login"` passes.
func unfollowedCfgWord(words []string) error {
	if command, _ := exportOrUnset(words); command != "" {
		return nil
	}
	for _, word := range words {
		if word == "cfg" || strings.HasSuffix(word, "/cfg") ||
			word == authenticatorEnvVar || strings.HasPrefix(word, authenticatorEnvVar+"=") {
			return fmt.Errorf("command %q names cfg or %s in a form the check does not follow",
				strings.Join(words, " "), authenticatorEnvVar)
		}
	}
	return nil
}

// authenticatorExportAfter returns the authenticator export in force after the
// command: nil, or the one word CFGMS_AUTHENTICATOR=<name>. An `export` with
// that word sets it, an `unset` of the variable clears it, and any other
// command (the export of another variable too) leaves it as it was. A form of
// the two that names the variable and that the check cannot follow is an
// error: with an option (`export -n`), or an export without a value.
func authenticatorExportAfter(words []string, exported []string) ([]string, error) {
	command, operands := exportOrUnset(words)
	option := ""
	for _, word := range operands {
		name, _, assigned := strings.Cut(word, "=")
		switch {
		case strings.HasPrefix(word, "-"):
			option = word
		case name != authenticatorEnvVar:
		case option != "":
			return nil, fmt.Errorf("option %q of %s with %s is not supported", option, command, authenticatorEnvVar)
		case assigned != (command == "export"):
			return nil, fmt.Errorf("%s of %q is not supported", command, word)
		case assigned:
			exported = []string{word}
		default:
			exported = nil
		}
	}
	return exported, nil
}

// exportOrUnset returns the command word and the words after it when words run
// `export` or `unset`, and "" when they run something else. VAR=value words
// before the command word are skipped: `A=1 export B=2` still exports B.
func exportOrUnset(words []string) (string, []string) {
	for len(words) > 0 && envAssignmentWord.MatchString(words[0]) {
		words = words[1:]
	}
	if len(words) > 0 && (words[0] == "export" || words[0] == "unset") {
		return words[0], words[1:]
	}
	return "", nil
}

// cfgCallOf returns the cfg call a command makes, if it makes one: before the
// command word it skips VAR=value words (kept as the call's env, after
// exported), `env` and `sudo`, in any order. An option of env or sudo can
// change what runs, so a word that starts with - after one of them is an error.
func cfgCallOf(words []string, exported []string) (cfgCall, bool, error) {
	env := append([]string{}, exported...)
	wrapper := ""
	for i, word := range words {
		switch {
		case envAssignmentWord.MatchString(word):
			env = append(env, word)
		case word == "env" || word == "sudo":
			wrapper = word
		case wrapper != "" && strings.HasPrefix(word, "-"):
			return cfgCall{}, false, fmt.Errorf("option %q of %s is not supported", word, wrapper)
		case word == "cfg":
			return cfgCall{env: env, args: append([]string{}, words[i+1:]...)}, true, nil
		default:
			return cfgCall{}, false, nil
		}
	}
	return cfgCall{}, false, nil
}

// cfgInvocations returns the words after `cfg` of every invocation in the code
// lines (see cfgCalls), without the VAR=value words that apply to it. Those
// words do not depend on the code block a line stands in, so the lines of
// several blocks may be passed as one list.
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
		"in any other tenant (`400 ENROLLMENT_REQUEST_WRONG_TENANT`)",
		"name-based ID",
	} {
		assert.True(t, strings.Contains(lower, strings.ToLower(phrase)), "the guide must state %q", phrase)
	}

	// The flag is set before `cfg authenticator enroll` runs.
	flagAt := strings.Index(doc, "cfg account software-authenticator")
	enrollAt := strings.Index(doc, "cfg authenticator enroll")
	require.GreaterOrEqual(t, flagAt, 0)
	require.GreaterOrEqual(t, enrollAt, 0)
	assert.Less(t, flagAt, enrollAt, "the account flag must be set before `cfg authenticator enroll` runs")

	// Enrollment is by the approved key: enroll takes the authenticator name and nothing
	// else, so no command line carries a link, a token or any other input.
	invocations, err := cfgInvocations(codeBlockLines(doc))
	require.NoError(t, err)
	requests := 0
	for _, inv := range invocations {
		if len(inv) >= 2 && inv[0] == "authenticator" && inv[1] == "enroll" {
			assert.Len(t, inv, 3, "enroll takes only the authenticator name: %v", inv)
		}
		// Every request names the tenant the controller will hold it to.
		if len(inv) >= 2 && inv[0] == "authenticator" && inv[1] == "request" {
			requests++
			joined := " " + strings.Join(inv, " ") + " "
			assert.True(t, strings.Contains(joined, " --tenant-id ") || strings.Contains(joined, " --root-scope "),
				"a request names its tenant: %v", inv)
		}
	}
	assert.NotZero(t, requests, "the guide makes an enrollment request")
}

// selectedAuthenticatorOf returns the authenticator a call selects, the way cfg
// resolves it (selectedAuthenticator): the --authenticator flag, else the
// CFGMS_AUTHENTICATOR=<name> of the call's env (a word before `cfg`, else an
// earlier `export` of the code block; see cfgCall), else "".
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

// accountCreateCallsAs returns every call that runs `cfg account create` as the
// authenticator name: with `--authenticator <name>` or `--authenticator=<name>`,
// before or after the command words, or with CFGMS_AUTHENTICATOR=<name> in its
// env (see selectedAuthenticatorOf). The command is resolved through root, so the
// value of another flag cannot hide the command words. A call that does not
// resolve is an error.
func accountCreateCallsAs(root *cobra.Command, calls []cfgCall, name string) ([]cfgCall, error) {
	var found []cfgCall
	for _, call := range calls {
		cmd, flags, err := resolveCfgInvocation(root, call.args)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", call, err)
		}
		if cmd.CommandPath() == cfgAccountCreateCommandPath && selectedAuthenticatorOf(call, flags) == name {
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

// tapSectionOf returns the text of the section headed agentGuideTapHeading: from its
// heading line to the next heading of the same or a higher level (fewer or equal #),
// ignoring lines inside fenced code blocks. ok is false when the heading is absent.
func tapSectionOf(doc string) (section string, ok bool) {
	heading := regexp.MustCompile(`^(#{2,6})[ \t]+` + regexp.QuoteMeta(agentGuideTapHeading) + `[ \t]*$`)
	anyHeading := regexp.MustCompile(`^(#{1,6})[ \t]+\S`)
	var out []string
	level, inFence := 0, false
	for _, line := range strings.Split(doc, "\n") {
		if codeFenceRE.MatchString(line) {
			inFence = !inFence
		}
		if level == 0 {
			if m := heading.FindStringSubmatch(line); m != nil && !inFence {
				level, ok = len(m[1]), true
				out = append(out, line)
			}
			continue
		}
		if m := anyHeading.FindStringSubmatch(line); m != nil && !inFence && len(m[1]) <= level {
			break
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"), ok
}

// accountCreateCallsInTenant returns the calls accountCreateCallsAs finds that also
// target tenant with --tenant-id (the flag value, `--tenant-id=<t>` or `--tenant-id <t>`).
func accountCreateCallsInTenant(root *cobra.Command, calls []cfgCall, name, tenant string) ([]cfgCall, error) {
	as, err := accountCreateCallsAs(root, calls, name)
	if err != nil {
		return nil, err
	}
	var found []cfgCall
	for _, call := range as {
		_, flags, err := resolveCfgInvocation(root, call.args)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", call, err)
		}
		if flags["tenant-id"] == tenant {
			found = append(found, call)
		}
	}
	return found, nil
}

// tapContractProblems checks the text of the guide against the presence-tap
// contract (features/controller/api: a principal of a passkey account holds
// webauthn:assert-presence, tenant-scoped accounts included, and a tap adds no
// permission). It returns one line for each way doc breaks it: the presence-tap
// section or one of its statements is gone, the guide states the retired
// root-only rule, or its tenant agent no longer shows `cfg account create`.
func tapContractProblems(root *cobra.Command, doc, tenantAgent, tenant string) ([]string, error) {
	var problems []string

	section, found := tapSectionOf(doc)
	if !found {
		problems = append(problems, fmt.Sprintf("the guide has no section headed %q", agentGuideTapHeading))
	}
	lowerSection := strings.ToLower(section)
	for _, phrase := range agentGuideTapPhrases {
		if !strings.Contains(lowerSection, strings.ToLower(phrase)) {
			problems = append(problems, fmt.Sprintf("the presence-tap section must state %q", phrase))
		}
	}
	lower := strings.ToLower(doc)
	for _, phrase := range agentGuideRetiredPhrases {
		if strings.Contains(lower, strings.ToLower(phrase)) {
			problems = append(problems, fmt.Sprintf("the guide must not state the retired root-only rule %q", phrase))
		}
	}

	calls, err := cfgCallsInBlocks(codeBlocks(doc))
	if err != nil {
		return nil, err
	}
	// The check below looks for tenantAgent by name, so the guide must still run
	// its tenant agent under that name; otherwise a renamed agent passes unseen.
	if !runsAsAuthenticator(root, calls, tenantAgent) {
		return append(problems, fmt.Sprintf("no cfg command in the guide runs as the tenant agent %q", tenantAgent)), nil
	}
	creating, err := accountCreateCallsInTenant(root, calls, tenantAgent, tenant)
	if err != nil {
		return nil, err
	}
	if len(creating) == 0 {
		problems = append(problems, fmt.Sprintf("the guide must show the tenant agent %q running `cfg account create --tenant-id %s`", tenantAgent, tenant))
	}
	return problems, nil
}

// TestAgentOnboardingGuide_TenantAccountGivesItsOwnTap pins the guide's
// presence-tap contract: a tenant account with a passkey gives the tap for the
// actions its permissions allow in its own tenant, a tap adds no permission, and
// the guide shows the tenant agent creating an account in its tenant.
func TestAgentOnboardingGuide_TenantAccountGivesItsOwnTap(t *testing.T) {
	problems, err := tapContractProblems(rootCmd, readAgentOnboardingGuide(t), agentGuideTenantAgent, agentGuideTenant)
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
		doc := "text\n```bash\n# comment\nprintf '%s' \"$REQUEST\" | cfg account create --username agent-1 --enrollment-request-file -\nCFGMS_AUTHENTICATOR=a cfg token list # tail\ncfg tenant break-glass client-1 \\\n  --reason account_recovery\n```\ncfg not-in-a-block\n"
		got, err := cfgInvocations(codeBlockLines(doc))
		require.NoError(t, err)
		assert.Equal(t, [][]string{
			{"account", "create", "--username", "agent-1", "--enrollment-request-file", "-"},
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

	// Authenticator selection for `cfg account create`: which calls run as agent-1.
	found := func(t *testing.T, line string) []string {
		t.Helper()
		calls, err := cfgCalls([]string{line})
		require.NoError(t, err)
		require.Len(t, calls, 1, "the line must hold one cfg call")
		offending, err := accountCreateCallsAs(rootCmd, calls, agentGuideTenantAgent)
		require.NoError(t, err)
		var out []string
		for _, call := range offending {
			out = append(out, call.String())
		}
		return out
	}
	for name, line := range map[string]string{
		"agent-1 account create, flag before the command":                "cfg --authenticator agent-1 account create --username x --tenant-id acme-corp",
		"agent-1 account create, flag=value after it":                    "cfg account create --authenticator=agent-1 --username x",
		"agent-1 account create, flag=value before it":                   "cfg --authenticator=agent-1 account create --username x",
		"agent-1 account create, flag after the command":                 "cfg account create --username x --authenticator agent-1",
		"agent-1 account create, a flag value between the command words": "cfg account --url https://controller.example.com create --authenticator agent-1 --username x",
		"agent-1 account create, environment variable":                   "CFGMS_AUTHENTICATOR=agent-1 cfg account create --username x --tenant-id acme-corp",
		"agent-1 account create, flag wins over the env":                 "CFGMS_AUTHENTICATOR=root-agent-1 cfg --authenticator agent-1 account create --username x",
		"agent-1 account create, last flag wins":                         "cfg --authenticator root-agent-1 account create --username x --authenticator agent-1",
		"agent-1 account create, quoted authenticator name":              `cfg --authenticator "agent-1" account create --username x`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{strings.ReplaceAll(line, `"`, "")}, found(t, line), "the check must report the line")
		})
	}
	for name, line := range map[string]string{
		"root agent account create":                            "cfg --authenticator root-agent-1 account create --username x --tenant-id acme-corp",
		"root agent account create by environment":             "CFGMS_AUTHENTICATOR=root-agent-1 cfg account create --username x --tenant-id acme-corp",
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
		_, err = accountCreateCallsAs(rootCmd, calls, agentGuideTenantAgent)
		assert.Error(t, err)
	})

	// The contract check on the real guide, changed in the ways the test exists to
	// catch. TestAgentOnboardingGuide_TenantAccountGivesItsOwnTap is the check on
	// the guide as it is.
	guide := readAgentOnboardingGuide(t)
	t.Run("guide without the presence-tap section", func(t *testing.T) {
		cut := cutSection(t, guide, "#### "+agentGuideTapHeading, "## ")
		require.NotEqual(t, guide, cut)
		problems, err := tapContractProblems(rootCmd, cut, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		joined := strings.Join(problems, "\n")
		assert.Contains(t, joined, "no section headed")
		assert.Contains(t, joined, "a tap adds no permission")
	})
	for _, phrase := range agentGuideRetiredPhrases {
		t.Run("guide that states the retired rule "+strconv.Quote(phrase), func(t *testing.T) {
			problems, err := tapContractProblems(rootCmd, guide+"\nThe guide says: "+phrase+".\n", agentGuideTenantAgent, agentGuideTenant)
			require.NoError(t, err)
			require.Len(t, problems, 1)
			assert.Contains(t, problems[0], "retired root-only rule")
			assert.Contains(t, problems[0], phrase)
		})
	}
	t.Run("guide whose tap section lacks the presence-permission statement", func(t *testing.T) {
		section, ok := tapSectionOf(guide)
		require.True(t, ok)
		require.Contains(t, section, "`webauthn:assert-presence`")
		changed := strings.Replace(guide, section, strings.ReplaceAll(section, "webauthn:assert-presence", "the presence permission"), 1)
		require.NotEqual(t, guide, changed)
		problems, err := tapContractProblems(rootCmd, changed, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "webauthn:assert-presence")
	})
	t.Run("a tap statement outside the tap section does not satisfy it", func(t *testing.T) {
		section, ok := tapSectionOf(guide)
		require.True(t, ok)
		moved := strings.Replace(guide, section, strings.ReplaceAll(section, "tenant crossing", "a crossing"), 1)
		require.NotEqual(t, guide, moved)
		require.Contains(t, strings.ToLower(moved), "tenant crossing", "the phrase is still elsewhere in the guide")
		problems, err := tapContractProblems(rootCmd, moved, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "tenant crossing")
	})
	t.Run("the tap section ends at the next heading of its level or higher", func(t *testing.T) {
		section, ok := tapSectionOf("## A\n\n#### " + agentGuideTapHeading + "\n\nbody\n```bash\n# not a heading\n```\n##### deeper\nmore\n### Next\nafter\n")
		require.True(t, ok)
		assert.Contains(t, section, "more")
		assert.Contains(t, section, "# not a heading")
		assert.NotContains(t, section, "after")
	})
	t.Run("guide whose tenant agent no longer creates an account", func(t *testing.T) {
		changed := strings.ReplaceAll(guide, "cfg --authenticator agent-1 account create", "cfg --authenticator root-agent-1 account create")
		require.NotEqual(t, guide, changed)
		problems, err := tapContractProblems(rootCmd, changed, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "running `cfg account create --tenant-id acme-corp`")
	})
	t.Run("guide whose tenant agent creates in another tenant", func(t *testing.T) {
		changed := strings.ReplaceAll(guide, "cfg --authenticator agent-1 account create --username ops-user-1 --tenant-id acme-corp",
			"cfg --authenticator agent-1 account create --username ops-user-1 --tenant-id other-tenant")
		require.NotEqual(t, guide, changed)
		problems, err := tapContractProblems(rootCmd, changed, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "--tenant-id "+agentGuideTenant)
	})
	t.Run("account create in its own tenant is found, in another tenant is not", func(t *testing.T) {
		for line, want := range map[string]int{
			"cfg --authenticator agent-1 account create --username x --tenant-id acme-corp":    1,
			"cfg --authenticator agent-1 account create --username x --tenant-id=acme-corp":    1,
			"cfg --authenticator agent-1 account create --username x --tenant-id other-tenant": 0,
			"cfg --authenticator agent-1 account create --username x":                          0,
		} {
			calls, err := cfgCalls([]string{line})
			require.NoError(t, err)
			got, err := accountCreateCallsInTenant(rootCmd, calls, agentGuideTenantAgent, agentGuideTenant)
			require.NoError(t, err)
			assert.Len(t, got, want, line)
		}
	})
	t.Run("guide whose tenant agent has another name", func(t *testing.T) {
		renamed := strings.ReplaceAll(guide, "--authenticator agent-1", "--authenticator agent-9")
		problems, err := tapContractProblems(rootCmd, renamed, agentGuideTenantAgent, agentGuideTenant)
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "runs as the tenant agent")
	})

	// Issue #6674: every cfg call a shell runs from a code line is extracted.
	callsOf := func(t *testing.T, block ...string) []string {
		t.Helper()
		calls, err := cfgCalls(block)
		require.NoError(t, err)
		out := []string{}
		for _, call := range calls {
			out = append(out, call.String())
		}
		return out
	}
	reportedOf := func(t *testing.T, block ...string) []string {
		t.Helper()
		calls, err := cfgCalls(block)
		require.NoError(t, err)
		offending, err := accountCreateCallsAs(rootCmd, calls, agentGuideTenantAgent)
		require.NoError(t, err)
		out := []string{}
		for _, call := range offending {
			out = append(out, call.String())
		}
		return out
	}
	const tenantAgentCreate = "cfg --authenticator agent-1 account create --username x"
	for _, sep := range []string{"&&", "||", ";", "|"} {
		t.Run("a call after "+sep, func(t *testing.T) {
			line := "cfg login --authenticator agent-1 " + sep + " " + tenantAgentCreate
			assert.Equal(t, []string{"cfg login --authenticator agent-1", tenantAgentCreate}, callsOf(t, line))
			assert.Equal(t, []string{tenantAgentCreate}, reportedOf(t, line), "the check must report the second call")
		})
	}
	t.Run("a call behind env or sudo", func(t *testing.T) {
		for line, want := range map[string]string{
			"env CFGMS_AUTHENTICATOR=agent-1 cfg account create --username x": "CFGMS_AUTHENTICATOR=agent-1 cfg account create --username x",
			"sudo " + tenantAgentCreate:                                       tenantAgentCreate,
		} {
			assert.Equal(t, []string{want}, callsOf(t, line))
			assert.Equal(t, []string{want}, reportedOf(t, line), "the check must report the call")
		}
		// An option of env or sudo can change what runs: an error, not a guess.
		for _, line := range []string{"sudo -u x cfg token list", "env -i cfg token list"} {
			_, err := cfgCalls([]string{line})
			require.Error(t, err, line)
			assert.Contains(t, err.Error(), strconv.Quote(line), "the error must name the line")
		}
	})
	t.Run("a call inside a command substitution", func(t *testing.T) {
		line := `echo "$(` + tenantAgentCreate + `)"`
		assert.Equal(t, []string{tenantAgentCreate}, callsOf(t, line))
		assert.Equal(t, []string{tenantAgentCreate}, reportedOf(t, line), "the check must report the inner call")
		assert.Empty(t, callsOf(t, `echo '$(cfg token list)'`), "single quotes keep $( literal")
		for _, line := range []string{
			"echo `cfg token list`",
			"echo \"`cfg token list`\"",
			"echo $(cfg token list",
			`echo "$(cfg token list"`,
			"echo $(cfg token list # the comment takes the parenthesis)",
		} {
			_, err := cfgCalls([]string{line})
			require.Error(t, err, line)
			assert.Contains(t, err.Error(), strconv.Quote(line), "the error must name the line")
		}
	})
	t.Run("an exported authenticator selects the later calls of its code block", func(t *testing.T) {
		export := "export CFGMS_AUTHENTICATOR=agent-1"
		line := "cfg account create --username x --tenant-id acme-corp"
		calls, err := cfgCallsInBlocks(codeBlocks("```bash\n" + export + "\n" + line + "\n```\n"))
		require.NoError(t, err)
		found, err := accountCreateCallsAs(rootCmd, calls, agentGuideTenantAgent)
		require.NoError(t, err)
		require.Len(t, found, 1)
		assert.Contains(t, found[0].String(), line)

		// The export ends with its code block.
		calls, err = cfgCallsInBlocks(codeBlocks("```bash\n" + export + "\n```\n\ntext\n\n```bash\n" + line + "\n```\n"))
		require.NoError(t, err)
		found, err = accountCreateCallsAs(rootCmd, calls, agentGuideTenantAgent)
		require.NoError(t, err)
		assert.Empty(t, found)
	})
	t.Run("a quoted | does not split the line", func(t *testing.T) {
		calls, err := cfgCalls([]string{`cfg tenant break-glass acme-corp --reason account_recovery --justification "a|b"`})
		require.NoError(t, err)
		require.Len(t, calls, 1)
		assert.Equal(t, []string{"tenant", "break-glass", "acme-corp", "--reason", "account_recovery", "--justification", "a|b"}, calls[0].args)
		assert.NoError(t, checkCfgInvocation(rootCmd, calls[0].args))
	})
	t.Run("a comment ends the line before any split", func(t *testing.T) {
		got, err := cfgInvocations([]string{"cfg token list # a; cfg no-such-verb"})
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"token", "list"}}, got)
	})

	// The same rules on more shapes: what one code line yields, in the order a
	// shell runs it.
	for line, want := range map[string][]string{
		"cfg login --authenticator agent-1&&cfg token list;cfg authenticator list":              {"cfg login --authenticator agent-1", "cfg token list", "cfg authenticator list"},
		"cfg token list 2>&1 | cfg authenticator list":                                          {"cfg token list 2>&1", "cfg authenticator list"},
		"sudo env A=1 B=2 cfg token list":                                                       {"A=1 B=2 cfg token list"},
		"A=1 sudo cfg token list":                                                               {"A=1 cfg token list"},
		`TOKEN="$(cfg token list)" cfg authenticator list`:                                      {"cfg token list", "TOKEN=$(cfg token list) cfg authenticator list"},
		`echo "a $(cfg token list | grep "$(cfg authenticator list)") b"`:                       {"cfg token list", "cfg authenticator list"},
		"echo $((1 + 2)) $(echo $((3 * 4)); cfg token list) && cfg authenticator list":          {"cfg token list", "cfg authenticator list"},
		"echo 'a `b` $(cfg token list) | cfg token list' \"it's # no comment\"; cfg token list": {"cfg token list"},
		`cfg token list "#no-comment" '' a#b`:                                                   {"cfg token list #no-comment  a#b"},
		"env | grep CFGMS; sudo true; export FOO=bar":                                           {},
		"cfg":                {"cfg"},
		"# cfg no-such-verb": {},
	} {
		t.Run("extraction of "+line, func(t *testing.T) {
			assert.Equal(t, want, callsOf(t, line))
		})
	}
	// What a code block yields (calls) and what the check reports of it (reported)
	// when the block exports the authenticator.
	const (
		create       = "cfg account create --username x"
		tenantExport = "export CFGMS_AUTHENTICATOR=agent-1"
		asTenant     = "CFGMS_AUTHENTICATOR=agent-1 " + create
		asRoot       = "CFGMS_AUTHENTICATOR=root-agent-1 " + create
	)
	for name, tc := range map[string]struct {
		block    []string
		calls    []string
		reported []string
	}{
		"export and call on one line": {
			block: []string{tenantExport + " && " + create},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
		"export among other variables, quoted": {
			block: []string{`export A=1 CFGMS_AUTHENTICATOR="agent-1" B=2`, create},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
		"export behind a variable word": {
			block: []string{"A=1 " + tenantExport, create},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
		"the last export wins": {
			block: []string{"export CFGMS_AUTHENTICATOR=root-agent-1", tenantExport, create},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
		"unset clears the export": {
			block: []string{tenantExport, create, "unset OTHER CFGMS_AUTHENTICATOR", create},
			calls: []string{asTenant, create}, reported: []string{asTenant},
		},
		"the call's own variable wins over the export": {
			block: []string{tenantExport, asRoot},
			calls: []string{"CFGMS_AUTHENTICATOR=agent-1 " + asRoot}, reported: []string{},
		},
		"the flag wins over the export": {
			block: []string{tenantExport, "cfg --authenticator root-agent-1 account create --username x"},
			calls: []string{"CFGMS_AUTHENTICATOR=agent-1 cfg --authenticator root-agent-1 account create --username x"}, reported: []string{},
		},
		"a root agent export is allowed": {
			block: []string{"export CFGMS_AUTHENTICATOR=root-agent-1", create},
			calls: []string{asRoot}, reported: []string{},
		},
		"another exported or unset variable is ignored": {
			block: []string{tenantExport, "export -n OTHER_AUTHENTICATOR=root-agent-1 && unset -v OTHER", create},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
		"an export inside a command substitution ends with it": {
			block: []string{`echo "$(` + tenantExport + `; ` + create + `)"`, create},
			calls: []string{asTenant, create}, reported: []string{asTenant},
		},
		"an export reaches a later command substitution": {
			block: []string{tenantExport, `ID="$(` + create + `)"`},
			calls: []string{asTenant}, reported: []string{asTenant},
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.calls, callsOf(t, tc.block...))
			assert.Equal(t, tc.reported, reportedOf(t, tc.block...))
		})
	}
	// Issue #6752: a command that names cfg or the authenticator variable in a
	// shape the extraction does not classify is an error, not a line without calls.
	t.Run("a command naming cfg or the authenticator in an unfollowed shape is an error", func(t *testing.T) {
		for _, line := range []string{
			"( cfg token list )",
			"time cfg token list",
			"true |& cfg token list",
			"./cfg token list",
			"echo cfg token list",
			`echo "$(time cfg token list)"`,
			"CFGMS_AUTHENTICATOR=agent-1",
		} {
			_, err := cfgCalls([]string{line})
			require.Error(t, err, line)
			assert.Contains(t, err.Error(), strconv.Quote(line), "the error must name the line")
			assert.Contains(t, err.Error(), "in a form the check does not follow", line)
		}
	})
	t.Run("cfg inside a quoted word is not a cfg word", func(t *testing.T) {
		calls, err := cfgCalls([]string{"echo \"run cfg login\""})
		require.NoError(t, err)
		assert.Empty(t, calls)
	})
	t.Run("an export or unset the check cannot follow is an error", func(t *testing.T) {
		for _, line := range []string{
			"export -n CFGMS_AUTHENTICATOR=agent-1",
			"export CFGMS_AUTHENTICATOR",
			"unset -f CFGMS_AUTHENTICATOR",
			"unset CFGMS_AUTHENTICATOR=agent-1",
		} {
			_, err := cfgCalls([]string{line})
			require.Error(t, err, line)
			assert.Contains(t, err.Error(), strconv.Quote(line), "the error must name the line")
		}
	})
	t.Run("an unterminated quote inside a command substitution", func(t *testing.T) {
		line := `echo "$(cfg account create --username 'alice)"`
		_, err := cfgCalls([]string{line})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unterminated quote in "+strconv.Quote(line))
	})
	t.Run("code blocks keep their lines apart", func(t *testing.T) {
		doc := "```bash\ncfg a \\\n  b\n```\ntext\n```\n```\n~~~\n```sh\ncfg c\n\ncfg d\n"
		assert.Equal(t, [][]string{{"cfg a b"}, nil, {"cfg c", "", "cfg d", ""}}, codeBlocks(doc))
		assert.Equal(t, []string{"cfg a b", "cfg c", "", "cfg d", ""}, codeBlockLines(doc))
	})
}
