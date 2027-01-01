// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
)

// retiredBase holds security settings and resource values whose type or text a
// careless re-encode would change. %KEY% marks the place of an extra line under
// steward.
const retiredBase = `# local steward settings
steward:
  id: s1
%KEY%  remote_terminal:
    enabled: false # keep off
  module_trust:
    mode: strict
  converge_interval: "15m"
  observe_sweep_n:
resources:
  - name: values
    module: file
    config:
      quoted_octal: "0600"
      plain_octal: 0600
      single: 'true'
      yes_string: yes
      bool: true
      number_string: "12"
      number: 12
      float: 1.50
      date: 2026-01-31
      empty_string: ""
      empty_null:
      tilde: ~
      literal: |
        line one
          indented

        line three
      indented_literal: |2
          starts with spaces
        then not
      strip: |-
        no newline
      keep: |+
        kept newlines

      folded: >
        folded
        text

        paragraph
      plain_multi: a value that
        runs over two lines
      long: "a very long value with  double  spaces that goes well past the eighty column mark of any emitter  and  on"
      long_plain: a very long plain value that goes well past the eighty column mark of an emitter and then some more
      escaped: "tab\there \" quote"
      flow: {a: , b: [1, "2", null], c: "x: y"}
      binary: !!binary aGVsbG8=
      tagged: !!str 7
      colon: "a: b"
      hash: "a # b"
      "<<": literal key
`

func retiredBlock(lines string) string {
	return strings.Replace(retiredBase, "%KEY%", lines, 1)
}

func loadText(t *testing.T, content string) (StewardConfig, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "steward.cfg")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	cfg, err := LoadConfiguration(path)
	after, readErr := os.ReadFile(path) // #nosec G304 -- test-owned file
	require.NoError(t, readErr)
	assert.Equal(t, content, string(after), "the file is never written")
	return cfg, path, err
}

// requireSameAsWithout loads both texts and requires equal settings and one
// recorded key for the first.
func requireSameAsWithout(t *testing.T, with, without string) {
	t.Helper()
	want, _, err := loadText(t, without)
	require.NoError(t, err)
	assert.Empty(t, DroppedRetiredKeys(), "a file without the key records nothing")

	got, path, err := loadText(t, with)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, []DroppedRetiredKey{{Key: stewardtypes.RetiredKeys()[0].String(), File: path}}, DroppedRetiredKeys())
}

func TestRetiredKey_LoadsAsIfAbsent(t *testing.T) {
	cases := map[string]string{
		"block":            "  dna_refresh_interval: 30m\n",
		"quoted key":       "  \"dna_refresh_interval\": 30m\n",
		"given twice":      "  dna_refresh_interval: 30m\n  dna_refresh_interval: 1h\n",
		"literal value":    "  dna_refresh_interval: |\n    30m\n    and more\n",
		"folded value":     "  dna_refresh_interval: >-\n    30m\n",
		"mapping value":    "  dna_refresh_interval:\n    every: 30m\n    other: [1, 2]\n",
		"sequence value":   "  dna_refresh_interval:\n  - 30m\n  - 1h\n",
		"multi-line plain": "  dna_refresh_interval: 30\n    minutes\n",
		"empty value":      "  dna_refresh_interval:\n",
		"not a duration":   "  dna_refresh_interval: soon\n",
		"inline merge":     "  <<: {dna_refresh_interval: 30m}\n",
		"merge list":       "  <<: [{dna_refresh_interval: 30m}, {dna_refresh_interval: 1h}]\n",
		"own anchor":       "  dna_refresh_interval: &m {dna_refresh_interval: 30m}\n  <<: *m\n",
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			requireSameAsWithout(t, retiredBlock(lines), retiredBlock(""))
		})
	}
}

func TestRetiredKey_FlowStyle(t *testing.T) {
	const flow = `{steward: {id: s1, %KEY%remote_terminal: {enabled: false}, module_trust: {mode: strict},
  observe_sweep_n: , converge_interval: 15m}, resources: []}
`
	without := strings.Replace(flow, "%KEY%", "", 1)
	for name, key := range map[string]string{
		"scalar":      "dna_refresh_interval: 30m, ",
		"collection":  "dna_refresh_interval: {a: [1,\n  2]}, ",
		"twice":       "dna_refresh_interval: 30m, dna_refresh_interval: 1h, ",
		"no value":    "dna_refresh_interval: , ",
		"merge":       "<<: {dna_refresh_interval: 30m}, ",
		"multi-lines": "dna_refresh_interval: \"30\n    m\", ",
	} {
		t.Run(name, func(t *testing.T) {
			requireSameAsWithout(t, strings.Replace(flow, "%KEY%", key, 1), without)
		})
	}
}

func TestRetiredKey_WindowsLineEndings(t *testing.T) {
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	requireSameAsWithout(t, crlf(retiredBlock("  dna_refresh_interval: 30m\n")), crlf(retiredBlock("")))
}

func TestRetiredKey_AliasOfTheRemovedValueKeepsIt(t *testing.T) {
	const resources = `resources:
  - name: r1
    module: file
    config:
      first: %FIRST%
      second: *iv
      third: *iv
`
	head := "steward:\n  id: s1\n"
	for name, tc := range map[string]struct{ key, first string }{
		"on the value":     {"  dna_refresh_interval: &iv 45m\n", "&iv 45m"},
		"inside the value": {"  dna_refresh_interval:\n    every: &iv [45m, \"0600\"]\n", `&iv [45m, "0600"]`},
	} {
		t.Run(name, func(t *testing.T) {
			with := head + tc.key + strings.Replace(resources, "%FIRST%", "*iv", 1)
			without := head + strings.Replace(resources, "%FIRST%", tc.first, 1)
			requireSameAsWithout(t, with, without)
		})
	}
}

func TestRetiredKey_AliasMergeThatHoldsTheKey(t *testing.T) {
	const resources = `resources:
  - name: r1
    module: file
    config: &shared {dna_refresh_interval: 30m, id: s1}
`
	cfg, _, err := loadText(t, resources+"steward:\n  <<: *shared\n")
	require.NoError(t, err)
	assert.Equal(t, "s1", cfg.Steward.ID)
	assert.Equal(t, "30m", cfg.Resources[0].Config["dna_refresh_interval"], "the anchored mapping elsewhere is unchanged")
}

// A mapping that holds the key can supply the settings through aliases and merges at
// any level. want is the same file without the key.
func TestRetiredKey_SharedMappings(t *testing.T) {
	const shared = "resources:\n  - name: r1\n    module: file\n    config:\n"
	for name, tc := range map[string]struct{ with, without string }{
		"whole section through a top-level merge": {
			shared + "      s: &s {steward: {dna_refresh_interval: 30m, id: s1}}\n<<: *s\n",
			shared + "      s: &s {steward: {dna_refresh_interval: 30m, id: s1}}\nsteward: {id: s1}\n",
		},
		"section is an alias of a mapping with a merge": {
			shared + "      m: &m {dna_refresh_interval: 30m, id: s1}\n      s: &s {<<: *m, converge_interval: 15m}\nsteward: *s\n",
			shared + "      m: &m {dna_refresh_interval: 30m, id: s1}\n      s: &s {<<: *m, converge_interval: 15m}\nsteward: {id: s1, converge_interval: 15m}\n",
		},
		"anchor name used again after the shared mapping": {
			shared + "      base: &m {dna_refresh_interval: 30m, remote_terminal: {enabled: &x true}}\n      off: &x false\n" +
				"steward:\n  id: s1\n  <<: *m\n  script_signing: {allow_public_ca: *x}\n",
			shared + "      base: &m {dna_refresh_interval: 30m, remote_terminal: {enabled: &x true}}\n      off: &x false\n" +
				"steward:\n  id: s1\n  remote_terminal: {enabled: true}\n  script_signing: {allow_public_ca: *x}\n",
		},
		"anchor name used again inside the value": {
			shared + "      off: &x false\nsteward:\n  id: s1\n  dna_refresh_interval: {a: &y true}\n  remote_terminal: {enabled: *x}\n",
			shared + "      off: &x false\nsteward:\n  id: s1\n  remote_terminal: {enabled: false}\n",
		},
	} {
		t.Run(name, func(t *testing.T) { requireSameAsWithout(t, tc.with, tc.without) })
	}
}

// The work must grow with the size of the file, not with the number of its aliases
// times the size of what they name.
func TestRetiredKey_ManyAliasesAndReferences(t *testing.T) {
	const aliases = 4000
	cfg, _, err := loadText(t, "resources:\n  - name: r1\n    module: file\n    config: &m {dna_refresh_interval: 30m, id: \""+
		strings.Repeat("s", 32000)+"\"}\nsteward:\n  <<: ["+strings.Repeat("*m, ", aliases)+"]\n")
	require.NoError(t, err)
	assert.Len(t, cfg.Steward.ID, 32000)
	assert.Len(t, DroppedRetiredKeys(), 1)

	t.Setenv("CFGMS_TEST_RETIRED_SET", "v")
	cfg, _, err = loadText(t, "steward:\n  id: s1\n  dna_refresh_interval: 30m\nresources:\n  - name: r1\n    module: file\n    config:\n      a: \""+
		strings.Repeat("$CFGMS_TEST_RETIRED_SET ", 20000)+"\"\n")
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("v ", 20000), cfg.Resources[0].Config["a"])
}

// A default can hold a quote or a bracket, so the file can parse another way once it
// is expanded. Then an unset variable could reach another setting unnoticed.
func TestRetiredKey_ReferenceThatLeavesTheValueIsRefused(t *testing.T) {
	const unset = "CFGMS_TEST_RETIRED_UNSET"
	require.NoError(t, os.Unsetenv(unset))
	content := "steward:\n  id: ${" + unset + ":-\"a}\n  dna_refresh_interval: \"\n  converge_interval: ${" + unset + "}\"\n"
	_, _, err := loadText(t, content)
	require.ErrorContains(t, err, "used outside that setting")
	assert.Empty(t, DroppedRetiredKeys())
}

func TestRetiredKey_UnsetVariableInTheValueDoesNoHarm(t *testing.T) {
	const unset = "CFGMS_TEST_RETIRED_UNSET"
	require.NoError(t, os.Unsetenv(unset))
	t.Setenv("CFGMS_TEST_RETIRED_STRUCTURE", "a: [b")

	without := retiredBlock("")
	for name, lines := range map[string]string{
		"plain":              "  dna_refresh_interval: ${" + unset + "}\n",
		"quoted":             "  dna_refresh_interval: \"${" + unset + "}m\"\n",
		"flow value":         "  dna_refresh_interval: [${" + unset + "}, ${" + unset + "}]\n",
		"unbraced":           "  dna_refresh_interval: [$" + unset + ", 1]\n",
		"structured":         "  dna_refresh_interval: ${CFGMS_TEST_RETIRED_STRUCTURE}\n",
		"with default":       "  dna_refresh_interval: ${" + unset + ":-30m}\n",
		"inline merge value": "  <<: {dna_refresh_interval: ${" + unset + "}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			requireSameAsWithout(t, retiredBlock(lines), without)
		})
	}
	t.Run("flow style steward", func(t *testing.T) {
		requireSameAsWithout(t,
			"steward: {id: s1, dna_refresh_interval: ${"+unset+"}}\n",
			"steward: {id: s1}\n")
	})
}

// A reference that is not closed runs to the next brace of the file. The settings
// between the two stay in force.
func TestRetiredKey_UnclosedReferenceKeepsTheSettingsAfterIt(t *testing.T) {
	const unset = "CFGMS_TEST_RETIRED_UNSET"
	require.NoError(t, os.Unsetenv(unset))

	const settings = "  module_trust:\n    mode: strict\n  remote_terminal:\n    enabled: false\n  # end }\n"
	requireSameAsWithout(t,
		"steward:\n  id: s1\n  dna_refresh_interval: ${"+unset+":-30m\n"+settings,
		"steward:\n  id: s1\n"+settings)

	requireSameAsWithout(t,
		"steward: {id: s1, dna_refresh_interval: ${"+unset+":-30m, observe_sweep_n: 3}}\n",
		"steward: {id: s1, observe_sweep_n: 3}\n")
}

// The decoder limits how far a small file can grow through its aliases.
func TestRetiredKey_AliasesThatMultiplyAreRefused(t *testing.T) {
	var file strings.Builder
	file.WriteString("steward:\n  dna_refresh_interval:\n    a0: &a0 {dna_refresh_interval: 1, id: x}\n")
	for level := 1; level <= 8; level++ {
		below := strings.Repeat(fmt.Sprintf("*a%d, ", level-1), 9)
		fmt.Fprintf(&file, "    a%d: &a%d {dna_refresh_interval: 1, <<: [%s]}\n", level, level, below)
	}
	file.WriteString("  <<: *a8\n")

	_, _, err := loadText(t, file.String())

	require.ErrorContains(t, err, "excessive aliasing")
}

func TestRetiredKey_UnsetVariableElsewhereIsRefused(t *testing.T) {
	const unset = "CFGMS_TEST_RETIRED_UNSET"
	require.NoError(t, os.Unsetenv(unset))
	ref := "${" + unset + "}"
	for name, content := range map[string]string{
		"another setting":     "steward:\n  id: " + ref + "\n  dna_refresh_interval: 30m\n",
		"both places":         "steward:\n  id: " + ref + "\n  dna_refresh_interval: " + ref + "\n",
		"comment":             "steward:\n  dna_refresh_interval: 30m # " + ref + "\n",
		"aliased":             "steward:\n  dna_refresh_interval: &v " + ref + "\n  id: *v\n",
		"file does not parse": "steward:\n  dna_refresh_interval: " + ref + "\n  id: [\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := loadText(t, content)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "missing required environment variables")
			assert.Empty(t, DroppedRetiredKeys())
		})
	}
}

func TestRetiredKey_FileThatDoesNotParse(t *testing.T) {
	_, _, err := loadText(t, "steward:\n  dna_refresh_interval: 30m\n  id: [\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse configuration")
}

func TestRetiredKey_SelfReferencesDoNotHang(t *testing.T) {
	for name, content := range map[string]string{
		"merge of itself":                    "steward: &s\n  <<: *s\n",
		"value holds itself":                 "steward:\n  dna_refresh_interval: &v [*v]\n",
		"restored into resource":             "steward:\n  dna_refresh_interval: &v [*v]\nresources:\n  - name: r1\n    module: file\n    config: {a: *v}\n",
		"removed value inside its own merge": "steward:\n  dna_refresh_interval: &v {t: &t {dna_refresh_interval: 1, k: *v}}\n  <<: *t\n",
		"merge inside removed":               "steward:\n  dna_refresh_interval: &m {<<: *m}\n  <<: *m\n",
	} {
		t.Run(name, func(t *testing.T) {
			assert.NotPanics(t, func() { _, _, _ = loadText(t, content) })
		})
	}
}
