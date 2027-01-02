// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package modules

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// configTexts are texts that YAML can change, and some that it cannot.
var configTexts = []string{
	"\n  first\nsecond", "\n", "\n\n", "\ttab\nsecond", "\u2028x\n", "<<",
	"", " ", "one\ntwo\n", "one\r\ntwo", "trailing \n", "1024", "1e3", "true", "~", "2026-01-02", "2026-01-02T03:04:05Z",
	"a: b # c", "{x}, [y]", `"quoted" 'text' \n`, "\ufeffx\ny", "é😀\n",
}

// requireConfigTextKept writes and reads a configuration that holds text as a
// value, as a key and as a list item.
func requireConfigTextKept(t *testing.T, text string) {
	t.Helper()
	config := map[string]interface{}{
		"text":  text,
		"block": map[string]interface{}{text: map[string]interface{}{"inner": text}},
		"list":  []interface{}{text, 1, 2.5, true, nil},
		"time":  time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC),
	}
	requireConfigKept(t, config)
	config["<<"] = map[string]interface{}{"<<": text}
	requireConfigKept(t, config)
}

func requireConfigKept(t *testing.T, config map[string]interface{}) {
	t.Helper()
	data, err := MarshalConfigYAML(config)
	require.NoError(t, err)
	var read map[string]interface{}
	require.NoError(t, yaml.Unmarshal(data, &read), "%s", data)
	require.Equal(t, config, read, "%s", data)
}

func TestMarshalConfigYAML_KeepsEveryText(t *testing.T) {
	for _, text := range configTexts {
		requireConfigTextKept(t, text)
	}
}

func FuzzMarshalConfigYAML_KeepsEveryText(f *testing.F) {
	for _, text := range configTexts {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if text != "<<" && !startsWithSpace(text) {
			requireYAMLOfMarshal(t, map[string]interface{}{text: text, "list": []interface{}{text}})
		}
		// A delivered configuration holds only valid UTF-8.
		requireConfigTextKept(t, strings.ToValidUTF8(text, ""))
	})
}

// A state that a module reads from its host can hold any bytes.
func TestMarshalConfigYAML_KeepsTextThatIsNotUTF8(t *testing.T) {
	for _, text := range []string{"\xff\n\ttab", strings.Repeat("\xff\n\ttab", 50)} {
		config := map[string]interface{}{"content": text, "list": []interface{}{text}}
		requireConfigKept(t, config)
		requireYAMLOfMarshal(t, config)
	}
}

// requireYAMLOfMarshal checks that config is written as yaml.Marshal writes it.
func requireYAMLOfMarshal(t *testing.T, config interface{}) {
	t.Helper()
	want, err := yaml.Marshal(config)
	require.NoError(t, err)
	got, err := MarshalConfigYAML(config)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got))
}

func TestMarshalConfigYAML_WritesOtherConfigsAsYAMLMarshal(t *testing.T) {
	requireYAMLOfMarshal(t, map[string]interface{}{
		"state": "present", "mode": "0644", "size": 1e20, "count": 1000000, "on": true, "off": "off", "nothing": nil,
		"at":    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		"empty": map[string]interface{}{}, "none": []interface{}{},
		"path": `C:\ProgramData\app`, "url": "https://example.com/a?b=c", "listen": "host:443", "csv": "a,b [c] {d}",
		"script": "Write-Host \"a\"\n\tindented 'b'\n\nend\n", "crlf": "one\r\ntwo\r\n",
		"list": []interface{}{"a: b", "one\ntwo", map[string]interface{}{"id": 1, "text": "one\ntwo\n"}},
	})
}

// A module process accepts a message of 4 MB, so a file content must not grow.
func TestMarshalConfigYAML_DoesNotEscapeALargeContent(t *testing.T) {
	requireYAMLOfMarshal(t, map[string]interface{}{"content": strings.Repeat("{\"path\": \"C:\\\\x\"},\n", 20000)})
}

func TestMarshalConfigYAML_StructAndEmptyConfig(t *testing.T) {
	type item struct {
		Name   string                 `yaml:"name"`
		Note   string                 `yaml:"note,omitempty"`
		Config map[string]interface{} `yaml:"config"`
	}
	type document struct {
		Items []item `yaml:"items"`
	}
	want := document{Items: []item{{Name: "a", Config: map[string]interface{}{"content": "\n  x\ny"}}}}
	data, err := MarshalConfigYAML(&want)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "note")
	var got document
	require.NoError(t, yaml.Unmarshal(data, &got))
	assert.Equal(t, want, got)

	data, err = MarshalConfigYAML(map[string]interface{}{})
	require.NoError(t, err)
	assert.Equal(t, "{}\n", string(data))
}
