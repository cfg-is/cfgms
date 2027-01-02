// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package modules

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// MarshalConfigYAML writes a configuration or a configuration state as YAML that
// yaml.Unmarshal reads back with the same texts and keys.
//
// yaml.Marshal does not give that for two kinds of text. It writes a UTF-8 text of
// more than one line that starts with white space as a block that can lose a line
// break or cannot be read again, and it writes the key "<<" so that it is read as a
// merge. This function writes both in double quotes, and everything else as
// yaml.Marshal does. That holds for values without a yaml.Node and without a
// "flow" field tag, whose own style this function does not keep.
func MarshalConfigYAML(config interface{}) ([]byte, error) {
	// A flow collection keeps every text except the key "<<", because yaml.v3
	// writes no block text in it. It is not the result: its quotes make a large
	// file content much longer.
	flow, err := yaml.Marshal(struct {
		Value interface{} `yaml:"value,flow"`
	}{config})
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(flow, &doc); err != nil {
		return nil, fmt.Errorf("read back the configuration: %w", err)
	}
	value := doc.Content[0].Content[1]
	useBlockStyle(value)
	return yaml.Marshal(value)
}

// useBlockStyle gives node and everything below it the style that yaml.Marshal
// uses outside a flow collection, except for the texts that must be in quotes.
func useBlockStyle(node *yaml.Node) {
	node.Style &^= yaml.FlowStyle
	if node.Kind == yaml.ScalarNode {
		switch {
		case node.Value == "<<":
			node.Tag, node.Style = "!!str", yaml.DoubleQuotedStyle
		case node.Style == yaml.SingleQuotedStyle:
			// A plain value, for example a path or a time, that only a flow
			// collection needs in quotes.
			node.Tag, node.Style = "", 0
		case node.Style&yaml.DoubleQuotedStyle != 0 && strings.Contains(node.Value, "\n") && !startsWithSpace(node.Value):
			// Only the quotes go: bytes that are not UTF-8 also carry a tag.
			node.Style &^= yaml.DoubleQuotedStyle
		}
	}
	for _, child := range node.Content {
		useBlockStyle(child)
	}
}

func startsWithSpace(text string) bool {
	first, _ := utf8.DecodeRuneInString(text)
	return unicode.IsSpace(first)
}
