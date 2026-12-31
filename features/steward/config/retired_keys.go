// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
)

// A local file that still has a retired key (stewardtypes.RetiredKeys) loads as
// if the key were not there. The file is never written.

// DroppedRetiredKey is a retired key that was ignored in a loaded file. It has
// no value on purpose.
type DroppedRetiredKey struct {
	Key  string
	File string
}

var lastDropped struct {
	sync.Mutex
	keys []DroppedRetiredKey
}

// DroppedRetiredKeys returns the retired keys of the configuration file loaded
// last. It is empty when that file has none.
func DroppedRetiredKeys() []DroppedRetiredKey {
	lastDropped.Lock()
	defer lastDropped.Unlock()
	return slices.Clone(lastDropped.keys)
}

func recordDroppedKeys(path string, keys []string) {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	var dropped []DroppedRetiredKey
	for _, key := range keys {
		dropped = append(dropped, DroppedRetiredKey{Key: key, File: path})
	}
	lastDropped.Lock()
	defer lastDropped.Unlock()
	lastDropped.keys = dropped
}

// envReferencePattern matches every form that expandEnvWithDefaults replaces.
var envReferencePattern = regexp.MustCompile(`\$(\{[^}]*\}|[A-Za-z0-9_]+|[*#$@!?-])`)

func envToken(i int) string { return fmt.Sprintf("cfgmsenvref%dq", i) }

// blankRetiredReferences replaces each environment reference that only a retired
// value holds with a fixed word. Such a variable need not be set, and what it
// holds cannot change how the file parses. The references are parsed as plain
// tokens, because a raw ${NAME} is not valid inside a flow collection. Content
// that does not parse that way is returned unchanged.
func blankRetiredReferences(content string) string {
	refs := envReferencePattern.FindAllStringIndex(content, -1)
	n := 0
	tokenized := envReferencePattern.ReplaceAllStringFunc(content, func(string) string {
		n++
		return envToken(n - 1)
	})
	var doc yaml.Node
	if n == 0 || yaml.Unmarshal([]byte(tokenized), &doc) != nil {
		return content
	}
	before := nodeText(&doc)
	if len(removeRetiredKeys(&doc)) == 0 {
		return content
	}
	after := nodeText(&doc)

	var out strings.Builder
	end := 0
	for i, ref := range refs {
		// A reference in a comment is in neither text and stays.
		if token := envToken(i); strings.Contains(before, token) && !strings.Contains(after, token) {
			out.WriteString(content[end:ref[0]])
			out.WriteString("retired")
			end = ref[1]
		}
	}
	out.WriteString(content[end:])
	return out.String()
}

// nodeText joins the values, anchors and tags below n. Comments are left out.
func nodeText(n *yaml.Node) string {
	parts := []string{n.Value, n.Anchor, n.Tag}
	for _, child := range n.Content {
		parts = append(parts, nodeText(child))
	}
	return strings.Join(parts, "\n")
}

// dropRetiredKeys removes the retired keys from content and returns the keys it
// removed. Content without one, or that does not parse, is returned unchanged,
// so the strict decode reports on the text as written.
func dropRetiredKeys(content string) (string, []string, error) {
	var doc yaml.Node
	if yaml.Unmarshal([]byte(content), &doc) != nil {
		return content, nil, nil
	}
	dropped := removeRetiredKeys(&doc)
	if len(dropped) == 0 {
		return content, nil, nil
	}
	prepareForEncoding(&doc)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", nil, fmt.Errorf("failed to encode configuration without retired keys: %w", err)
	}
	return string(out), dropped, nil
}

// removeRetiredKeys removes the retired keys from doc and returns their paths.
func removeRetiredKeys(doc *yaml.Node) []string {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	var dropped []string
	for _, key := range stewardtypes.RetiredKeys() {
		found := false
		// A value restored for an alias can be a merge map that holds the key
		// again, so removal repeats until nothing is left.
		for removeAtPath(doc.Content[0], []string{key.Section, key.Name}) {
			found = true
			restoreAnchors(doc)
		}
		if found {
			dropped = append(dropped, key.String())
		}
	}
	return dropped
}

// removeAtPath removes the key at path below the mapping n, also where a merge
// supplies it.
func removeAtPath(n *yaml.Node, path []string) bool {
	if n.Kind == yaml.AliasNode {
		return len(path) == 1 && removeFromAlias(n, path[0])
	}
	if n.Kind != yaml.MappingNode {
		return false
	}
	removed := false
	kept := make([]*yaml.Node, 0, len(n.Content))
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		keep, changed := removeFromPair(key, value, path)
		if keep {
			kept = append(kept, key, value)
		}
		if changed {
			removed = true
		}
	}
	n.Content = kept
	return removed
}

// removeFromPair applies removeAtPath to one entry of a mapping. keep is false
// when the entry itself is the key at path.
func removeFromPair(key, value *yaml.Node, path []string) (keep, removed bool) {
	switch {
	case key.ShortTag() == "!!merge":
		return true, removeFromMerge(value, path)
	case scalarValue(key) != path[0]:
		return true, false
	case len(path) == 1:
		return false, true
	default:
		return true, removeAtPath(value, path[1:])
	}
}

// removeFromMerge applies removeAtPath to the source or sources of a merge.
func removeFromMerge(value *yaml.Node, path []string) bool {
	if value.Kind != yaml.SequenceNode {
		return removeAtPath(value, path)
	}
	removed := false
	for _, source := range value.Content {
		removed = removeAtPath(source, path) || removed
	}
	return removed
}

// removeFromAlias replaces an alias of a mapping that holds name with a copy
// without it. The anchored mapping is used elsewhere and stays as it is. Merges
// inside that mapping are not followed, so a mapping that merges itself cannot
// recurse.
func removeFromAlias(n *yaml.Node, name string) bool {
	target := n.Alias
	if target.Kind != yaml.MappingNode {
		return false
	}
	var kept []*yaml.Node
	for i := 0; i+1 < len(target.Content); i += 2 {
		if scalarValue(target.Content[i]) != name {
			kept = append(kept, target.Content[i], target.Content[i+1])
		}
	}
	if len(kept) == len(target.Content) {
		return false
	}
	replaced := *target
	replaced.Anchor, replaced.Content = "", kept
	*n = replaced
	return true
}

func scalarValue(n *yaml.Node) string {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// restoreAnchors gives the first alias of a removed anchor the anchored value
// and points the later aliases at it.
func restoreAnchors(doc *yaml.Node) {
	present := map[*yaml.Node]bool{}
	moved := map[*yaml.Node]*yaml.Node{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.AliasNode {
			if to := moved[n.Alias]; to != nil {
				n.Alias = to
			} else if target := n.Alias; !present[target] {
				*n = *target
				moved[target] = n
			}
		}
		present[n] = true
		for _, child := range n.Content {
			walk(child)
		}
	}
	walk(doc)
}

// prepareForEncoding makes every node below n encode to what it was parsed from.
// Comments are dropped, an empty null is spelled out (in a flow collection it
// would be written as an empty string), and block and multi-line strings are
// written double quoted, which is exact for any string.
func prepareForEncoding(n *yaml.Node) {
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	if n.Kind == yaml.ScalarNode {
		switch n.ShortTag() {
		case "!!null":
			if n.Value == "" {
				n.Value = "null"
			}
		case "!!str":
			if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 || strings.Contains(n.Value, "\n") {
				n.Style = n.Style&yaml.TaggedStyle | yaml.DoubleQuotedStyle
			}
		}
	}
	for _, child := range n.Content {
		prepareForEncoding(child)
	}
}
