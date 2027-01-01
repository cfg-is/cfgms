// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
// last. It is empty when that file has none or did not load.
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

// localConfig decodes a local configuration file. It leaves the retired keys out
// of the parsed document before the strict decode, so every other unknown key is
// still refused. The document is never written out as text again: an alias keeps
// the node that it had in the file.
type localConfig struct {
	config  StewardConfig
	dropped []string

	// blanked is true when blankRetiredReferences changed the text.
	blanked bool
}

// parsedNode keeps the node that the running decoder is at.
type parsedNode struct{ *yaml.Node }

func (p *parsedNode) UnmarshalYAML(n *yaml.Node) error {
	p.Node = n
	return nil
}

// UnmarshalYAML implements the decoding interface of yaml.v3 that passes the
// running decoder on: only that one decodes config with KnownFields.
func (l *localConfig) UnmarshalYAML(unmarshal func(any) error) error {
	var root parsedNode
	if err := unmarshal(&root); err != nil {
		return err
	}
	filtered, dropped := withoutRetiredKeys(root.Node)
	if l.blanked && reachableText(filtered, func(text string) bool { return strings.Contains(text, blankedReference) }) {
		return errors.New("a variable of a retired setting is used outside that setting")
	}
	root.Content = filtered.Content
	l.dropped = dropped
	return unmarshal(&l.config)
}

// withoutRetiredKeys returns root without the retired keys, and the keys it left out.
func withoutRetiredKeys(root *yaml.Node) (*yaml.Node, []string) {
	var dropped []string
	for _, key := range stewardtypes.RetiredKeys() {
		filter := keyFilter{path: []string{key.Section, key.Name}, done: map[filteredNode]*yaml.Node{}}
		if filtered := filter.apply(root, 0); filtered != root {
			root = filtered
			dropped = append(dropped, key.String())
		}
	}
	return root, dropped
}

// keyFilter leaves the key at path out of a parsed document. It changes no node.
// What it takes the key from is a new node with the other entries of the old one,
// so a mapping that is also used elsewhere stays complete there.
type keyFilter struct {
	path []string
	done map[filteredNode]*yaml.Node
}

// filteredNode is a node together with the number of path elements above it.
type filteredNode struct {
	node  *yaml.Node
	depth int
}

// apply returns n without the key at path[depth:], and n itself when the key is not
// there. Each node is filtered once for each depth, so the work grows with the size of
// the file and not with the number of its aliases.
func (f *keyFilter) apply(n *yaml.Node, depth int) *yaml.Node {
	at := filteredNode{n, depth}
	if result, ok := f.done[at]; ok {
		return result
	}
	f.done[at] = n // for a node that contains itself; the decoder refuses it
	result := n
	switch n.Kind {
	case yaml.AliasNode:
		if target := f.apply(n.Alias, depth); target != n.Alias {
			// Still an alias, so the decoder's limit on aliases counts it.
			alias := *n
			alias.Alias = target
			result = &alias
		}
	case yaml.MappingNode:
		result = f.mapping(n, depth)
	}
	f.done[at] = result
	return result
}

func (f *keyFilter) mapping(n *yaml.Node, depth int) *yaml.Node {
	content := make([]*yaml.Node, 0, len(n.Content))
	changed := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		kept := f.value(key, value, depth)
		changed = changed || kept != value
		if kept != nil {
			content = append(content, key, kept)
		}
	}
	if !changed {
		return n
	}
	return withContent(n, content)
}

// value returns the value of one entry of a mapping without the key, and nil when
// the entry itself is the key.
func (f *keyFilter) value(key, value *yaml.Node, depth int) *yaml.Node {
	switch {
	case key.ShortTag() == "!!merge":
		return f.merge(value, depth)
	case scalarValue(key) != f.path[depth]:
		return value
	case depth == len(f.path)-1:
		return nil
	default:
		return f.apply(value, depth+1)
	}
}

// merge applies the filter to the source, or to each source, of a merge.
func (f *keyFilter) merge(value *yaml.Node, depth int) *yaml.Node {
	if value.Kind != yaml.SequenceNode {
		return f.apply(value, depth)
	}
	sources := make([]*yaml.Node, 0, len(value.Content))
	changed := false
	for _, source := range value.Content {
		filtered := f.apply(source, depth)
		changed = changed || filtered != source
		sources = append(sources, filtered)
	}
	if !changed {
		return value
	}
	return withContent(value, sources)
}

func withContent(n *yaml.Node, content []*yaml.Node) *yaml.Node {
	replaced := *n
	replaced.Content = content
	return &replaced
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

// reachableText calls visit with each value and tag below n, also behind aliases, until
// visit returns true. It reports whether that happened. Comments are left out.
func reachableText(n *yaml.Node, visit func(text string) bool) bool {
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node) bool
	walk = func(n *yaml.Node) bool {
		if n == nil || seen[n] {
			return false
		}
		seen[n] = true
		if visit(n.Value) || visit(n.Tag) || walk(n.Alias) {
			return true
		}
		return slices.ContainsFunc(n.Content, walk)
	}
	return walk(n)
}

// envReferencePattern matches the forms that expandEnvWithDefaults replaces.
var envReferencePattern = regexp.MustCompile(`\$(\{[^}]*\}|[A-Za-z0-9_]+|[*#$@!?-])`)

// blankableReference matches the references that may be blanked. A braced reference
// runs to the next brace of the file, so one that was not closed holds other settings.
// These forms cannot.
var blankableReference = regexp.MustCompile(`^\$(\{\w+(:-[\w. -]*)?\}|\w+)$`)

// blankedReference stands for a reference that only a retired value holds.
const blankedReference = "cfgmsretiredreference"

var envTokenPattern = regexp.MustCompile(`cfgmsenvref([0-9]+)q`)

// blankRetiredReferences replaces each environment reference that only a retired
// value holds with a fixed word, and reports whether there was one. Such a variable
// need not be set, and what it holds cannot change how the file parses. Only the forms
// of blankableReference are replaced. The
// references are parsed as plain tokens, because a raw ${NAME} is not valid inside a
// flow collection. Content that does not parse that way is returned unchanged.
func blankRetiredReferences(content string) (string, bool) {
	n := 0
	tokenized := envReferencePattern.ReplaceAllStringFunc(content, func(string) string {
		n++
		return fmt.Sprintf("cfgmsenvref%dq", n-1)
	})
	var doc yaml.Node
	if n == 0 || yaml.Unmarshal([]byte(tokenized), &doc) != nil || len(doc.Content) == 0 {
		return content, false
	}
	filtered, dropped := withoutRetiredKeys(doc.Content[0])
	if len(dropped) == 0 {
		return content, false
	}
	// A reference in a comment is in neither set and stays.
	all, used := envTokens(doc.Content[0]), envTokens(filtered)
	next, blanked := 0, false
	return envReferencePattern.ReplaceAllStringFunc(content, func(ref string) string {
		token := strconv.Itoa(next)
		next++
		if !all[token] || used[token] || !blankableReference.MatchString(ref) {
			return ref
		}
		blanked = true
		return blankedReference
	}), blanked
}

// envTokens returns the numbers of the reference tokens in the values below n.
func envTokens(n *yaml.Node) map[string]bool {
	tokens := map[string]bool{}
	reachableText(n, func(text string) bool {
		for _, match := range envTokenPattern.FindAllStringSubmatch(text, -1) {
			tokens[match[1]] = true
		}
		return false
	})
	return tokens
}
