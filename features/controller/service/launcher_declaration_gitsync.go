// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"

	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/config"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// LauncherDeclarationRetainedSource is the Source of the document git sync stores in
// place of a document removed at the origin whose stored version declared a launcher.
// It holds only the declaration. Its Source does not start with "git-sync:", so later
// syncs do not prune it; the launcher rollout API's halt clears the declaration.
const LauncherDeclarationRetainedSource = "launcher-declaration-retained"

// LauncherDeclarationGuard is the document guard git sync runs with
// (gitsync.WithDocumentGuard). It applies the general config write rule to every
// document a sync stores or prunes in a namespace the resolver reads a launcher
// declaration from (config.IsLauncherDeclarationNamespace: the tenant policy documents
// and the steward documents): a repository document never sets, changes,
// downgrade-authorizes or drops a launcher declaration (ADR-013 Amendment 1, point 4).
// Documents in any other namespace are stored and pruned as they are; the resolver never
// applies their launcher fields.
type LauncherDeclarationGuard struct{}

// PrepareStore applies carryLauncherDeclaration to next, the repository document about
// to replace current. A document that sets a declaration differing from the stored one
// is refused with ErrLauncherDeclarationManaged. Otherwise the stored declaration is
// carried in: next is returned as is when it already holds it, and else with the two
// fields set under steward.upgrade and every other part of the document kept (it is
// then stored as YAML). A document that does not parse is stored as is, unless that
// would drop a stored declaration, when it is refused.
func (LauncherDeclarationGuard) PrepareStore(key *cfgconfig.ConfigKey, current, next *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	if !holdsLauncherDeclaration(key) {
		return next, nil
	}
	doc := &stewardtypes.StewardConfig{}
	if err := yaml.Unmarshal(next.Data, doc); err != nil {
		if storedLauncherDeclaration(current).set() {
			return nil, fmt.Errorf("%w: the document does not parse, and storing it would drop the stored launcher declaration", ErrLauncherDeclarationManaged)
		}
		return next, nil
	}
	requested := launcherDeclarationOf(doc)
	if err := carryLauncherDeclaration(current, doc, requested, launcherDeclaration{}); err != nil {
		return nil, fmt.Errorf("%w: the document sets a launcher declaration that differs from the stored one", err)
	}
	carried := launcherDeclarationOf(doc)
	if carried == requested {
		return next, nil
	}
	data, err := withLauncherDeclaration(next.Data, carried, doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLauncherDeclarationManaged, err)
	}
	out := *next
	out.Data = data
	out.Format = cfgconfig.ConfigFormatYAML
	out.Checksum = ""
	return &out, nil
}

// PreparePrune keeps the declaration of a stored document whose file was removed at the
// origin (deleting it would drop the declaration, which refuseDeclaredLauncher refuses
// for a general delete). The document is replaced by one that holds only the
// declaration, so the rest of the removed configuration stops applying. A document
// without a declaration, or one that does not parse, is deleted (nil).
func (LauncherDeclarationGuard) PreparePrune(key *cfgconfig.ConfigKey, current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	if !holdsLauncherDeclaration(key) || refuseDeclaredLauncher(current) == nil {
		return nil, nil
	}
	stored := storedLauncherDeclaration(current)
	want := &stewardtypes.StewardConfig{}
	want.Steward.Upgrade.DesiredLauncherVersion = stored.version
	want.Steward.Upgrade.AllowLauncherDowngrade = stored.allowDowngrade
	data, err := withLauncherDeclaration(nil, stored, want)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLauncherDeclarationManaged, err)
	}
	return &cfgconfig.ConfigEntry{
		Key:       key,
		Data:      data,
		Format:    cfgconfig.ConfigFormatYAML,
		Source:    LauncherDeclarationRetainedSource,
		CreatedBy: "git-sync",
		UpdatedBy: "git-sync",
	}, nil
}

// Guards reports whether documents under key go through the guard: those in a namespace
// the resolver reads a launcher declaration from. Git sync stores and prunes every other
// document as it does without a guard.
func (LauncherDeclarationGuard) Guards(key *cfgconfig.ConfigKey) bool {
	return holdsLauncherDeclaration(key)
}

// holdsLauncherDeclaration reports whether the document under key is one the resolver
// reads a launcher declaration from. A missing key is judged as one (fails closed).
func holdsLauncherDeclaration(key *cfgconfig.ConfigKey) bool {
	return key == nil || config.IsLauncherDeclarationNamespace(key.Namespace)
}

var (
	// errDeclarationSectionAliased is returned when the document's steward or
	// steward.upgrade section comes from a YAML alias or merge key: writing the
	// declaration into it would change the anchored content or override the merge.
	errDeclarationSectionAliased = errors.New("the document's steward or steward.upgrade section comes from a YAML alias or merge key, so the stored launcher declaration cannot be carried into it; write that section out in full")
	// errDeclarationNotCarried is returned when the declaration cannot be written into
	// a document without changing anything else the resolver reads from it.
	errDeclarationNotCarried = errors.New("the stored launcher declaration cannot be carried into the document without changing its other content")
)

// withLauncherDeclaration returns data, a YAML (or JSON) config document, with
// steward.upgrade.desired_launcher_version and allow_launcher_downgrade set to d; a field
// whose value is zero is removed. Every other node, the comments and any further
// documents of the stream are kept. A steward or steward.upgrade section that comes from
// an alias or a merge key is errDeclarationSectionAliased. want is the config the result
// must parse to; when it does not, errDeclarationNotCarried is returned.
func withLauncherDeclaration(data []byte, d launcherDeclaration, want *stewardtypes.StewardConfig) ([]byte, error) {
	docs, err := decodeYAMLStream(data)
	if err != nil {
		return nil, errDeclarationNotCarried
	}
	if len(docs) == 0 {
		docs = []*yaml.Node{{Kind: yaml.DocumentNode}}
	}
	if len(docs[0].Content) == 0 {
		docs[0].Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	upgrade, err := mappingAt(docs[0].Content[0], "steward", "upgrade")
	if err != nil {
		return nil, err
	}
	setMappingValue(upgrade, "desired_launcher_version", d.version != "",
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: d.version})
	setMappingValue(upgrade, "allow_launcher_downgrade", d.allowDowngrade,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			return nil, errDeclarationNotCarried
		}
	}
	if err := enc.Close(); err != nil {
		return nil, errDeclarationNotCarried
	}
	got := &stewardtypes.StewardConfig{}
	if yaml.Unmarshal(buf.Bytes(), got) != nil || !reflect.DeepEqual(got, want) {
		return nil, errDeclarationNotCarried
	}
	return buf.Bytes(), nil
}

// decodeYAMLStream decodes every document of data.
func decodeYAMLStream(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		doc := &yaml.Node{}
		err := dec.Decode(doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
}

// mappingAt walks the mapping node n along path and returns the mapping at its end,
// adding an empty mapping for a key that is missing and turning a null value into one.
// A section that is an alias, or a missing key in a mapping with a merge key (which may
// supply it), is errDeclarationSectionAliased; any other non-mapping is
// errDeclarationNotCarried.
func mappingAt(n *yaml.Node, path ...string) (*yaml.Node, error) {
	if !asMapping(n) {
		return nil, errDeclarationNotCarried
	}
	for _, key := range path {
		i := mappingKeyIndex(n, key)
		if i < 0 {
			if mappingKeyIndex(n, "<<") >= 0 {
				return nil, errDeclarationSectionAliased
			}
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
			n = child
			continue
		}
		n = n.Content[i+1]
		if n.Kind == yaml.AliasNode {
			return nil, errDeclarationSectionAliased
		}
		if !asMapping(n) {
			return nil, errDeclarationNotCarried
		}
	}
	return n, nil
}

// asMapping reports whether n is a mapping, turning a null scalar into an empty one.
func asMapping(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		*n = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: n.HeadComment, LineComment: n.LineComment, FootComment: n.FootComment}
	}
	return n.Kind == yaml.MappingNode
}

// mappingKeyIndex returns the index in m.Content of the key node named key, or -1.
func mappingKeyIndex(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind == yaml.ScalarNode && k.Value == key {
			return i
		}
	}
	return -1
}

// setMappingValue sets key to value in the mapping m when present is true, and removes
// key otherwise.
func setMappingValue(m *yaml.Node, key string, present bool, value *yaml.Node) {
	i := mappingKeyIndex(m, key)
	switch {
	case present && i >= 0:
		m.Content[i+1] = value
	case present:
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	case i >= 0:
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
	}
}
