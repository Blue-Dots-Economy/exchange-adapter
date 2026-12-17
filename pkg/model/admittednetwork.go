package model

import (
	"strings"
	"time"
)

// A schema pack names its attributes document; a message is interpreted
// against the context document beside it.
const (
	packFile    = "attributes.yaml"
	contextFile = "context.jsonld"
)

// Agreement is what we agreed with another network. A direction is agreed when
// it is present; our own entry, and every provider and upstream, has neither.
type Agreement struct {
	Source    *FederationDirection `json:"source,omitempty"`
	Requester *FederationDirection `json:"requester,omitempty"`
}

// AdmittedNetwork is another network we admitted, as our registry holds it.
type AdmittedNetwork struct {
	ID           string
	DiscoveryURL string

	// How long this network lets us keep what we crawled. Zero forbids caching.
	ProjectionTTL time.Duration

	Agreement
}

// FederationDirection is one agreed direction. SchemaPacks is what the
// agreement covers: for a source what we take, for a requester what they may ask.
type FederationDirection struct {
	SchemaPacks []string `json:"schema_packs,omitempty"`

	// SchemaMappings, on a source, say how a pack of theirs is stored as one of
	// ours. A pack with no entry is stored under the item type of the same name.
	SchemaMappings []SchemaMapping `json:"schema_mappings,omitempty"`
}

// SchemaMapping is one agreed conversion: their pack, stored as our pack MapTo,
// through the mapping file at Mapping when there is one.
type SchemaMapping struct {
	SchemaPack string `json:"schemaPack"`
	MapTo      string `json:"mapTo"`
	Mapping    string `json:"mapping,omitempty"`
}

// Agreed reports whether this is a network we admitted at all. False is an
// ordinary participant, which no federation rule applies to.
func (a Agreement) Agreed() bool { return a.Source != nil || a.Requester != nil }

// IsSource reports whether we agreed to read from this network.
func (a Agreement) IsSource() bool { return a.Source != nil }

// IsRequester reports whether we agreed this network may read from us.
func (a Agreement) IsRequester() bool { return a.Requester != nil }

// SourcePacks is what we take from this network, empty if we read nothing.
func (a Agreement) SourcePacks() []string { return a.Source.packs() }

// RequesterPacks is what this network may ask us for, empty if it may not ask.
func (a Agreement) RequesterPacks() []string { return a.Requester.packs() }

// Directions names what we agreed, for a log line. Empty means nothing.
func (a Agreement) Directions() []string {
	var agreed []string
	if a.IsSource() {
		agreed = append(agreed, "source")
	}
	if a.IsRequester() {
		agreed = append(agreed, "requester")
	}
	return agreed
}

// ForSourcePack is this network narrowed to one of the packs we take from it,
// so a discover names that pack alone. The network itself is left as it was.
func (n AdmittedNetwork) ForSourcePack(pack string) AdmittedNetwork {
	narrowed := &FederationDirection{SchemaPacks: []string{pack}}
	if m, ok := n.MappingFor(pack); ok {
		narrowed.SchemaMappings = []SchemaMapping{m}
	}
	n.Source = narrowed
	return n
}

// MappingFor is the agreed mapping for one of the packs we take, if any.
func (a Agreement) MappingFor(pack string) (SchemaMapping, bool) {
	if a.Source == nil {
		return SchemaMapping{}, false
	}
	for _, m := range a.Source.SchemaMappings {
		if strings.TrimSpace(m.SchemaPack) == strings.TrimSpace(pack) {
			return m, true
		}
	}
	return SchemaMapping{}, false
}

// SourceContexts is what we take, as the context documents a discover names.
func (a Agreement) SourceContexts() []string { return schemaContextsOf(a.SourcePacks()) }

// RequesterContexts is what this network may ask us for, named the same way.
func (a Agreement) RequesterContexts() []string { return schemaContextsOf(a.RequesterPacks()) }

func schemaContextsOf(packs []string) []string {
	contexts := make([]string, 0, len(packs))
	for _, pack := range packs {
		if trimmed := strings.TrimSpace(pack); trimmed != "" {
			contexts = append(contexts, schemaContext(trimmed))
		}
	}
	return contexts
}

// schemaContext is the context document beside a pack. A pack URL names the
// attributes document, but an agreement recorded with the context document
// already is taken as it stands rather than having a second one appended.
func schemaContext(pack string) string {
	if strings.HasSuffix(pack, contextFile) {
		return pack
	}
	base := strings.TrimSuffix(pack, packFile)
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base + contextFile
}

func (d *FederationDirection) packs() []string {
	if d == nil {
		return nil
	}
	return d.SchemaPacks
}
