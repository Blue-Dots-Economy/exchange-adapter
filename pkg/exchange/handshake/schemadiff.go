package handshake

import (
	"regexp"
	"sort"
	"strings"
)

// The difference between two versions of an item schema, and whether it breaks
// an agreement's mapping (R2.7, LLD §8).

// SchemaDiff is what changed between two versions of one schema. Fields are
// property paths: a nested property is parent.child, an array item's property
// parent[].child.
type SchemaDiff struct {
	Added         []string `json:"added"`
	Removed       []string `json:"removed"`
	Retyped       []Retype `json:"retyped"`
	RequiredAdded []string `json:"requiredAdded"`
}

// Retype is a field whose type changed.
type Retype struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// PackDiff is the change behind a pack's check: the other exchange's schema
// and ours, each present only when it changed.
type PackDiff struct {
	Theirs *SchemaDiff `json:"theirs,omitempty"`
	Ours   *SchemaDiff `json:"ours,omitempty"`
}

func (d SchemaDiff) empty() bool {
	return len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Retyped) == 0 && len(d.RequiredAdded) == 0
}

type schemaField struct {
	typ      string
	required bool
}

// schemaFields flattens a schema's properties into paths.
func schemaFields(schema map[string]any) map[string]schemaField {
	out := map[string]schemaField{}
	walkFields("", schema, out)
	return out
}

func walkFields(prefix string, schema map[string]any, out map[string]schemaField) {
	props, _ := schema["properties"].(map[string]any)
	required := setOf(requiredOf(schema))
	for name, raw := range props {
		p := asRecord(raw)
		path := prefix + name
		out[path] = schemaField{typ: typeName(p["type"]), required: required[name]}
		if _, nested := p["properties"]; nested {
			walkFields(path+".", p, out)
		}
		if items := asRecord(p["items"]); items != nil {
			if _, nested := items["properties"]; nested {
				walkFields(path+"[].", items, out)
			}
		}
	}
}

func typeName(t any) string {
	switch v := t.(type) {
	case string:
		return v
	case []any:
		names := stringsOf(v)
		sort.Strings(names)
		return strings.Join(names, "|")
	}
	return ""
}

// diffSchemas compares two versions of a schema. A type is compared only when
// both versions state one.
func diffSchemas(before, after map[string]any) SchemaDiff {
	old, now := schemaFields(before), schemaFields(after)
	d := SchemaDiff{Added: []string{}, Removed: []string{}, Retyped: []Retype{}, RequiredAdded: []string{}}
	for path, f := range now {
		was, ok := old[path]
		if !ok {
			d.Added = append(d.Added, path)
		} else if was.typ != "" && f.typ != "" && was.typ != f.typ {
			d.Retyped = append(d.Retyped, Retype{Field: path, From: was.typ, To: f.typ})
		}
		if f.required && (!ok || !was.required) {
			d.RequiredAdded = append(d.RequiredAdded, path)
		}
	}
	for path := range old {
		if _, ok := now[path]; !ok {
			d.Removed = append(d.Removed, path)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	sort.Strings(d.RequiredAdded)
	sort.Slice(d.Retyped, func(i, j int) bool { return d.Retyped[i].Field < d.Retyped[j].Field })
	return d
}

// breakingFields lists what makes a change breaking (D5): a field of theirs
// the mapping reads that was removed, renamed or retyped, and a field our
// schema now requires. Without a mapping file a record is copied as it is, so
// a field of theirs is read when our schema has it. mappingKnown is false when
// a mapping file exists but could not be read: every such field then counts.
func breakingFields(theirs, ours *SchemaDiff, mapping []byte, mappingKnown bool, ourSchema map[string]any) []string {
	var out []string
	if theirs != nil {
		ourFields := schemaFields(ourSchema)
		read := func(path string) bool {
			switch {
			case !mappingKnown:
				return true
			case mapping != nil:
				return mentions(mapping, leafName(path))
			default:
				_, ok := ourFields[path]
				return ok
			}
		}
		for _, f := range theirs.Removed {
			if read(f) {
				out = append(out, "removed "+f)
			}
		}
		for _, r := range theirs.Retyped {
			if read(r.Field) {
				out = append(out, "retyped "+r.Field)
			}
		}
	}
	if ours != nil {
		for _, f := range ours.RequiredAdded {
			out = append(out, "now required "+f)
		}
	}
	return out
}

func leafName(path string) string {
	if i := strings.LastIndex(path, "."); i >= 0 {
		path = path[i+1:]
	}
	return strings.TrimSuffix(path, "[]")
}

// mentions reports whether a mapping file names a field, as a whole word.
func mentions(mapping []byte, field string) bool {
	if field == "" {
		return false
	}
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(field) + `($|[^A-Za-z0-9_])`).Match(mapping)
}
