package handshake

import (
	"reflect"
	"testing"
)

func schemaOf(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"properties": props}
	if len(required) > 0 {
		s["required"] = anyList(required)
	}
	return s
}

func TestDiffSchemas(t *testing.T) {
	before := schemaOf(map[string]any{
		"title":  map[string]any{"type": "string"},
		"salary": map[string]any{"type": "number"},
		"address": map[string]any{"type": "object", "properties": map[string]any{
			"city": map[string]any{"type": "string"}}},
		"skills": map[string]any{"type": "array", "items": map[string]any{"type": "object",
			"properties": map[string]any{"name": map[string]any{"type": "string"}}}},
		"notes": map[string]any{},
	}, "title")
	after := schemaOf(map[string]any{
		"title":  map[string]any{"type": "string"},
		"salary": map[string]any{"type": "string"},
		"address": map[string]any{"type": "object", "properties": map[string]any{
			"pin": map[string]any{"type": "string"}}},
		"skills": map[string]any{"type": "array", "items": map[string]any{"type": "object",
			"properties": map[string]any{"name": map[string]any{"type": []any{"string", "null"}}}}},
		"notes":  map[string]any{"type": "string"},
		"remote": map[string]any{"type": "boolean"},
	}, "title", "remote")
	got := diffSchemas(before, after)
	want := SchemaDiff{
		Added:   []string{"address.pin", "remote"},
		Removed: []string{"address.city"},
		Retyped: []Retype{
			{Field: "salary", From: "number", To: "string"},
			{Field: "skills[].name", From: "string", To: "null|string"},
		},
		RequiredAdded: []string{"remote"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff\n got %+v\nwant %+v", got, want)
	}
	if !diffSchemas(before, before).empty() {
		t.Fatal("a schema differs from itself")
	}
}

func TestBreakingFields(t *testing.T) {
	ours := schemaOf(map[string]any{"title": map[string]any{"type": "string"}})
	removed := &SchemaDiff{Removed: []string{"title", "internal_code"}, Retyped: []Retype{{Field: "pay", From: "number", To: "string"}}}

	// No mapping file: a record is copied as it is, so only fields our schema has count.
	if got := breakingFields(removed, nil, nil, true, ours); !reflect.DeepEqual(got, []string{"removed title"}) {
		t.Fatalf("no mapping: %v", got)
	}
	// A mapping file: the fields it names count, as whole words.
	mapping := []byte(`{"response": "{'item_state': {'heading': record.item_state.title, 'wage': record.item_state.pay}}"}`)
	if got := breakingFields(removed, nil, mapping, true, ours); !reflect.DeepEqual(got, []string{"removed title", "retyped pay"}) {
		t.Fatalf("mapping: %v", got)
	}
	if got := breakingFields(&SchemaDiff{Removed: []string{"tit"}}, nil, mapping, true, ours); len(got) != 0 {
		t.Fatalf("a part of a word counted: %v", got)
	}
	// A mapping that could not be read: every removed or retyped field counts.
	if got := breakingFields(removed, nil, nil, false, ours); len(got) != 3 {
		t.Fatalf("unreadable mapping: %v", got)
	}
	// Added fields never break; a field our schema now requires always does.
	if got := breakingFields(&SchemaDiff{Added: []string{"remote"}}, &SchemaDiff{Added: []string{"x"}}, nil, true, ours); len(got) != 0 {
		t.Fatalf("an added field broke: %v", got)
	}
	if got := breakingFields(nil, &SchemaDiff{RequiredAdded: []string{"remote"}}, nil, true, ours); !reflect.DeepEqual(got, []string{"now required remote"}) {
		t.Fatalf("required on our side: %v", got)
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"2.0", "1.0", true}, {"1.10", "1.9", true}, {"1.0", "1.0", false}, {"1.0", "2.0", false}, {"x", "1.0", false}} {
		if got := newerVersion(c.a, c.b); got != c.want {
			t.Errorf("newerVersion(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
