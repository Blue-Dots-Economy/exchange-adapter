package handshake

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// The schema view in "This exchange" (R2.10 M5): a pack's fields as a table.

// SchemaView is one of this exchange's packs as a field table.
type SchemaView struct {
	Pack     string          `json:"pack"`
	Title    string          `json:"title,omitempty"`
	Sections []SchemaSection `json:"sections"`
	Fields   []SchemaField   `json:"fields"`
}

// SchemaSection groups fields as the schema's x-form-layout does.
type SchemaSection struct {
	Title  string   `json:"title"`
	Fields []string `json:"fields"`
}

// SchemaField is one property of the schema.
type SchemaField struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Type        string `json:"type,omitempty"`
	Required    bool   `json:"required"`
	Private     bool   `json:"private"`
	Enum        []any  `json:"enum,omitempty"`
	Format      string `json:"format,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Description string `json:"description,omitempty"`
}

// Schema returns the field table of one of this exchange's packs, from the
// item schema signals serves, which is the one published.
func (s *Service) Schema(ctx context.Context, pack string) (SchemaView, error) {
	if pack == "" {
		return SchemaView{}, badRequest(errors.New("name the pack"))
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return SchemaView{}, err
	}
	for _, sc := range schemas {
		if sc.PackURL(s.ExchangeID) == pack {
			return schemaView(pack, sc.Schema), nil
		}
	}
	return SchemaView{}, notFound("%s is not one of this exchange's packs", pack)
}

func schemaView(pack string, schema map[string]any) SchemaView {
	v := SchemaView{Pack: pack, Sections: []SchemaSection{}, Fields: []SchemaField{}}
	v.Title, _ = schema["title"].(string)
	props, _ := schema["properties"].(map[string]any)
	required := setOf(requiredOf(schema))

	// Fields in the order the sections give them, then the rest by name.
	var order []string
	seen := map[string]bool{}
	layout, _ := schema["x-form-layout"].(map[string]any)
	sections, _ := layout["sections"].([]any)
	for _, raw := range sections {
		sec := asRecord(raw)
		out := SchemaSection{Fields: []string{}}
		out.Title, _ = sec["title"].(string)
		for _, f := range stringsOf(sec["fields"]) {
			if _, ok := props[f]; !ok {
				continue
			}
			out.Fields = append(out.Fields, f)
			if !seen[f] {
				seen[f] = true
				order = append(order, f)
			}
		}
		v.Sections = append(v.Sections, out)
	}
	var rest []string
	for name := range props {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	order = append(order, rest...)

	for _, name := range order {
		p := asRecord(props[name])
		f := SchemaField{Name: name, Required: required[name], Private: p["private"] == true}
		f.Title, _ = p["title"].(string)
		f.Format, _ = p["format"].(string)
		f.Pattern, _ = p["pattern"].(string)
		f.Description, _ = p["description"].(string)
		f.Enum, _ = p["enum"].([]any)
		switch t := p["type"].(type) {
		case string:
			f.Type = t
		case []any:
			f.Type = strings.Join(stringsOf(t), " | ")
		}
		v.Fields = append(v.Fields, f)
	}
	return v
}
