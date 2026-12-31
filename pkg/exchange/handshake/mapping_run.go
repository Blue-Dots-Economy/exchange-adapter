package handshake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// Trying a mapping on one record (R2.10 M3).

// Sources of the record a mapping was tried on.
const (
	sourceLive   = "live"
	sourceSample = "sample"
)

// TestInput is a mapping to try and the record to try it on.
type TestInput struct {
	ExchangeID string         `json:"exchangeId"`
	SchemaPack string         `json:"schemaPack"`
	MapTo      string         `json:"mapTo"`
	Content    string         `json:"content"`
	Sample     map[string]any `json:"sample,omitempty"`
}

// FieldError is what our schema finds wrong with a converted record, or why the
// mapping refused or could not convert it.
type FieldError struct {
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// TestView is the result of trying a mapping.
type TestView struct {
	Source string         `json:"source"`
	Input  map[string]any `json:"input"`
	Output map[string]any `json:"output"`
	Errors []FieldError   `json:"errors"`
}

// TestMapping converts one record with the mapping, as a sync would, and
// checks the result against the schema it would be stored under. The record is
// a real one of the peer when this exchange already copies the pack from it,
// else the sample given; with neither it is 409 NO_SAMPLE.
func (s *Service) TestMapping(ctx context.Context, in TestInput) (TestView, error) {
	m, err := s.mapper(ctx)
	if err != nil {
		return TestView{}, err
	}
	checked := m.CheckContent(ctx, []byte(in.Content))
	if !checked.Valid() {
		return TestView{}, mappingInvalid(checked.Problems)
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return TestView{}, err
	}
	var target *ItemSchema
	for i := range schemas {
		if schemas[i].PackURL(s.ExchangeID) == in.MapTo {
			target = &schemas[i]
		}
	}
	if target == nil {
		return TestView{}, badRequest(fmt.Errorf("%q is not an item schema of this exchange's network", in.MapTo))
	}
	record, source, err := s.sampleRecord(ctx, in)
	if err != nil {
		return TestView{}, err
	}
	if _, ok := record["item_state"].(map[string]any); !ok {
		return TestView{}, badRequest(errors.New("the record has no item_state object"))
	}

	view := TestView{Source: source, Input: record, Errors: []FieldError{}}
	// A copy, so the input is shown as it came.
	work, err := deepCopy(record)
	if err != nil {
		return TestView{}, err
	}
	input := map[string]any{"record": work}
	if err := checked.Verify(ctx, input); err != nil {
		view.Errors = append(view.Errors, FieldError{Message: refusal(err)})
		return view, nil
	}
	out, err := checked.Response(ctx, input)
	if err != nil {
		view.Errors = append(view.Errors, FieldError{Message: refusal(err)})
		return view, nil
	}
	var mapped struct {
		State     map[string]any `json:"item_state"`
		Locations []any          `json:"item_locations"`
	}
	if err := json.Unmarshal(out, &mapped); err != nil || mapped.State == nil {
		view.Errors = append(view.Errors, FieldError{Message: "the mapping gave no item_state object"})
		return view, nil
	}
	work["item_state"] = mapped.State
	if mapped.Locations != nil {
		work["item_locations"] = mapped.Locations
	}
	// As a sync stores it: under our scope, naming our schema.
	work["item_network"], work["item_domain"], work["item_type"] = target.Network, target.Domain, target.ItemType
	work["item_schema_url"] = in.MapTo
	view.Output = work
	view.Errors = append(view.Errors, checkAgainstSchema(mapped.State, target.Schema)...)
	return view, nil
}

// sampleRecord is the record to try on: the sample given, else one the peer
// shares when this exchange copies the pack from it.
func (s *Service) sampleRecord(ctx context.Context, in TestInput) (map[string]any, string, error) {
	// A record the Operator pasted is what they want to see converted.
	if in.Sample != nil {
		return in.Sample, sourceSample, nil
	}
	var liveErr error
	if net, ok := s.liveSource(ctx, in.ExchangeID, in.SchemaPack); ok && s.Sample != nil {
		raw, err := s.Sample(ctx, net, in.SchemaPack)
		if err == nil && raw != nil {
			var record map[string]any
			if err := json.Unmarshal(raw, &record); err == nil {
				return record, sourceLive, nil
			}
			err = errors.New("the record is not a JSON object")
			liveErr = err
		} else {
			liveErr = err
		}
		if liveErr == nil {
			liveErr = errors.New("it shares no record of that pack")
		}
	}
	if liveErr != nil {
		return nil, "", fail(http.StatusConflict, "NO_SAMPLE", "no record of %s could be taken from %s (%s); paste a sample record",
			in.SchemaPack, in.ExchangeID, liveErr)
	}
	return nil, "", fail(http.StatusConflict, "NO_SAMPLE",
		"this exchange does not copy %s from %s yet; paste a sample record", in.SchemaPack, in.ExchangeID)
}

// liveSource is the peer as a source we can ask, when this exchange copies
// the pack from it and it is active.
func (s *Service) liveSource(ctx context.Context, id, pack string) (model.AdmittedNetwork, bool) {
	if id == "" || pack == "" || id == s.ExchangeID {
		return model.AdmittedNetwork{}, false
	}
	e, err := s.participant(ctx, id)
	if err != nil || e == nil || e["status"] != statusActive {
		return model.AdmittedNetwork{}, false
	}
	src := asRecord(asRecord(e["federationRole"])[directionSource])
	if !setOf(stringsOf(src["schemaPacks"]))[pack] {
		return model.AdmittedNetwork{}, false
	}
	base, _ := e["baseUrl"].(string)
	if strings.TrimSpace(base) == "" {
		return model.AdmittedNetwork{}, false
	}
	return model.AdmittedNetwork{ID: id, DiscoveryURL: strings.TrimSpace(base),
		Agreement: model.Agreement{Source: &model.FederationDirection{SchemaPacks: []string{pack}}}}, true
}

// refusal is the mapping's own words for a record it refused or could not convert.
func refusal(err error) string {
	msg := err.Error()
	// An evaluation failure repeats the editor's placeholder reference.
	return strings.ReplaceAll(msg, `"(editor)" `, "")
}

func deepCopy(m map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// ---- schema check -----------------------------------------------------------

// checkAgainstSchema checks a converted item_state against the schema it would
// be stored under, as signals-search does on publish (R1.9 R9-4, G9): keys the
// schema does not declare are dropped, then types, enums, array items and
// nested properties are checked, and required fields must be present unless
// private. A mask-shaped value in a public field is kept as it is.
func checkAgainstSchema(state map[string]any, schema map[string]any) []FieldError {
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		return nil
	}
	var out []FieldError
	add := func(problem string) {
		field, msg, found := strings.Cut(problem, ": ")
		if !found {
			field, msg = "", problem
		}
		out = append(out, FieldError{Field: field, Message: msg})
	}
	var problems []string
	present := map[string]bool{}
	for key, value := range state {
		prop, ok := props[key].(map[string]any)
		if !ok {
			continue
		}
		present[key] = value != nil
		if prop["private"] == true || value == nil || isMaskShaped(value) {
			continue
		}
		checkValue(value, prop, key, &problems)
	}
	for _, key := range requiredOf(schema) {
		if p, _ := props[key].(map[string]any); p != nil && p["private"] == true {
			continue
		}
		if !present[key] {
			problems = append(problems, key+": required")
		}
	}
	for _, p := range problems {
		add(p)
	}
	return out
}

func requiredOf(schema map[string]any) []string {
	list, _ := schema["required"].([]any)
	var out []string
	for _, r := range list {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// isMaskShaped is a value shaped like a Signals-DPG mask (`R***`, `XXXX-XX-XX`,
// `XXXXXXXX1234`): private at the source, public here, and kept as it is.
func isMaskShaped(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	if strings.Contains(s, "***") || s == "XXXX-XX-XX" {
		return true
	}
	t := strings.TrimRight(s, "0123456789")
	return len(s)-len(t) <= 4 && len(t) >= 4 && strings.Trim(t, "X") == ""
}

func typeMatches(v any, t string) bool {
	switch t {
	case "string":
		_, ok := v.(string)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f) && !math.IsInf(f, 0)
	case "number":
		f, ok := v.(float64)
		return ok && !math.IsInf(f, 0) && !math.IsNaN(f)
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "null":
		return v == nil
	}
	return true // an unknown type keyword is not enforced
}

func checkValue(value any, prop map[string]any, path string, out *[]string) {
	var types []string
	switch t := prop["type"].(type) {
	case string:
		types = []string{t}
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				types = append(types, s)
			}
		}
	}
	if len(types) > 0 {
		match := false
		for _, t := range types {
			match = match || typeMatches(value, t)
		}
		if !match {
			*out = append(*out, path+": not "+strings.Join(types, " or "))
			return
		}
	}
	if enum, ok := prop["enum"].([]any); ok {
		allowed := false
		for _, e := range enum {
			allowed = allowed || e == value
		}
		if !allowed {
			*out = append(*out, path+": not an allowed value")
			return
		}
	}
	if list, ok := value.([]any); ok {
		if items, ok := prop["items"].(map[string]any); ok {
			for i, el := range list {
				checkValue(el, items, fmt.Sprintf("%s[%d]", path, i), out)
			}
		}
	}
	if obj, ok := value.(map[string]any); ok {
		if props, ok := prop["properties"].(map[string]any); ok {
			for key, child := range obj {
				p, _ := props[key].(map[string]any)
				if p == nil || p["private"] == true || child == nil {
					continue
				}
				checkValue(child, p, path+"."+key, out)
			}
			for _, key := range requiredOf(prop) {
				if p, _ := props[key].(map[string]any); p != nil && p["private"] == true {
					continue
				}
				if obj[key] == nil {
					*out = append(*out, path+"."+key+": required")
				}
			}
		}
	}
}
