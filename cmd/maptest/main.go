// Command maptest runs a schema mapping on one record the way the sync does
// (R1.9 W9): the mapping's required checks, then its response transform, on
// {"record": <record>}, with the same jsonmapper the crawler uses. With
// -schema it also checks the result against the target item schema: declared
// fields, types, enum values, and required fields that are not private.
//
//	go run ./cmd/maptest -mapping job_posting_2.0.yaml -record record.json -schema job_posting_1.0.json
//
// -mapping is a file or an http(s) URL; -record is one record as the other
// exchange's sync answer carries it (item_state, item_locations, …); -schema
// is the target item schema (JSON, with properties and required). Exit status
// 1 when the mapping refuses the record, fails, or the result does not fit.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/jsonmapper"
)

func main() {
	mapping := flag.String("mapping", "", "mapping file or http(s) URL")
	recordPath := flag.String("record", "", "one record as the sync answer carries it (JSON file)")
	schemaPath := flag.String("schema", "", "target item schema (JSON file), optional")
	flag.Parse()
	if *mapping == "" || *recordPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	out, problems, err := run(context.Background(), *mapping, *recordPath, *schemaPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "maptest:", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
	if len(problems) > 0 {
		fmt.Fprintln(os.Stderr, "does not fit the target schema:")
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "  -", p)
		}
		os.Exit(1)
	}
	if *schemaPath != "" {
		fmt.Fprintln(os.Stderr, "fits the target schema")
	}
}

// run maps one record and, with a schema, checks the result.
func run(ctx context.Context, mappingRef, recordPath, schemaPath string) ([]byte, []string, error) {
	ref, stop, err := fetchable(mappingRef)
	if err != nil {
		return nil, nil, err
	}
	defer stop()

	raw, err := os.ReadFile(recordPath)
	if err != nil {
		return nil, nil, err
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, nil, fmt.Errorf("%s is not a JSON object: %w", recordPath, err)
	}

	mapper, closeMapper, err := jsonmapper.New(ctx, &jsonmapper.Config{})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = closeMapper() }()

	input := map[string]any{"record": record}
	if err := mapper.Verify(ctx, ref, input); err != nil {
		var coded *model.CodedErr
		if errors.As(err, &coded) {
			return nil, nil, fmt.Errorf("the mapping refuses this record: %w", err)
		}
		return nil, nil, err
	}
	out, err := mapper.Transform(ctx, ref, definition.DirectionResponse, input)
	if err != nil {
		return nil, nil, err
	}
	if len(out) == 0 {
		return nil, nil, errors.New("the mapping has no response transform")
	}
	if schemaPath == "" {
		return out, nil, nil
	}
	schemaRaw, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, nil, err
	}
	var schema itemSchema
	if err := json.Unmarshal(schemaRaw, &schema); err != nil {
		return nil, nil, fmt.Errorf("%s is not an item schema: %w", schemaPath, err)
	}
	var mapped struct {
		State map[string]any `json:"item_state"`
	}
	if err := json.Unmarshal(out, &mapped); err != nil || mapped.State == nil {
		return out, []string{"the result has no item_state"}, nil
	}
	return out, check(mapped.State, schema), nil
}

// fetchable returns a reference the mapper can fetch: an http(s) URL as is, a
// file served from a local server for the run.
func fetchable(ref string) (string, func(), error) {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref, func() {}, nil
	}
	body, err := os.ReadFile(ref)
	if err != nil {
		return "", nil, err
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, string(body))
	}))
	return srv.URL + "/mapping.yaml", srv.Close, nil
}

type property struct {
	Type    any       `json:"type"`
	Enum    []any     `json:"enum"`
	Private bool      `json:"private"`
	Items   *property `json:"items"`
}

type itemSchema struct {
	Properties map[string]property `json:"properties"`
	Required   []string            `json:"required"`
}

// check lists what keeps a mapped item_state from fitting the target schema:
// undeclared fields, wrong types, values outside an enum, and missing required
// fields that are not private (a private field is never shared, R1.6).
func check(state map[string]any, schema itemSchema) []string {
	var problems []string
	keys := make([]string, 0, len(state))
	for k := range state {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		prop, declared := schema.Properties[key]
		if !declared {
			problems = append(problems, fmt.Sprintf("%s is not declared", key))
			continue
		}
		problems = append(problems, checkValue(key, state[key], prop)...)
	}
	for _, key := range schema.Required {
		if _, present := state[key]; present {
			continue
		}
		if schema.Properties[key].Private {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s is required", key))
	}
	return problems
}

func checkValue(key string, value any, prop property) []string {
	if !typeFits(value, prop.Type) {
		return []string{fmt.Sprintf("%s: %v is not of type %v", key, value, prop.Type)}
	}
	if list, ok := value.([]any); ok && prop.Items != nil {
		var problems []string
		for i, v := range list {
			problems = append(problems, checkValue(fmt.Sprintf("%s[%d]", key, i), v, *prop.Items)...)
		}
		return problems
	}
	if len(prop.Enum) > 0 {
		for _, allowed := range prop.Enum {
			if fmt.Sprint(allowed) == fmt.Sprint(value) {
				return nil
			}
		}
		return []string{fmt.Sprintf("%s: %v is not one of %v", key, value, prop.Enum)}
	}
	return nil
}

func typeFits(value any, declared any) bool {
	types := []string{}
	switch t := declared.(type) {
	case string:
		types = append(types, t)
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok {
				types = append(types, s)
			}
		}
	}
	if len(types) == 0 {
		return true
	}
	for _, t := range types {
		switch t {
		case "string":
			if _, ok := value.(string); ok {
				return true
			}
		case "number":
			if _, ok := value.(float64); ok {
				return true
			}
		case "integer":
			if f, ok := value.(float64); ok && f == float64(int64(f)) {
				return true
			}
		case "boolean":
			if _, ok := value.(bool); ok {
				return true
			}
		case "array":
			if _, ok := value.([]any); ok {
				return true
			}
		case "object":
			if _, ok := value.(map[string]any); ok {
				return true
			}
		case "null":
			if value == nil {
				return true
			}
		}
	}
	return false
}
