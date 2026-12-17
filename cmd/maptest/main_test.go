package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mapping = `
required:
  - check: "$exists(record.item_state.jobRole)"
    message: "a job posting needs jobRole"
response: |
  {
    "item_state": {
      "role": record.item_state.jobRole,
      "natureOfJob": $lookup({"FULL_TIME": "Full-time"}, record.item_state.employmentType)
    }
  }
`

const schema = `{
  "properties": {
    "role": {"type": "string"},
    "natureOfJob": {"type": "string", "enum": ["Full-time", "Contract"]},
    "hiringManagerName": {"type": "string", "private": true}
  },
  "required": ["role", "natureOfJob", "hiringManagerName"]
}`

func files(t *testing.T, record string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("mapping.yaml", mapping), write("record.json", record), write("schema.json", schema)
}

func TestAMappedRecordThatFitsHasNoProblems(t *testing.T) {
	m, r, s := files(t, `{"item_state":{"jobRole":"Tailor","employmentType":"FULL_TIME"}}`)
	out, problems, err := run(context.Background(), m, r, s)
	if err != nil || len(problems) != 0 {
		t.Fatalf("run() = %s, %v, %v; want a fitting record", out, problems, err)
	}
	if !strings.Contains(string(out), `"role":"Tailor"`) || !strings.Contains(string(out), `"natureOfJob":"Full-time"`) {
		t.Errorf("out = %s, want role and natureOfJob converted", out)
	}
}

func TestAnUnmappedEnumValueIsReportedAsAMissingRequiredField(t *testing.T) {
	// SHIFT_BASED has no entry in the mapping, so natureOfJob is left out:
	// the case that stored a record without a required field (R1.9 G6).
	m, r, s := files(t, `{"item_state":{"jobRole":"Nurse","employmentType":"SHIFT_BASED"}}`)
	_, problems, err := run(context.Background(), m, r, s)
	if err != nil || len(problems) != 1 || problems[0] != "natureOfJob is required" {
		t.Errorf("problems = %v, %v; want natureOfJob required (the private hiringManagerName is not)", problems, err)
	}
}

func TestARecordTheMappingRefusesIsAnError(t *testing.T) {
	m, r, s := files(t, `{"item_state":{"employmentType":"FULL_TIME"}}`)
	if _, _, err := run(context.Background(), m, r, s); err == nil || !strings.Contains(err.Error(), "refuses") {
		t.Errorf("err = %v, want the mapping's refusal", err)
	}
}

func TestCheckReportsUndeclaredFieldsTypesAndEnums(t *testing.T) {
	got := check(map[string]any{"role": 3.0, "natureOfJob": "Weekly", "extra": "x"}, itemSchema{
		Properties: map[string]property{
			"role":        {Type: "string"},
			"natureOfJob": {Type: "string", Enum: []any{"Full-time"}},
		},
	})
	want := []string{"extra is not declared", "natureOfJob: Weekly is not one of [Full-time]", "role: 3 is not of type string"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("check() = %v, want %v", got, want)
	}
}
