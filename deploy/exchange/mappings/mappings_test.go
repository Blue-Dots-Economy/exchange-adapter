// Package mappings checks the mapping files the edges serve: each compiles,
// accepts a sample record and gives item_state (R1.4 S6).
package mappings

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/jsonmapper"
)

// sampleRecord is a signals-search sync record. A mapping whose source differs
// from it (another item type or version) carries its own sample beside it, as
// <name>.sample.json, with "Welder" in a field the mapping keeps (R1.9).
const sampleRecord = `{"item_network":"blue_dot","item_domain":"provider","item_type":"job_posting_1.0",
"item_id":"b1300000-0000-4000-8000-000000000001","item_state":{"title":"Welder"},
"item_locations":[{"lat":12.97,"lng":77.59}],"item_instance_url":"https://exchange-b.local/items/1",
"item_schema_url":"https://exchange-b.local/s","created_at":"2026-12-01T00:00:00Z",
"updated_at":"2026-12-01T00:00:00Z","lifecycle_status":"live","exchange_id":"exchange-b.local"}`

func TestEveryMappingFileConvertsASampleRecord(t *testing.T) {
	files, err := filepath.Glob("*/*/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skip("no mapping files")
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(".")))
	defer srv.Close()
	mapper, closeMapper, err := jsonmapper.New(context.Background(), &jsonmapper.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeMapper() }()

	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			sample := []byte(sampleRecord)
			if own, err := os.ReadFile(strings.TrimSuffix(file, ".yaml") + ".sample.json"); err == nil {
				sample = own
			}
			var record map[string]any
			if err := json.Unmarshal(sample, &record); err != nil {
				t.Fatalf("sample record: %v", err)
			}
			input := map[string]any{"record": record}
			ref := srv.URL + "/" + filepath.ToSlash(file)
			if err := mapper.Verify(context.Background(), ref, input); err != nil {
				t.Fatalf("required refused the sample record: %v", err)
			}
			out, err := mapper.Transform(context.Background(), ref, definition.DirectionResponse, input)
			if err != nil || len(out) == 0 {
				t.Fatalf("response gave %q, %v; want item_state", out, err)
			}
			var got struct {
				State map[string]any `json:"item_state"`
			}
			if err := json.Unmarshal(out, &got); err != nil || got.State == nil {
				t.Fatalf("response %s has no item_state object", out)
			}
			if !strings.Contains(string(out), "Welder") {
				t.Errorf("response %s lost the record's fields", out)
			}
		})
	}
}

func TestMappingFilesAreServedFromTheirExchangesFolder(t *testing.T) {
	files, _ := filepath.Glob("*/*/*.yaml")
	for _, file := range files {
		owner := strings.Split(filepath.ToSlash(file), "/")[0]
		if _, err := os.Stat(filepath.Join(owner, ".gitkeep")); err != nil {
			t.Errorf("%s is not under an exchange's mappings folder", file)
		}
	}
}
