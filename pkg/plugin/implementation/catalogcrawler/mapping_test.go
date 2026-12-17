package catalogcrawler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/jsonmapper"
)

const syncProfilesPack = "https://b.oan.local/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"

// A mapping file in the S6 shape: required, then response, on {"record": …}.
const titleMapping = `
required:
  - check: "$exists(record.item_state.title)"
    message: "a job posting needs a title"
response: |
  {
    "item_state": { "role": record.item_state.title },
    "item_locations": record.item_locations
  }
`

func mappingServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/title.yaml":
			_, _ = w.Write([]byte(titleMapping))
		case "/request-only.yaml":
			_, _ = w.Write([]byte("request: \"{}\"\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mappedCrawl(t *testing.T, mapping model.SchemaMapping, pages [][]json.RawMessage) (*networkCrawl, *recordingSink) {
	t.Helper()
	mapper, closeMapper, err := jsonmapper.New(context.Background(), &jsonmapper.Config{})
	if err != nil {
		t.Fatalf("jsonmapper.New: %v", err)
	}
	t.Cleanup(func() { _ = closeMapper() })

	out := &recordingSink{}
	b := network("b.oan.local", asSource)
	b.ProjectionTTL = time.Hour
	b.Source = &model.FederationDirection{SchemaPacks: []string{syncJobsPack}, SchemaMappings: []model.SchemaMapping{mapping}}
	crawl := newCrawl(pagesAsker{pages: pages}, nil, b)
	crawl.records = out
	crawl.mapper = mapper
	return crawl, out
}

func publishedRecords(t *testing.T, out *recordingSink) []map[string]any {
	t.Helper()
	var all []map[string]any
	for _, call := range out.calls {
		for _, raw := range call.Records {
			var record map[string]any
			_ = json.Unmarshal(raw, &record)
			all = append(all, record)
		}
	}
	return all
}

func TestAMappedPackIsConvertedAndStoredAsOurPack(t *testing.T) {
	t.Parallel()

	srv := mappingServer(t)
	untitled := json.RawMessage(`{"item_id":"2","item_state":{},"item_instance_url":"u","item_schema_url":"s",` +
		`"created_at":"c","updated_at":"u","lifecycle_status":"live"}`)
	crawl, out := mappedCrawl(t, model.SchemaMapping{
		SchemaPack: syncJobsPack, MapTo: syncProfilesPack, Mapping: srv.URL + "/title.yaml",
	}, [][]json.RawMessage{{syncRecord("1"), untitled}})

	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run(): %v", err)
	}
	if len(out.calls) != 2 || !out.calls[1].Complete {
		t.Fatalf("publishes = %+v, want the page and the closing call", out.calls)
	}
	if out.calls[0].Scope.ItemType != "profile_1.0" || out.calls[0].Scope.Domain != "seeker" {
		t.Errorf("scope = %+v, want mapTo's pack", out.calls[0].Scope)
	}
	records := publishedRecords(t, out)
	if len(records) != 1 {
		t.Fatalf("published %d records, want the titled one (the untitled one fails required)", len(records))
	}
	state := records[0]["item_state"].(map[string]any)
	if state["role"] != "x" || state["title"] != nil || records[0]["item_type"] != "profile_1.0" {
		t.Errorf("record = %v, want item_state converted and stored as profile_1.0", records[0])
	}
}

func TestAMappedRecordNamesTheTargetPackAsItsSchema(t *testing.T) {
	t.Parallel()

	// R1.9 W6: the copy is stored as our pack, so it names our pack's schema,
	// not the other exchange's.
	crawl, out := mappedCrawl(t, model.SchemaMapping{SchemaPack: syncJobsPack, MapTo: syncProfilesPack},
		[][]json.RawMessage{{syncRecord("1")}})
	_ = crawl.run(context.Background())
	records := publishedRecords(t, out)
	if len(records) != 1 || records[0]["item_schema_url"] != syncProfilesPack {
		t.Errorf("records = %v, want item_schema_url %s", records, syncProfilesPack)
	}
}

func TestAnUnmappedRecordKeepsItsOwnSchema(t *testing.T) {
	t.Parallel()

	out := &recordingSink{}
	b := network("b.oan.local", asSource)
	b.Source = &model.FederationDirection{SchemaPacks: []string{syncJobsPack}}
	crawl := newCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}}, nil, b)
	crawl.records = out
	_ = crawl.run(context.Background())
	records := publishedRecords(t, out)
	if len(records) != 1 || records[0]["item_schema_url"] == syncProfilesPack {
		t.Errorf("records = %v, want the record's own item_schema_url", records)
	}
}

func TestAMapToWithoutAMappingOnlyRenamesTheType(t *testing.T) {
	t.Parallel()

	crawl, out := mappedCrawl(t, model.SchemaMapping{SchemaPack: syncJobsPack, MapTo: syncProfilesPack},
		[][]json.RawMessage{{syncRecord("1")}})
	_ = crawl.run(context.Background())
	records := publishedRecords(t, out)
	if len(records) != 1 || records[0]["item_type"] != "profile_1.0" ||
		records[0]["item_state"].(map[string]any)["title"] != "x" {
		t.Errorf("records = %v, want the record unchanged under profile_1.0", records)
	}
}

func TestAMappingThatCannotBeUsedStopsTheSyncWithoutDeleting(t *testing.T) {
	t.Parallel()

	srv := mappingServer(t)
	for name, ref := range map[string]string{
		"missing file":          srv.URL + "/absent.yaml",
		"no response transform": srv.URL + "/request-only.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			crawl, out := mappedCrawl(t, model.SchemaMapping{SchemaPack: syncJobsPack, MapTo: syncJobsPack, Mapping: ref},
				[][]json.RawMessage{{syncRecord("1")}})
			_ = crawl.run(context.Background())
			for _, call := range out.calls {
				if call.Complete || len(call.Records) > 0 {
					t.Fatalf("published %+v after the mapping failed, want nothing", call)
				}
			}
		})
	}
}
