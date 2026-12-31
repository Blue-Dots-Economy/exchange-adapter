package catalogcrawler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/catalogcrawler/internal/sink"
)

const syncJobsPack = "https://b.oan.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"

// recordingSink keeps every publish, and fails the publish numbered failAt (1-based).
type recordingSink struct {
	calls  []sink.SearchPublish
	failAt int
}

func (s *recordingSink) Publish(_ context.Context, req sink.SearchPublish) (sink.SearchResult, error) {
	s.calls = append(s.calls, req)
	if len(s.calls) == s.failAt {
		return sink.SearchResult{}, errors.New("signals-search down")
	}
	return sink.SearchResult{Accepted: len(req.Records)}, nil
}

// pagesAsker hands over its pages one by one, then ends with err.
type pagesAsker struct {
	pages [][]json.RawMessage
	err   error
}

func (a pagesAsker) discover(_ context.Context, _ model.AdmittedNetwork, _ string,
	each func([]json.RawMessage) error) error {
	for _, page := range a.pages {
		if err := each(page); err != nil {
			return err
		}
	}
	return a.err
}

func syncRecord(id string) json.RawMessage {
	return json.RawMessage(`{"item_network":"blue_dot","item_domain":"provider","item_type":"job_posting_1.0",` +
		`"item_id":"` + id + `","item_state":{"title":"x"},"item_locations":[],` +
		`"item_instance_url":"https://b/items/` + id + `","item_schema_url":"https://b/s",` +
		`"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","lifecycle_status":"live",` +
		`"exchange_id":"b.oan.local"}`)
}

func syncCrawl(asker networkAsker, out *recordingSink, ttl time.Duration) (*networkCrawl, model.AdmittedNetwork) {
	b := network("b.oan.local", asSource)
	b.ProjectionTTL = ttl
	b.Source = &model.FederationDirection{SchemaPacks: []string{syncJobsPack}}
	crawl := newCrawl(asker, nil, b)
	crawl.records = out
	return crawl, b
}

func TestASyncPublishesEachPageThenCloses(t *testing.T) {
	t.Parallel()

	out := &recordingSink{}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{
		{syncRecord("1"), syncRecord("2")}, {syncRecord("3")},
	}}, out, time.Hour)
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}

	if len(out.calls) != 3 {
		t.Fatalf("publishes = %d, want two pages and the closing call", len(out.calls))
	}
	runID := out.calls[0].SyncRunID
	for i, call := range out.calls {
		if call.SyncRunID != runID || call.SourceExchangeID != "b.oan.local" || call.TTLSeconds != 3600 ||
			call.Scope != (model.ItemScope{Network: "blue_dot", Domain: "provider", ItemType: "job_posting_1.0"}) {
			t.Errorf("publish %d = %+v, want one run of B's job postings kept an hour", i, call)
		}
		if call.Complete != (i == 2) {
			t.Errorf("publish %d complete = %v, want true only on the last", i, call.Complete)
		}
	}
	if len(out.calls[2].Records) != 0 {
		t.Errorf("closing call carried %d records, want none", len(out.calls[2].Records))
	}
}

func TestPacksStoredAsOneScopeShareOneRun(t *testing.T) {
	t.Parallel()

	// B's job_posting_2.0 is stored as our job_posting_1.0, the scope B's
	// job_posting_1.0 is stored under too; B's profiles have a scope of their own.
	const jobs2 = "https://b.oan.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml"
	const profiles = "https://b.oan.local/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"
	out := &recordingSink{}
	b := network("b.oan.local", asSource)
	b.ProjectionTTL = time.Hour
	b.Source = &model.FederationDirection{
		SchemaPacks:    []string{syncJobsPack, jobs2, profiles},
		SchemaMappings: []model.SchemaMapping{{SchemaPack: jobs2, MapTo: syncJobsPack}},
	}
	crawl := newCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}}, nil, b)
	crawl.records = out
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}

	if len(out.calls) != 5 {
		t.Fatalf("publishes = %d, want both job packs' pages and one close, then the profiles' page and close", len(out.calls))
	}
	jobsRun, profilesRun := out.calls[0].SyncRunID, out.calls[3].SyncRunID
	if jobsRun == profilesRun {
		t.Error("the job postings and the profiles share a run, want one run per scope")
	}
	for i, call := range out.calls {
		wantRun, wantType := jobsRun, "job_posting_1.0"
		if i >= 3 {
			wantRun, wantType = profilesRun, "profile_1.0"
		}
		if call.SyncRunID != wantRun || call.Scope.ItemType != wantType {
			t.Errorf("publish %d = run %s scope %+v, want run %s of %s", i, call.SyncRunID, call.Scope, wantRun, wantType)
		}
		if call.Complete != (i == 2 || i == 4) {
			t.Errorf("publish %d complete = %v, want a close only after all of a scope's packs", i, call.Complete)
		}
	}
}

func TestASyncThatStopsDeletesNothing(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		asker  pagesAsker
		failAt int
	}{
		"walk fails":    {pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}, err: errWalkStalled}, 0},
		"publish fails": {pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}, {syncRecord("2")}}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			out := &recordingSink{failAt: tc.failAt}
			crawl, _ := syncCrawl(tc.asker, out, time.Hour)
			_ = crawl.run(context.Background())
			for _, call := range out.calls {
				if call.Complete {
					t.Fatal("complete was sent after a failed run, which would delete records B still holds")
				}
			}
		})
	}
}

func TestARunThatSkipsEveryRecordDeletesNothing(t *testing.T) {
	t.Parallel()

	// A record without its required text is skipped; a page of only those
	// sends nothing, and closing the run would delete every copy B still holds.
	broken := json.RawMessage(`{"item_id":"1","item_state":{}}`)
	out := &recordingSink{}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{{broken, broken}}}, out, time.Hour)
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}
	for _, call := range out.calls {
		if call.Complete {
			t.Fatal("complete was sent after every record was skipped")
		}
	}
}

func TestARunOfAnExchangeWithNoRecordsStillCloses(t *testing.T) {
	t.Parallel()

	// Nothing skipped and nothing sent: the other exchange holds none, so the
	// copies it no longer holds are deleted. signals-search deletes only for a
	// run it knows, so an empty page opens the run before it is closed.
	out := &recordingSink{}
	crawl, _ := syncCrawl(pagesAsker{}, out, time.Hour)
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}
	if len(out.calls) != 2 || out.calls[0].Complete || len(out.calls[0].Records) != 0 || !out.calls[1].Complete ||
		out.calls[0].SyncRunID != out.calls[1].SyncRunID {
		t.Fatalf("publishes = %+v, want an empty opening page, then the closing call of the same run", out.calls)
	}
}

// tooLargeSink refuses, as too large, any page of more than max records.
type tooLargeSink struct {
	recordingSink
	max int
}

func (s *tooLargeSink) Publish(ctx context.Context, req sink.SearchPublish) (sink.SearchResult, error) {
	if len(req.Records) > s.max {
		s.calls = append(s.calls, req)
		return sink.SearchResult{}, fmt.Errorf("publish: %w", sink.ErrTooLarge)
	}
	return s.recordingSink.Publish(ctx, req)
}

func TestAPageRefusedAsTooLargeIsSentInHalves(t *testing.T) {
	t.Parallel()

	out := &tooLargeSink{max: 1}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{
		{syncRecord("1"), syncRecord("2"), syncRecord("3")},
	}}, &out.recordingSink, time.Hour)
	crawl.records = out
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}
	var stored []string
	for _, call := range out.calls {
		if len(call.Records) <= out.max {
			for _, r := range call.Records {
				var rec map[string]any
				_ = json.Unmarshal(r, &rec)
				stored = append(stored, rec["item_id"].(string))
			}
		}
	}
	last := out.calls[len(out.calls)-1]
	if strings.Join(stored, ",") != "1,2,3" || !last.Complete {
		t.Fatalf("stored %v, last complete %v; want every record sent in pages it accepts, then complete", stored, last.Complete)
	}
}

func TestARecordTooLargeAloneStopsTheRun(t *testing.T) {
	t.Parallel()

	out := &tooLargeSink{max: 0}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1"), syncRecord("2")}}}, &out.recordingSink, time.Hour)
	crawl.records = out
	_ = crawl.run(context.Background())
	for _, call := range out.calls {
		if call.Complete {
			t.Fatal("complete was sent after a record could not be stored")
		}
	}
}

func TestATtlSignalsSearchCannotKeepIsNotSynced(t *testing.T) {
	t.Parallel()

	for _, ttl := range []time.Duration{30 * time.Second, 31 * 24 * time.Hour} {
		out := &recordingSink{}
		crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}}, out, ttl)
		_ = crawl.run(context.Background())
		if len(out.calls) != 0 {
			t.Errorf("ttl %s: %d publishes, want none", ttl, len(out.calls))
		}
	}
}

func TestRecordsTakeTheRunsScopeAndBadOnesAreSkipped(t *testing.T) {
	t.Parallel()

	scope := model.ItemScope{Network: "blue_dot", Domain: "provider", ItemType: "job_posting_2.0"}
	noURL := json.RawMessage(`{"item_id":"9","item_state":{},"item_instance_url":null,"item_schema_url":"s",` +
		`"created_at":"c","updated_at":"u","lifecycle_status":"live"}`)
	records, skipped, err := recordsFor([]json.RawMessage{syncRecord("1"), noURL, json.RawMessage(`not json`)}, scope, "", nil)

	if err != nil || len(records) != 1 || skipped != 2 {
		t.Fatalf("records %d, skipped %d; want 1 and 2", len(records), skipped)
	}
	var got map[string]any
	_ = json.Unmarshal(records[0], &got)
	if got["item_type"] != "job_posting_2.0" || got["item_id"] != "1" {
		t.Errorf("record = %v, want item 1 under the run's item type", got)
	}
}

// rejectingSink refuses one record of every page, giving signals-search's reason.
type rejectingSink struct{}

func (rejectingSink) Publish(_ context.Context, req sink.SearchPublish) (sink.SearchResult, error) {
	if len(req.Records) == 0 {
		return sink.SearchResult{}, nil
	}
	return sink.SearchResult{Accepted: len(req.Records) - 1, Rejected: []sink.SearchRejection{
		{ItemID: "3", Reason: "SCHEMA_INVALID", Fields: []string{"natureOfJob: required"}},
	}}, nil
}

func TestARejectedRecordIsLoggedWithItsReason(t *testing.T) {
	t.Parallel()

	var logged bytes.Buffer
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{
		{syncRecord("1"), syncRecord("3")},
	}}, nil, time.Hour)
	crawl.records = rejectingSink{}
	crawl.log = slog.New(slog.NewTextHandler(&logged, nil))
	if err := crawl.run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}

	out := logged.String()
	for _, want := range []string{
		`level=WARN msg="catalogcrawler: record rejected"`, "networkId=b.oan.local", "itemId=3",
		"reason=SCHEMA_INVALID", `fields="[natureOfJob: required]"`, "rejected=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
}
