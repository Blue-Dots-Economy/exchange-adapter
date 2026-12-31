package catalogcrawler

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/catalogcrawler/internal/sink"
)

// fakeGuard holds back packs, pauses packs on their report, and keeps what it
// was told.
type fakeGuard struct {
	hold    map[string]bool
	err     error
	pause   map[string]bool
	reports map[string][2]int
}

func (g *fakeGuard) Gate(context.Context, model.AdmittedNetwork) (map[string]bool, error) {
	return g.hold, g.err
}

func (g *fakeGuard) Report(_ context.Context, _, pack string, seen, failed int) bool {
	if g.reports == nil {
		g.reports = map[string][2]int{}
	}
	g.reports[pack] = [2]int{seen, failed}
	return g.pause[pack]
}

func closed(calls []sink.SearchPublish) bool {
	for _, c := range calls {
		if c.Complete {
			return true
		}
	}
	return false
}

func TestAHeldPackIsNotSyncedAndItsScopeNotClosed(t *testing.T) {
	t.Parallel()
	// B's job_posting_2.0 is stored with job_posting_1.0; holding 2.0 keeps the
	// shared run open, so 2.0's copies are not deleted.
	const jobs2 = "https://b.oan.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml"
	out := &recordingSink{}
	b := network("b.oan.local", asSource)
	b.ProjectionTTL = time.Hour
	b.Source = &model.FederationDirection{
		SchemaPacks:    []string{syncJobsPack, jobs2},
		SchemaMappings: []model.SchemaMapping{{SchemaPack: jobs2, MapTo: syncJobsPack}},
	}
	crawl := newCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}}, nil, b)
	crawl.records = out
	guard := &fakeGuard{hold: map[string]bool{jobs2: true}}
	crawl.guard = guard
	if err := crawl.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(out.calls) != 1 || closed(out.calls) {
		t.Fatalf("publishes = %+v, want job_posting_1.0's page and no close", out.calls)
	}
	if _, told := guard.reports[jobs2]; told || guard.reports[syncJobsPack] != [2]int{1, 0} {
		t.Fatalf("reports = %v, want only the synced pack's", guard.reports)
	}
}

func TestAPackPausedOnItsFailuresIsNotClosed(t *testing.T) {
	t.Parallel()
	out := &recordingSink{}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{
		{syncRecord("1"), json.RawMessage(`{"item_id":"2"}`)},
	}}, out, time.Hour)
	guard := &fakeGuard{pause: map[string]bool{syncJobsPack: true}}
	crawl.guard = guard
	if err := crawl.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if guard.reports[syncJobsPack] != [2]int{2, 1} {
		t.Fatalf("report = %v, want 2 read and 1 skipped", guard.reports[syncJobsPack])
	}
	if len(out.calls) != 1 || closed(out.calls) {
		t.Fatalf("publishes = %+v, want the page and no close", out.calls)
	}
}

func TestRecordsOurSchemaRefusesCountAsFailures(t *testing.T) {
	t.Parallel()
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1"), syncRecord("2"), syncRecord("3")}}},
		&recordingSink{}, time.Hour)
	crawl.records = refusingSink{reasons: []string{"SCHEMA_INVALID", "NOT_LIVE"}}
	guard := &fakeGuard{}
	crawl.guard = guard
	if err := crawl.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if guard.reports[syncJobsPack] != [2]int{3, 1} {
		t.Fatalf("report = %v, want 3 read and only the schema refusal failed", guard.reports[syncJobsPack])
	}
}

func TestAFailedSchemaCheckSyncsNothing(t *testing.T) {
	t.Parallel()
	out := &recordingSink{}
	crawl, _ := syncCrawl(pagesAsker{pages: [][]json.RawMessage{{syncRecord("1")}}}, out, time.Hour)
	crawl.guard = &fakeGuard{err: errors.New("descriptor unreachable")}
	if err := crawl.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(out.calls) != 0 {
		t.Fatalf("publishes = %d, want none", len(out.calls))
	}
}

// refusingSink accepts a page but refuses one record per reason.
type refusingSink struct{ reasons []string }

func (s refusingSink) Publish(_ context.Context, req sink.SearchPublish) (sink.SearchResult, error) {
	if len(req.Records) == 0 {
		return sink.SearchResult{}, nil
	}
	res := sink.SearchResult{Accepted: len(req.Records) - len(s.reasons)}
	for i, r := range s.reasons {
		res.Rejected = append(res.Rejected, sink.SearchRejection{ItemID: string(rune('a' + i)), Reason: r})
	}
	return res, nil
}
