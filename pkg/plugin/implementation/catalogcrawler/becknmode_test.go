package catalogcrawler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// With no federationSink the crawler is in beckn mode: it speaks Beckn
// discover as the develop branch did, not the discover index's sync.

func TestBecknModeReadsTheCatalogsANetworkAnswers(t *testing.T) {
	t.Parallel()

	caller, url := testCaller(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"context":{"action":"on_discover"},"message":{` +
			`"catalogs":[{"id":"catalog-a"},{"id":"catalog-b"}],` +
			`"pagination":{"limit":100,"offset":0,"total":2}}}`))
	})
	network := targetNetwork()
	network.DiscoveryURL = url

	catalogs, err := collectDiscover(caller, network)
	if err != nil {
		t.Fatalf("discover() returned an unexpected error: %v", err)
	}
	if len(catalogs) != 2 {
		t.Errorf("read %d catalogs, want 2 -- a Beckn answer carries message.catalogs", len(catalogs))
	}
}

func TestBecknModeAsksForThePageAtMessageLevel(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sent map[string]any
	caller, url := testCaller(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		sent, _ = body["message"].(map[string]any)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"message":{"catalogs":[]}}`))
	})
	network := targetNetwork()
	network.DiscoveryURL = url
	if _, err := collectDiscover(caller, network); err != nil {
		t.Fatalf("discover() returned an unexpected error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if sent["limit"] != float64(DefaultFederationPageSize) {
		t.Errorf("message.limit = %v, want %d", sent["limit"], DefaultFederationPageSize)
	}
	if sent["offset"] != float64(0) {
		t.Errorf("message.offset = %v, want 0", sent["offset"])
	}
	if _, indexShape := sent["pagination"]; indexShape {
		t.Error("message.pagination sent; a Beckn network reads limit and offset from the message")
	}
}

func TestBecknModeAsksANetworkOnceForAllItsPacks(t *testing.T) {
	t.Parallel()

	jobs := "https://b.oan.local/schemas/job_posting_1.0/attributes.yaml"
	profiles := "https://b.oan.local/schemas/profile_1.0/attributes.yaml"
	b := network("b.oan.local", asSource)
	b.Source = &model.FederationDirection{SchemaPacks: []string{jobs, " ", profiles}}

	asker := &packAsker{}
	out := &stubSink{}
	if err := newCrawl(asker, out, b).run(context.Background()); err != nil {
		t.Fatalf("run() returned an unexpected error: %v", err)
	}

	want := []string{
		"https://b.oan.local/schemas/job_posting_1.0/context.jsonld",
		"https://b.oan.local/schemas/profile_1.0/context.jsonld",
	}
	if len(asker.asked) != 1 {
		t.Fatalf("discovers sent = %v, want one naming every pack", asker.asked)
	}
	if !slices.Equal(asker.asked[0], want) {
		t.Errorf("the discover named %v, want %v", asker.asked[0], want)
	}
}
