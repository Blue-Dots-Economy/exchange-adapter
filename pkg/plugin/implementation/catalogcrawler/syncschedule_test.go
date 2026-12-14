package catalogcrawler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn/catalog-core/pkg/catalog/crawlmanager"
)

func withTTL(id string, ttl time.Duration) model.AdmittedNetwork {
	n := network(id, asSource)
	n.ProjectionTTL = ttl
	return n
}

func TestEachExchangeHasItsOwnIntervalCappedByItsTtl(t *testing.T) {
	t.Parallel()

	c := &networkCrawl{refresh: 15 * time.Minute, refreshBy: map[string]time.Duration{"fast.local": 5 * time.Minute}, log: quietLog()}
	for name, tc := range map[string]struct {
		network    model.AdmittedNetwork
		want       time.Duration
		wantCapped bool
	}{
		"default":           {withTTL("plain.local", 24*time.Hour), 15 * time.Minute, false},
		"own setting":       {withTTL("fast.local", 24*time.Hour), 5 * time.Minute, false},
		"capped by its ttl": {withTTL("short.local", 20*time.Minute), 10 * time.Minute, true},
	} {
		got, capped := c.refreshFor(tc.network)
		if got != tc.want || capped != tc.wantCapped {
			t.Errorf("%s: refreshFor() = %s, %v; want %s, %v", name, got, capped, tc.want, tc.wantCapped)
		}
	}
}

func TestAnExchangeIsSyncedOnlyWhenItsIntervalHasPassed(t *testing.T) {
	t.Parallel()

	c := &networkCrawl{refresh: 10 * time.Minute, log: quietLog()}
	n := withTTL("b.local", 24*time.Hour)
	now := time.Now()
	if !c.due(n, now) {
		t.Error("never synced, but not due")
	}
	c.markSynced(n.ID, now)
	if c.due(n, now.Add(5*time.Minute)) {
		t.Error("due halfway through its interval")
	}
	if !c.due(n, now.Add(10*time.Minute-time.Second)) {
		t.Error("not due on a tick landing a moment early")
	}
}

func TestTheNextPassIsDueAtTheShortestInterval(t *testing.T) {
	t.Parallel()

	c := &networkCrawl{refresh: 15 * time.Minute, refreshBy: map[string]time.Duration{"x": 12 * time.Minute}, log: quietLog()}
	if got := c.gate([]model.AdmittedNetwork{withTTL("a", 24*time.Hour), withTTL("b", 8*time.Minute)}); got != 4*time.Minute {
		t.Errorf("gate = %s, want 4m (b's capped interval)", got)
	}
	if got := c.gate(nil); got != 12*time.Minute {
		t.Errorf("gate with no exchanges = %s, want the shortest configured, 12m", got)
	}
}

// countingAsker counts discovers per exchange.
type countingAsker struct{ byID map[string]*atomic.Int32 }

func (a countingAsker) discover(_ context.Context, network model.AdmittedNetwork, _ string,
	_ func([]json.RawMessage) error) error {
	a.byID[network.ID].Add(1)
	return nil
}

func TestAPassSkipsExchangesNotDueAndRunNowSyncsOnlyTheOneAsked(t *testing.T) {
	t.Parallel()

	asker := countingAsker{byID: map[string]*atomic.Int32{"a.local": {}, "b.local": {}}}
	crawl := newCrawl(asker, &stubSink{}, withTTL("a.local", 24*time.Hour), withTTL("b.local", 24*time.Hour))
	crawl.refresh = time.Hour

	_ = crawl.run(context.Background())
	_ = crawl.run(context.Background())
	if a, b := asker.byID["a.local"].Load(), asker.byID["b.local"].Load(); a != 1 || b != 1 {
		t.Fatalf("after two passes a=%d b=%d, want each synced once in its hour", a, b)
	}
	_ = crawl.pass(context.Background(), "b.local")
	if a, b := asker.byID["a.local"].Load(), asker.byID["b.local"].Load(); a != 1 || b != 2 {
		t.Errorf("after run-now for b: a=%d b=%d, want only b again", a, b)
	}
}

func TestRefreshPerExchangeSettingsAreRead(t *testing.T) {
	t.Parallel()

	config := federationOn()
	config["federationRefresh.exchange-b.local"] = "600"
	cfg, err := federationConfigFrom(config)
	if err != nil || cfg.refreshBy["exchange-b.local"] != 10*time.Minute {
		t.Fatalf("federationConfigFrom() = %v, %v; want exchange-b.local every 10m", cfg.refreshBy, err)
	}
	config["federationRefresh.exchange-c.local"] = "soon"
	if _, err := federationConfigFrom(config); err == nil {
		t.Error("a non-number interval was accepted")
	}
}

type stubSyncer struct{ err error }

func (s stubSyncer) SyncNow(string) error { return s.err }

func TestTheSyncEndpointAnswers(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		syncer syncNower
		method string
		body   string
		want   int
	}{
		"started":  {stubSyncer{}, http.MethodPost, `{"exchangeId":"b.local"}`, http.StatusAccepted},
		"busy":     {stubSyncer{errSyncBusy}, http.MethodPost, `{"exchangeId":"b.local"}`, http.StatusConflict},
		"off":      {stubSyncer{errSyncOff}, http.MethodPost, `{"exchangeId":"b.local"}`, http.StatusNotFound},
		"no crawl": {nil, http.MethodPost, `{"exchangeId":"b.local"}`, http.StatusNotFound},
		"no id":    {stubSyncer{}, http.MethodPost, `{}`, http.StatusBadRequest},
		"stopped":  {stubSyncer{errSyncStopped}, http.MethodPost, `{"exchangeId":"b.local"}`, http.StatusServiceUnavailable},
		"get":      {stubSyncer{}, http.MethodGet, ``, http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		newSyncHandler(tc.syncer).ServeHTTP(rec, httptest.NewRequest(tc.method, "/crawl/sync", strings.NewReader(tc.body)))
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestRunNowIsRefusedWhilePassRuns(t *testing.T) {
	t.Parallel()

	c := &crawlerImpl{crawl: &networkCrawl{log: quietLog()}, sched: NewScheduler(crawlmanager.Params{}, SchedulerConfig{}, quietLog())}
	c.crawl.running = true
	if err := c.SyncNow("b.local"); !errors.Is(err, errSyncBusy) {
		t.Errorf("SyncNow() = %v, want errSyncBusy", err)
	}
	c.crawl.running = false
	if err := c.SyncNow("b.local"); !errors.Is(err, errSyncStopped) {
		t.Errorf("SyncNow() on a stopped scheduler = %v, want errSyncStopped", err)
	}
	if c.crawl.running {
		t.Error("a refused run-now left the pass claimed")
	}
	if err := (&crawlerImpl{}).SyncNow("b.local"); !errors.Is(err, errSyncOff) {
		t.Errorf("SyncNow() with federation off = %v, want errSyncOff", err)
	}
}

// The schedule counts wall time. Go's monotonic reading stops while the host
// sleeps, so a schedule kept on it waits out the pause before syncing again,
// while the copies it should renew expire on wall time.
func TestTheScheduleKeepsWallTime(t *testing.T) {
	t.Parallel()

	c := &networkCrawl{refresh: time.Minute, log: quietLog()}
	c.markSynced("b.local", time.Now())
	if strings.Contains(c.lastSynced["b.local"].String(), "m=") {
		t.Errorf("lastSynced keeps a monotonic reading: %s", c.lastSynced["b.local"])
	}

	d := newDueEvery(time.Minute, time.Now)
	d.due()
	if strings.Contains(d.last.String(), "m=") {
		t.Errorf("the tick gate keeps a monotonic reading: %s", d.last)
	}
}

// changingRegistry answers with whatever agreement is current, as the registry
// does after an admit.
type changingRegistry struct {
	mu      sync.Mutex
	network model.AdmittedNetwork
}

func (r *changingRegistry) AdmittedNetworks(context.Context) ([]model.AdmittedNetwork, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return []model.AdmittedNetwork{r.network}, nil
}

func TestAnOnDemandSyncReadsTheAgreementAsItIsNow(t *testing.T) {
	t.Parallel()

	old := "https://b.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"
	updated := "https://b.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml"
	b := network("b.local", asSource)
	b.Source = &model.FederationDirection{SchemaPacks: []string{old}}
	registry := &changingRegistry{network: b}
	asker := &packAsker{}
	crawl := newCrawl(asker, &stubSink{})
	crawl.registry = registry

	_ = crawl.pass(context.Background(), "b.local")
	// An admit replaces the agreement; the next on-demand sync must use it
	// without waiting for the timer refresh (R1.9 W4).
	registry.mu.Lock()
	registry.network.Source = &model.FederationDirection{SchemaPacks: []string{updated}}
	registry.mu.Unlock()
	_ = crawl.pass(context.Background(), "b.local")

	if len(asker.asked) != 2 {
		t.Fatalf("discovers sent = %v, want one per sync", asker.asked)
	}
	if want := "https://b.local/schemas/blue_dot/provider/job_posting_2.0/context.jsonld"; asker.asked[1][0] != want {
		t.Errorf("second sync named %v, want the new pack %s", asker.asked[1], want)
	}
}
