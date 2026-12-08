package sink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

func TestSearchPublishSendsThePageWithTheKey(t *testing.T) {
	t.Parallel()

	var body, key, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, key, path = string(raw), r.Header.Get("x-api-key"), r.URL.Path
		_, _ = w.Write([]byte(`{"accepted":1,"unchanged":0,"deleted":2,"rejected":[{"item_id":"x","reason":"NOT_LIVE"}]}`))
	}))
	defer srv.Close()

	res, err := NewSearchPublisher(srv.URL+"/", "adapter-key", time.Second).Publish(context.Background(), SearchPublish{
		SourceExchangeID: "b", SyncRunID: "r", TTLSeconds: 3600,
		Scope: model.ItemScope{Network: "blue_dot", Domain: "provider", ItemType: "job_posting_1.0"}, Complete: true,
	})
	if err != nil {
		t.Fatalf("Publish() returned an unexpected error: %v", err)
	}
	if path != "/v1/publish" || key != "adapter-key" {
		t.Errorf("called %s with key %q", path, key)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(body), &sent)
	if records, ok := sent["records"].([]any); !ok || len(records) != 0 || sent["complete"] != true {
		t.Errorf("body = %s, want records [] and complete true", body)
	}
	if scope := sent["scope"].(map[string]any); scope["item_type"] != "job_posting_1.0" {
		t.Errorf("scope = %v", scope)
	}
	if res.Accepted != 1 || res.Deleted != 2 || len(res.Rejected) != 1 {
		t.Errorf("result = %+v", res)
	}
}

func TestSearchPublishRefusalIsAnError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"FORBIDDEN_CALLER"}`))
	}))
	defer srv.Close()

	_, err := NewSearchPublisher(srv.URL, "k", time.Second).Publish(context.Background(), SearchPublish{})
	if err == nil || !strings.Contains(err.Error(), "FORBIDDEN_CALLER") {
		t.Errorf("err = %v, want the refusal", err)
	}
}
