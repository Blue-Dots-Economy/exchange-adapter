package sink

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// fakeToken is a token source that counts how often it was dropped.
type fakeToken struct {
	value   string
	dropped int
}

func (f *fakeToken) Bearer(context.Context) (string, error) {
	return "Bearer " + f.value + strconv.Itoa(f.dropped), nil
}
func (f *fakeToken) Forget() { f.dropped++ }

func TestSearchPublishDropsARejectedTokenAndSendsTheSamePageOnce(t *testing.T) {
	t.Parallel()

	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if len(auths) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"accepted":0,"unchanged":0,"deleted":0,"rejected":[]}`))
	}))
	defer srv.Close()

	tok := &fakeToken{value: "t"}
	if _, err := NewSearchPublisher(srv.URL, tok, time.Second).Publish(context.Background(), SearchPublish{}); err != nil {
		t.Fatalf("Publish() = %v, want the repeat with a fresh token to succeed", err)
	}
	if tok.dropped != 1 || len(auths) != 2 || auths[0] == auths[1] {
		t.Errorf("dropped %d times, sent %v", tok.dropped, auths)
	}
}

func TestSearchPublishWithoutATokenSendsNothing(t *testing.T) {
	t.Parallel()

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	_, err := NewSearchPublisher(srv.URL, failingToken{}, time.Second).Publish(context.Background(), SearchPublish{})
	if err == nil || called {
		t.Errorf("err = %v, called = %v; want an error and no request", err, called)
	}
}

type failingToken struct{}

func (failingToken) Bearer(context.Context) (string, error) { return "", errors.New("issuer down") }
func (failingToken) Forget()                                {}

func TestSearchPublishSendsThePageWithTheToken(t *testing.T) {
	t.Parallel()

	var body, auth, apiKey, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, auth, apiKey, path = string(raw), r.Header.Get("Authorization"), r.Header.Get("x-api-key"), r.URL.Path
		_, _ = w.Write([]byte(`{"accepted":1,"unchanged":0,"deleted":2,"rejected":[{"item_id":"x","reason":"NOT_LIVE"}]}`))
	}))
	defer srv.Close()

	res, err := NewSearchPublisher(srv.URL+"/", &fakeToken{value: "adapter-token"}, time.Second).Publish(context.Background(), SearchPublish{
		SourceExchangeID: "b", SyncRunID: "r", TTLSeconds: 3600,
		Scope: model.ItemScope{Network: "blue_dot", Domain: "provider", ItemType: "job_posting_1.0"}, Complete: true,
	})
	if err != nil {
		t.Fatalf("Publish() returned an unexpected error: %v", err)
	}
	if path != "/v1/publish" || auth != "Bearer adapter-token0" {
		t.Errorf("called %s with Authorization %q", path, auth)
	}
	if apiKey != "" {
		t.Errorf("x-api-key %q was sent; the Adapter authenticates with its token only", apiKey)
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

	_, err := NewSearchPublisher(srv.URL, &fakeToken{value: "k"}, time.Second).Publish(context.Background(), SearchPublish{})
	if err == nil || !strings.Contains(err.Error(), "FORBIDDEN_CALLER") {
		t.Errorf("err = %v, want the refusal", err)
	}
}

func TestSearchPublishTooLargeIsMarked(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	defer srv.Close()
	_, err := NewSearchPublisher(srv.URL, &fakeToken{value: "k"}, time.Second).Publish(context.Background(), SearchPublish{})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Publish() error = %v, want ErrTooLarge", err)
	}
}
