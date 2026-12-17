package sink

// search.go — publishing another exchange's records to this exchange's
// signals-search (POST /v1/publish), a page per call.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

const (
	searchPublishPath     = "/v1/publish"
	searchAPIKeyHeader    = "x-api-key"
	maxSearchAnswerBytes  = 1 << 20
	searchErrorBodyPrefix = 300
)

// SearchPublish is one signals-search publish call. Records is never nil, so an
// empty page is sent as [] rather than null.
type SearchPublish struct {
	SourceExchangeID string            `json:"sourceExchangeId"`
	SyncRunID        string            `json:"syncRunId"`
	TTLSeconds       int               `json:"ttlSeconds"`
	Scope            model.ItemScope   `json:"scope"`
	Records          []json.RawMessage `json:"records"`
	Complete         bool              `json:"complete"`
}

// SearchRejection is one record signals-search did not store, and why.
type SearchRejection struct {
	ItemID string `json:"item_id"`
	Reason string `json:"reason"`
	// Fields lists what made a record SCHEMA_INVALID, as "<path>: <reason>".
	Fields []string `json:"fields,omitempty"`
}

// SearchResult is signals-search's answer to a publish.
type SearchResult struct {
	Accepted  int               `json:"accepted"`
	Unchanged int               `json:"unchanged"`
	Deleted   int               `json:"deleted"`
	Rejected  []SearchRejection `json:"rejected"`
}

// SearchPublisher publishes to one signals-search with the Adapter's key.
type SearchPublisher struct {
	url    string
	apiKey string
	client *http.Client
}

// NewSearchPublisher builds a publisher for the signals-search at baseURL.
func NewSearchPublisher(baseURL, apiKey string, timeout time.Duration) *SearchPublisher {
	return &SearchPublisher{
		url:    strings.TrimRight(baseURL, "/") + searchPublishPath,
		apiKey: apiKey,
		client: &http.Client{Timeout: timeout},
	}
}

// Publish sends one page. Any answer but 200 is an error: the caller stops the
// walk, so a run that could not store a page never sends complete.
func (p *SearchPublisher) Publish(ctx context.Context, req SearchPublish) (SearchResult, error) {
	if req.Records == nil {
		req.Records = []json.RawMessage{}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: building the body: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(searchAPIKeyHeader, p.apiKey)

	res, err := p.client.Do(httpReq)
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSearchAnswerBytes))
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: reading the answer: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return SearchResult{}, fmt.Errorf("signals-search publish answered %s: %.*s", res.Status, searchErrorBodyPrefix, raw)
	}
	var result SearchResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: unreadable answer: %w", err)
	}
	return result, nil
}
