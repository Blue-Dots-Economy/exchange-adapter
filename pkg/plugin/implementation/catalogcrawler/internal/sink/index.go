package sink

// search.go — publishing another exchange's records to this exchange's
// the discover index (POST /v1/publish), a page per call.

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
	searchPublishPath    = "/v1/publish"
	searchAPIKeyHeader   = "x-api-key"
	maxSearchAnswerBytes = 1 << 20
	indexErrorBodyPrefix = 300
)

// IndexPublish is one discover index publish call. Records is never nil, so an
// empty page is sent as [] rather than null.
type IndexPublish struct {
	SourceExchangeID string            `json:"sourceExchangeId"`
	SyncRunID        string            `json:"syncRunId"`
	TTLSeconds       int               `json:"ttlSeconds"`
	Scope            model.ItemScope   `json:"scope"`
	Records          []json.RawMessage `json:"records"`
	Complete         bool              `json:"complete"`
}

// IndexRejection is one record the discover index did not store, and why.
type IndexRejection struct {
	ItemID string `json:"item_id"`
	Reason string `json:"reason"`
	// Fields lists what made a record SCHEMA_INVALID, as "<path>: <reason>".
	Fields []string `json:"fields,omitempty"`
}

// IndexResult is the discover index's answer to a publish.
type IndexResult struct {
	Accepted  int              `json:"accepted"`
	Unchanged int              `json:"unchanged"`
	Deleted   int              `json:"deleted"`
	Rejected  []IndexRejection `json:"rejected"`
}

// IndexPublisher publishes to one discover index with the Adapter's key.
type IndexPublisher struct {
	url    string
	apiKey string
	client *http.Client
}

// NewIndexPublisher builds a publisher for the discover index at baseURL.
func NewIndexPublisher(baseURL, apiKey string, timeout time.Duration) *IndexPublisher {
	return &IndexPublisher{
		url:    strings.TrimRight(baseURL, "/") + searchPublishPath,
		apiKey: apiKey,
		client: &http.Client{Timeout: timeout},
	}
}

// Publish sends one page. Any answer but 200 is an error: the caller stops the
// walk, so a run that could not store a page never sends complete.
func (p *IndexPublisher) Publish(ctx context.Context, req IndexPublish) (IndexResult, error) {
	if req.Records == nil {
		req.Records = []json.RawMessage{}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return IndexResult{}, fmt.Errorf("discover index publish: building the body: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return IndexResult{}, fmt.Errorf("discover index publish: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(searchAPIKeyHeader, p.apiKey)

	res, err := p.client.Do(httpReq)
	if err != nil {
		return IndexResult{}, fmt.Errorf("discover index publish: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSearchAnswerBytes))
	if err != nil {
		return IndexResult{}, fmt.Errorf("discover index publish: reading the answer: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return IndexResult{}, fmt.Errorf("discover index publish answered %s: %.*s", res.Status, indexErrorBodyPrefix, raw)
	}
	var result IndexResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return IndexResult{}, fmt.Errorf("discover index publish: unreadable answer: %w", err)
	}
	return result, nil
}
