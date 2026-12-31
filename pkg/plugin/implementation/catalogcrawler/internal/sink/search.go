package sink

// search.go — publishing another exchange's records to this exchange's
// signals-search (POST /v1/publish), a page per call.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

const (
	searchPublishPath     = "/v1/publish"
	maxSearchAnswerBytes  = 1 << 20
	searchErrorBodyPrefix = 300
)

// ErrTooLarge is signals-search refusing a page as larger than it accepts (413).
var ErrTooLarge = errors.New("page too large for signals-search")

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

// TokenSource is the Adapter's Keycloak token for signals-search (R2.1-R2.3,
// A-1): one cached client-credentials token, replaced before it expires.
type TokenSource interface {
	Bearer(ctx context.Context) (string, error)
	// Forget drops the held token, after signals-search rejected it.
	Forget()
}

// SearchPublisher publishes to one signals-search with the Adapter's token.
type SearchPublisher struct {
	url    string
	token  TokenSource
	client *http.Client
}

// NewSearchPublisher builds a publisher for the signals-search at baseURL.
func NewSearchPublisher(baseURL string, token TokenSource, timeout time.Duration) *SearchPublisher {
	return &SearchPublisher{
		url:    strings.TrimRight(baseURL, "/") + searchPublishPath,
		token:  token,
		client: &http.Client{Timeout: timeout},
	}
}

// post sends one page. A 401 means signals-search does not trust the token held
// (rotated, or revoked): it is dropped and the page sent once more with a
// fresh one.
func (p *SearchPublisher) post(ctx context.Context, body []byte) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		bearer, err := p.token.Bearer(ctx)
		if err != nil {
			return nil, fmt.Errorf("no token for signals-search: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", bearer)
		res, err := p.client.Do(req)
		if err != nil {
			return nil, err
		}
		if res.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return res, nil
		}
		_ = res.Body.Close()
		p.token.Forget()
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
	res, err := p.post(ctx, body)
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSearchAnswerBytes))
	if err != nil {
		return SearchResult{}, fmt.Errorf("signals-search publish: reading the answer: %w", err)
	}
	if res.StatusCode == http.StatusRequestEntityTooLarge {
		return SearchResult{}, fmt.Errorf("signals-search publish answered %s: %w", res.Status, ErrTooLarge)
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
