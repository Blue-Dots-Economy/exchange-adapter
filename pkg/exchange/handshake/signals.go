package handshake

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A network, domain or item type as a URL path segment.
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ItemSchema is one item schema of this exchange's network config.
type ItemSchema struct {
	Network, Domain, ItemType string
	AgeGated                  bool
}

func (s ItemSchema) scope() [3]string { return [3]string{s.Network, s.Domain, s.ItemType} }

// PackURL is the schema pack URL this exchange publishes for s.
func (s ItemSchema) PackURL(exchangeID string) string {
	return fmt.Sprintf("https://%s/schemas/%s/%s/%s/attributes.yaml", exchangeID, s.Network, s.Domain, s.ItemType)
}

// packScope returns (network, domain, item type) of a Blue Dots pack URL
// (https://<exchange>/schemas/<network>/<domain>/<item_type>/...).
func packScope(pack string) ([3]string, bool) {
	u, err := url.Parse(pack)
	if err != nil {
		return [3]string{}, false
	}
	_, rest, found := strings.Cut(u.Path, "/schemas/")
	if !found {
		return [3]string{}, false
	}
	var segs []string
	for _, p := range strings.Split(rest, "/") {
		if p != "" {
			segs = append(segs, p)
		}
	}
	if len(segs) < 3 {
		return [3]string{}, false
	}
	for _, s := range segs[:3] {
		if !segmentPattern.MatchString(s) {
			return [3]string{}, false
		}
	}
	return [3]string{segs[0], segs[1], segs[2]}, true
}

// Signals reads this exchange's item schemas from signals-dpg and deletes
// copied records in signals-search.
type Signals struct {
	APIURL       string
	SearchURL    string
	SearchAPIKey string
	Client       *http.Client
}

func (s *Signals) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// ItemSchemas returns every item schema of this exchange's network, served or
// not, from GET /api/v1/network/schemas, as bluedots.py's network_item_schemas.
// A domain is age-gated unless its guardian_consent_required is false.
func (s *Signals) ItemSchemas(ctx context.Context) ([]ItemSchema, error) {
	where := strings.TrimRight(s.APIURL, "/") + "/api/v1/network/schemas"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", where, err)
	}
	defer resp.Body.Close()
	var body []map[string]any
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned %d", where, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("GET %s: unreadable answer: %w", where, err)
	}
	gated := map[[2]string]bool{}
	for _, e := range body {
		cfg, ok := e["schema"].(map[string]any)
		if e["kind"] != "network_config" || !ok {
			continue
		}
		network, _ := e["network"].(string)
		if network == "" {
			network, _ = cfg["id"].(string)
		}
		domains, _ := cfg["domains"].([]any)
		for _, d := range domains {
			dm, ok := d.(map[string]any)
			if !ok {
				continue
			}
			id, _ := dm["id"].(string)
			gated[[2]string{network, id}] = dm["guardian_consent_required"] != false
		}
	}
	var out []ItemSchema
	for _, e := range body {
		if e["kind"] != "domain_item_schema" {
			continue
		}
		n, _ := e["network"].(string)
		d, _ := e["domain"].(string)
		t, _ := e["item_type"].(string)
		if !segmentPattern.MatchString(n) || !segmentPattern.MatchString(d) || !segmentPattern.MatchString(t) {
			return nil, fmt.Errorf("signals names an item schema %s/%s/%s that cannot be a URL path", n, d, t)
		}
		ag, known := gated[[2]string{n, d}]
		out = append(out, ItemSchema{Network: n, Domain: d, ItemType: t, AgeGated: ag || !known})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].scope(), out[j].scope()
		return strings.Join(a[:], "/") < strings.Join(b[:], "/")
	})
	return out, nil
}

// Purge deletes the records copied from exchangeID and returns how many.
// Only signals-search answers {deleted: <int>}; anything else deleted nothing.
func (s *Signals) Purge(ctx context.Context, exchangeID string) (int, error) {
	base := strings.TrimRight(s.SearchURL, "/")
	where := base + "/v1/exchanges/" + url.PathEscape(exchangeID) + "/records"
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, where, nil)
	if err != nil {
		return 0, err
	}
	if s.SearchAPIKey != "" {
		req.Header.Set("x-api-key", s.SearchAPIKey)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return 0, fmt.Errorf("purge of %s: %w", exchangeID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, fmt.Errorf("purge of %s in signals-search returned %d", exchangeID, resp.StatusCode)
	}
	var answer struct {
		Deleted *int `json:"deleted"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer); err != nil || answer.Deleted == nil {
		return 0, fmt.Errorf("purge of %s: %s did not answer as signals-search does, so nothing was deleted", exchangeID, base)
	}
	return *answer.Deleted, nil
}
