package handshake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Registry entities this package reads and writes.
const (
	entityParticipant = "Participant"
	entityRequest     = "HandshakeRequest"
	entityEvent       = "HandshakeEvent"
)

// Record is one registry entry as the registry returns it, os* fields included.
type Record = map[string]any

// Registry is this exchange's Sunbird RC registry. Writes succeed only when the
// registry answers params.status SUCCESSFUL, as handshake.py's Registry checks.
type Registry struct {
	URL    string // base URL, without /api/v1
	Client *http.Client
}

func (r *Registry) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Search returns the entries of entity matching filters.
func (r *Registry) Search(ctx context.Context, entity string, filters map[string]any) ([]Record, error) {
	if filters == nil {
		filters = map[string]any{}
	}
	body, err := r.do(ctx, http.MethodPost, entity+"/search", map[string]any{"filters": filters})
	if err != nil {
		return nil, err
	}
	var rows []Record
	if err := json.Unmarshal(body, &rows); err == nil {
		return rows, nil
	}
	var wrapped struct {
		Data []Record `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapped); err != nil {
		return nil, fmt.Errorf("registry search %s: unreadable answer", entity)
	}
	return wrapped.Data, nil
}

// One returns the single entry of entity where field equals value, or nil.
func (r *Registry) One(ctx context.Context, entity, field, value string) (Record, error) {
	rows, err := r.Search(ctx, entity, map[string]any{field: map[string]any{"eq": value}})
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// Create adds an entry.
func (r *Registry) Create(ctx context.Context, entity string, rec Record) error {
	return r.write(ctx, http.MethodPost, entity, rec)
}

// Update replaces an entry's fields. Top-level os* fields are left out; nested
// records keep their osid, so the registry updates them in place.
func (r *Registry) Update(ctx context.Context, entity string, rec Record) error {
	osid, _ := rec["osid"].(string)
	if osid == "" {
		return fmt.Errorf("registry update of %s: entry has no osid", entity)
	}
	body := Record{}
	for k, v := range rec {
		if !strings.HasPrefix(k, "os") {
			body[k] = v
		}
	}
	// A peer's schema checks are read back decoded; written back as they
	// were read, the registry would file them as nested records (R2.7).
	if v, ok := body[fieldSchemaChecks]; ok && entity == entityParticipant {
		body[fieldSchemaChecks] = checksText(v)
	}
	return r.write(ctx, http.MethodPut, entity+"/"+osid, body)
}

// Delete removes an entry.
func (r *Registry) Delete(ctx context.Context, entity, osid string) error {
	return r.write(ctx, http.MethodDelete, entity+"/"+osid, nil)
}

func (r *Registry) write(ctx context.Context, method, path string, rec Record) error {
	var payload any
	if rec != nil {
		payload = rec
	}
	body, err := r.do(ctx, method, path, payload)
	if err != nil {
		return err
	}
	var answer struct {
		Params struct {
			Status string `json:"status"`
			Errmsg string `json:"errmsg"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.Params.Status != "SUCCESSFUL" {
		msg := answer.Params.Errmsg
		if msg == "" {
			msg = truncate(string(body), 200)
		}
		return fmt.Errorf("registry %s %s failed: %s", method, path, msg)
	}
	return nil
}

func (r *Registry) do(ctx context.Context, method, path string, payload any) ([]byte, error) {
	var reader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	where := strings.TrimRight(r.URL, "/") + "/api/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, where, reader)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("reaching the registry at %s: %w", r.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("reading the registry's answer: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("registry %s %s returned %d: %s", method, path, resp.StatusCode, truncate(string(body), 200))
	}
	return body, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
