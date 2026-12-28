package actionentry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const updateStatusPath = "/api/v1/action/update-status"

// TokenSource is the Adapter's Keycloak token for signals-dpg (A-1): one
// cached client-credentials token, replaced before it expires.
type TokenSource interface {
	Bearer(ctx context.Context) (string, error)
	// Forget drops the held token, after signals-dpg rejected it.
	Forget()
}

// statusUpdate is B's answer for A's copy row (C102).
type statusUpdate struct {
	ActionID     string
	Peer         string
	ActionStatus string // B's status, or "failed"
	UpdateCount  int
	ErrorCode    string // only with failed
	Message      string // only with failed
}

// applyStatus writes B's answer to A's copy row through update-status, with the
// Adapter's token (W8, C102). It is idempotent on signals-dpg's side (an older
// update count is ignored), so a rejected token is dropped and the call made
// once more.
func (h *Handler) applyStatus(ctx context.Context, u statusUpdate) error {
	exchange := map[string]any{"peer": u.Peer, "update_count": u.UpdateCount}
	entry := map[string]any{"action_id": u.ActionID, "action_status": u.ActionStatus, "exchange": exchange}
	if u.ErrorCode != "" {
		exchange["error_code"] = u.ErrorCode
		entry["remarks"] = u.Message
	}
	body, err := json.Marshal([]any{entry})
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		bearer, err := h.token.Bearer(ctx)
		if err != nil {
			return fmt.Errorf("no token for signals-dpg: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.upstream+updateStatusPath, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", bearer)
		res, err := h.upstreamClient.Do(req)
		if err != nil {
			return fmt.Errorf("signals-dpg could not be reached: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes))
		_ = res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized && attempt == 0 {
			h.token.Forget()
			continue
		}
		if res.StatusCode < 200 || res.StatusCode > 299 {
			return fmt.Errorf("update-status answered %d", res.StatusCode)
		}
		return updateRefusal(raw)
	}
}

// updateRefusal reads the bulk envelope update-status answers with: a 2xx can
// still carry an entry it refused (for example NOT_EXCHANGE_ROW).
func updateRefusal(raw []byte) error {
	var envelope struct {
		Results []struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil
	}
	for _, r := range envelope.Results {
		if r.Status == "error" {
			return fmt.Errorf("update-status refused the entry: %s", r.Error)
		}
	}
	return nil
}
