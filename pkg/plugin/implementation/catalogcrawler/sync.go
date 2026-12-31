package catalogcrawler

// sync.go — the /crawl/sync sub-endpoint: sync one admitted exchange now,
// whether or not it is due. Internal, unsigned, like /crawl/trigger.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/log"
)

// What SyncNow answers when it cannot start a sync.
var (
	ErrSyncOff     = errors.New("syncing other exchanges is not enabled (federationEnabled)")
	ErrSyncBusy    = errors.New("a sync is already running; try again when it ends")
	ErrSyncStopped = errors.New("the crawler is not running")
)

// syncNower is what /crawl/sync needs from the Crawler.
type syncNower interface {
	SyncNow(exchangeID string) error
}

// SyncNow starts a sync of one exchange in the background, on the scheduler's
// lifecycle. Refused while another pass runs, so passes never overlap.
func (c *crawlerImpl) SyncNow(exchangeID string) error {
	if c.crawl == nil {
		return ErrSyncOff
	}
	if !c.crawl.claimNow() {
		return ErrSyncBusy
	}
	started := c.sched.RunOnce(func(ctx context.Context) {
		defer c.crawl.release()
		if err := c.crawl.pass(ctx, exchangeID); err != nil {
			c.log.ErrorContext(ctx, "catalogcrawler: on-demand sync failed", "networkId", exchangeID, "error", err)
		}
	})
	if !started {
		c.crawl.release()
		return ErrSyncStopped
	}
	return nil
}

// UseSchemaGuard has each sync check the schemas behind an exchange's agreed
// packs first (R2.7). A crawler that does not sync other exchanges ignores it.
func (c *crawlerImpl) UseSchemaGuard(g SchemaGuard) {
	if c.crawl != nil {
		c.crawl.guard = g
	}
}

type syncRequest struct {
	ExchangeID string `json:"exchangeId"`
}

// newSyncHandler serves POST /crawl/sync {"exchangeId": "…"}: 202 started,
// 400 no id, 404 syncing off, 409 a pass is running.
func newSyncHandler(syncer syncNower) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		reply := func(status int, body map[string]string) {
			w.WriteHeader(status)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				log.Errorf(r.Context(), err, "crawl sync: failed to encode the answer")
			}
		}
		if r.Method != http.MethodPost {
			reply(http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		var req syncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ExchangeID) == "" {
			reply(http.StatusBadRequest, map[string]string{"error": "exchangeId is required"})
			return
		}
		id := strings.TrimSpace(req.ExchangeID)
		if syncer == nil {
			reply(http.StatusNotFound, map[string]string{"error": ErrSyncOff.Error()})
			return
		}
		switch err := syncer.SyncNow(id); {
		case errors.Is(err, ErrSyncOff):
			reply(http.StatusNotFound, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrSyncBusy):
			reply(http.StatusConflict, map[string]string{"error": err.Error()})
		case err != nil:
			reply(http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		default:
			reply(http.StatusAccepted, map[string]string{"exchangeId": id, "status": "started"})
		}
	})
}
