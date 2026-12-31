package handshake

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestSyncStartsASyncOfAnActiveSource(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	var asked []string
	w.a.svc.SyncNow = func(id string) error { asked = append(asked, id); return nil }

	if err := w.a.svc.Sync(ctx, "alice", "b.test"); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if !reflect.DeepEqual(asked, []string{"b.test"}) {
		t.Fatalf("synced %v, want b.test", asked)
	}
	if got := actions(t, w.a); got[len(got)-1] != "sync:ok" {
		t.Fatalf("events %v, want a sync recorded", got)
	}
}

func TestSyncRefusals(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	w.a.svc.SyncNow = func(string) error { return ErrSyncBusy }
	w.b.svc.SyncNow = func(string) error { return nil }

	if code, _ := codeOf(w.a.svc.Sync(ctx, "alice", "b.test")); code != "SYNC_RUNNING" {
		t.Errorf("busy: %s, want SYNC_RUNNING", code)
	}
	if got := actions(t, w.a); got[len(got)-1] != "sync:error" {
		t.Errorf("events %v, want the refused sync recorded", got)
	}
	if err := w.a.svc.Sync(ctx, "alice", "nobody.test"); statusOf(err) != http.StatusNotFound {
		t.Errorf("unknown exchange: %v", err)
	}
	// B gives, copies nothing from A: there is nothing to sync.
	if err := w.b.svc.Sync(ctx, "bob", "a.test"); statusOf(err) != http.StatusConflict {
		t.Errorf("giver side: %v", err)
	}
	if _, err := w.a.svc.Suspend(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	if err := w.a.svc.Sync(ctx, "alice", "b.test"); statusOf(err) != http.StatusConflict {
		t.Errorf("suspended: %v", err)
	}
	if err := w.a.svc.Resume(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	w.a.svc.SyncNow = nil
	if code, _ := codeOf(w.a.svc.Sync(ctx, "alice", "b.test")); code != "SYNC_OFF" {
		t.Errorf("no crawler: %s, want SYNC_OFF", code)
	}
	w.a.svc.SyncNow = func(string) error { return ErrSyncOff }
	if code, _ := codeOf(w.a.svc.Sync(ctx, "alice", "b.test")); code != "SYNC_OFF" {
		t.Errorf("syncing off: %s, want SYNC_OFF", code)
	}
	w.a.svc.SyncNow = func(string) error { return errors.New("crawler stopped") }
	if err := w.a.svc.Sync(ctx, "alice", "b.test"); statusOf(err) != http.StatusServiceUnavailable {
		t.Errorf("crawler stopped: %v", err)
	}
}

func TestSyncRoute(t *testing.T) {
	w := handshaken(t)
	w.a.svc.SyncNow = func(string) error { return nil }
	m := newTokenMaker(t)
	api := m.auth.Middleware(OperatorRoutes(w.a.svc, "/exchange/v1/operator/"))
	r := httptest.NewRequest("POST", "/exchange/v1/operator/exchanges/b.test/sync", strings.NewReader(""))
	r.Header.Set("Authorization", "Bearer "+m.token(t, nil))
	r.Header.Set(ActorHeader, "admin@exchange.test")
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, r)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"status":"started"`) {
		t.Fatalf("sync route: %d %s", rec.Code, rec.Body.String())
	}
}
