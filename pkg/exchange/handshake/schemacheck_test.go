package handshake

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// checkWorld is a.test copying b.test's job_posting_2.0 straight into its own
// job_posting_2.0, with a schema check on each sync.
type checkWorld struct {
	*world
	pack    string
	network model.AdmittedNetwork
}

func schemaBytes(t *testing.T, v map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newCheckWorld(t *testing.T) *checkWorld {
	t.Helper()
	w := newWorld(t)
	pack := pack("b.test", "job_posting_2.0")
	w.b.files = map[string][]byte{pack: schemaBytes(t, schemaOf(map[string]any{
		"title":  map[string]any{"type": "string"},
		"salary": map[string]any{"type": "number"},
	}))}
	w.a.signals.body = map[string]map[string]any{"job_posting_2.0": schemaOf(map[string]any{
		"title": map[string]any{"type": "string"},
	})}
	if err := w.a.svc.Registry.Create(context.Background(), entityParticipant, Record{
		"participantId": "b.test", "name": "Exchange b.test", "type": "node", "status": statusActive,
		"federationRole": Record{directionSource: Record{"schemaPacks": []any{pack}}},
	}); err != nil {
		t.Fatal(err)
	}
	return &checkWorld{world: w, pack: pack, network: model.AdmittedNetwork{ID: "b.test",
		Agreement: model.Agreement{Source: &model.FederationDirection{SchemaPacks: []string{pack}}}}}
}

func (cw *checkWorld) gate(t *testing.T) map[string]bool {
	t.Helper()
	hold, err := cw.a.svc.Gate(context.Background(), cw.network)
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	return hold
}

func (cw *checkWorld) check(t *testing.T) SchemaCheckView {
	t.Helper()
	v, err := cw.a.svc.Exchange(context.Background(), "b.test")
	if err != nil || len(v.SchemaChecks) != 1 {
		t.Fatalf("schema checks: %+v %v", v.SchemaChecks, err)
	}
	return v.SchemaChecks[0]
}

func (cw *checkWorld) actions(t *testing.T) []string {
	t.Helper()
	ev, err := cw.a.svc.Events(context.Background(), "b.test")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(ev) - 1; i >= 0; i-- {
		out = append(out, ev[i].Action)
	}
	return out
}

func TestSchemaCheckNonBreakingChangeSyncsOn(t *testing.T) {
	cw := newCheckWorld(t)
	ctx := context.Background()
	if hold := cw.gate(t); len(hold) != 0 {
		t.Fatalf("first run held %v", hold)
	}
	if c := cw.check(t); c.State != checkOK || c.CheckedAt == "" {
		t.Fatalf("baseline: %+v", c)
	}

	// An optional field added on their side: synced, tested on the run, kept.
	cw.b.files[cw.pack] = schemaBytes(t, schemaOf(map[string]any{
		"title": map[string]any{"type": "string"}, "salary": map[string]any{"type": "number"},
		"remote": map[string]any{"type": "boolean"},
	}))
	if hold := cw.gate(t); len(hold) != 0 {
		t.Fatalf("a non-breaking change held %v", hold)
	}
	if paused := cw.a.svc.Report(ctx, "b.test", cw.pack, 100, 5); paused {
		t.Fatal("5 % failures paused the pack")
	}
	if got := cw.actions(t); len(got) != 1 || got[0] != "schema_changed" {
		t.Fatalf("events: %v", got)
	}
	ev, _ := cw.a.svc.Events(ctx, "b.test")
	if !strings.Contains(ev[0].Detail, `"remote"`) || ev[0].Actor != ActorSync {
		t.Fatalf("schema_changed detail: %+v", ev[0])
	}
	// The new schema is the last good one: the next run is quiet.
	if hold := cw.gate(t); len(hold) != 0 {
		t.Fatalf("held after the change was kept: %v", hold)
	}
	if cw.a.svc.Report(ctx, "b.test", cw.pack, 100, 0) || len(cw.actions(t)) != 1 {
		t.Fatalf("a quiet run recorded: %v", cw.actions(t))
	}
}

func TestSchemaCheckBreakingChangePauses(t *testing.T) {
	cw := newCheckWorld(t)
	ctx := context.Background()
	cw.gate(t)

	// title, which our schema has, is removed: copied as it is, so it breaks.
	cw.b.files[cw.pack] = schemaBytes(t, schemaOf(map[string]any{"salary": map[string]any{"type": "number"}}))
	if hold := cw.gate(t); !hold[cw.pack] {
		t.Fatalf("a breaking change did not hold the pack: %v", hold)
	}
	c := cw.check(t)
	if c.State != checkPaused || c.Reason != reasonSchema || c.Diff == nil || c.Diff.Theirs == nil ||
		len(c.Diff.Theirs.Removed) != 1 || c.Diff.Theirs.Removed[0] != "title" || len(c.Breaking) != 1 {
		t.Fatalf("paused check: %+v", c)
	}
	ev, _ := cw.a.svc.Events(ctx, "b.test")
	if len(ev) != 1 || ev[0].Action != "sync_paused" || !strings.Contains(ev[0].Detail, "removed title") {
		t.Fatalf("pause not recorded: %+v", ev)
	}
	// Still paused on the next run, with no new event.
	if hold := cw.gate(t); !hold[cw.pack] || len(cw.actions(t)) != 1 {
		t.Fatalf("second run: %v %v", hold, cw.actions(t))
	}

	// Resumed: the new schema is accepted and the pack syncs again.
	v, err := cw.a.svc.ResumePack(ctx, "admin@a.test", "b.test", cw.pack)
	if err != nil || v.SchemaChecks[0].State != checkOK {
		t.Fatalf("resume: %+v %v", v.SchemaChecks, err)
	}
	if hold := cw.gate(t); len(hold) != 0 {
		t.Fatalf("held after resume: %v", hold)
	}
	if got := cw.actions(t); len(got) != 2 || got[1] != "sync_resumed" {
		t.Fatalf("events: %v", got)
	}
	if _, err := cw.a.svc.ResumePack(ctx, "admin@a.test", "b.test", cw.pack); statusOf(err) != http.StatusConflict {
		t.Fatalf("resuming a pack that is not paused: %v", err)
	}
}

func TestSchemaCheckRequiredFieldOnOurSidePauses(t *testing.T) {
	cw := newCheckWorld(t)
	cw.gate(t)
	cw.a.signals.body["job_posting_2.0"] = schemaOf(map[string]any{
		"title": map[string]any{"type": "string"}, "grade": map[string]any{"type": "string"},
	}, "grade")
	if hold := cw.gate(t); !hold[cw.pack] {
		t.Fatalf("a field we now require did not pause: %v", hold)
	}
	if c := cw.check(t); c.Diff.Ours == nil || len(c.Diff.Ours.RequiredAdded) != 1 || c.Diff.Theirs != nil {
		t.Fatalf("diff: %+v", c.Diff)
	}
}

func TestSchemaCheckFailuresPause(t *testing.T) {
	cw := newCheckWorld(t)
	ctx := context.Background()
	cw.gate(t)
	if !cw.a.svc.Report(ctx, "b.test", cw.pack, 100, 6) {
		t.Fatal("6 % failures did not pause")
	}
	c := cw.check(t)
	if c.State != checkPaused || c.Reason != reasonFailures || c.Seen != 100 || c.Failed != 6 {
		t.Fatalf("check: %+v", c)
	}
	if hold := cw.gate(t); !hold[cw.pack] {
		t.Fatal("a pack paused on failures still syncs")
	}
	if cw.a.svc.Report(ctx, "b.test", cw.pack, 0, 0) {
		t.Fatal("an empty run paused")
	}
	// Saving its mapping resumes it, for the next run to test.
	cw.a.svc.resumePaused(ctx, "admin@a.test", "b.test", []string{cw.pack})
	if c := cw.check(t); c.State != checkOK {
		t.Fatalf("mapping save did not resume: %+v", c)
	}
}

func TestSchemaCheckUnsignedFileIsHeldNotPaused(t *testing.T) {
	cw := newCheckWorld(t)
	cw.gate(t)
	cw.b.served = map[string][]byte{cw.pack: []byte(`{"title":"swapped"}`)}
	cw.b.files[cw.pack] = schemaBytes(t, schemaOf(map[string]any{"title": map[string]any{"type": "string"}}))
	if hold := cw.gate(t); !hold[cw.pack] {
		t.Fatalf("a file that is not the one signed was used: %v", hold)
	}
	if c := cw.check(t); c.State != checkOK {
		t.Fatalf("an unreadable schema paused the pack: %+v", c)
	}
}

func TestSchemaCheckNewerVersionIsAlertedOnce(t *testing.T) {
	cw := newCheckWorld(t)
	cw.gate(t)
	newer := pack("b.test", "job_posting_3.0")
	cw.b.packs = append(cw.b.packs, newer)
	cw.gate(t)
	cw.gate(t)
	ev, _ := cw.a.svc.Events(context.Background(), "b.test")
	if len(ev) != 1 || ev[0].Action != "schema_changed" || len(ev[0].SchemaPacks) != 1 || ev[0].SchemaPacks[0] != newer {
		t.Fatalf("newer version: %+v", ev)
	}
	if c := cw.check(t); len(c.NewerPacks) != 1 || c.State != checkOK {
		t.Fatalf("check: %+v", c)
	}
	// Withdrawn by the other exchange: the note goes, with no new event.
	cw.b.packs = cw.b.packs[:len(cw.b.packs)-1]
	cw.gate(t)
	if c := cw.check(t); len(c.NewerPacks) != 0 {
		t.Fatalf("a withdrawn version is still noted: %+v", c.NewerPacks)
	}
	if got := cw.actions(t); len(got) != 1 {
		t.Fatalf("events: %v", got)
	}
}

func TestSchemaCheckGateFailsWhenPeerUnreachable(t *testing.T) {
	cw := newCheckWorld(t)
	cw.rt.down["b.test"] = true
	if _, err := cw.a.svc.Gate(context.Background(), cw.network); err == nil {
		t.Fatal("gate passed without the peer's descriptor")
	}
}

func TestSchemaCheckResumeRoute(t *testing.T) {
	cw := newCheckWorld(t)
	cw.gate(t)
	cw.b.files[cw.pack] = schemaBytes(t, schemaOf(map[string]any{}))
	cw.gate(t)
	h := OperatorRoutes(cw.a.svc, "/exchange/v1/operator")
	rec := doJSON(t, h, http.MethodPost, "/exchange/v1/operator/exchanges/b.test/packs/resume", `{"schemaPack":"`+cw.pack+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"ok"`) {
		t.Fatalf("resume route: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodPost, "/exchange/v1/operator/exchanges/b.test/packs/resume", `{"schemaPack":"`+cw.pack+`"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("resume of a running pack: %d %s", rec.Code, rec.Body.String())
	}
}

func doJSON(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// The registry hands the checks back decoded, as a list, though they are
// written as JSON text. A pause must still hold on the next run, and any
// other write of the entry must keep them as text.
func TestSchemaCheckReadBackAsAListByTheRegistry(t *testing.T) {
	cw := newCheckWorld(t)
	ctx := context.Background()
	cw.gate(t)
	if !cw.a.svc.Report(ctx, "b.test", cw.pack, 4, 1) {
		t.Fatal("25 % failures did not pause")
	}
	decode := func() {
		cw.a.registry.mu.Lock()
		defer cw.a.registry.mu.Unlock()
		for _, e := range cw.a.registry.entries[entityParticipant] {
			if text, ok := e[fieldSchemaChecks].(string); ok {
				var list []any
				if err := json.Unmarshal([]byte(text), &list); err != nil {
					t.Fatal(err)
				}
				e[fieldSchemaChecks] = list
			}
		}
	}
	decode()
	if hold := cw.gate(t); !hold[cw.pack] {
		t.Fatalf("a pause read back as a list did not hold: %v", hold)
	}
	if got := cw.actions(t); len(got) != 1 {
		t.Fatalf("paused again: %v", got)
	}
	// Another write of the entry (suspend) stores the checks as text again.
	decode()
	if _, err := cw.a.svc.Suspend(ctx, "admin@a.test", "b.test"); err != nil {
		t.Fatal(err)
	}
	if _, isText := cw.a.registry.participant("b.test")[fieldSchemaChecks].(string); !isText {
		t.Fatalf("suspend wrote the checks back as %T", cw.a.registry.participant("b.test")[fieldSchemaChecks])
	}
	if c := cw.check(t); c.State != checkPaused {
		t.Fatalf("check after suspend: %+v", c)
	}
}
