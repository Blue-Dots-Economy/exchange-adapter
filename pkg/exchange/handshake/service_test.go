package handshake

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func statusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func mustRequest(t *testing.T, x *exchange, direction string) RequestView {
	t.Helper()
	list, err := x.svc.Requests(context.Background(), direction, "")
	if err != nil || len(list) != 1 {
		t.Fatalf("%s %s requests: %v %v", x.id, direction, list, err)
	}
	return list[0]
}

func actions(t *testing.T, x *exchange) []string {
	t.Helper()
	ev, err := x.svc.Events(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(ev) - 1; i >= 0; i-- {
		out = append(out, ev[i].Action+":"+ev[i].Result)
	}
	return out
}

// connect sends a request from A (taker) to B (giver) for B's job postings,
// mapped onto A's profile schema.
func connect(t *testing.T, w *world) RequestView {
	t.Helper()
	maps := []Mapping{{SchemaPack: pack("b.test", "job_posting_2.0"), MapTo: pack("a.test", "job_posting_2.0"),
		Mapping: "https://a.test/mappings/b.test/job_posting_2.0.yaml"}}
	v, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{pack("b.test", "job_posting_2.0")}, maps)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return v
}

func TestFullHandshake(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	if out.State != statePending || out.DeliveredAt == "" || out.DeliveryError != "" {
		t.Fatalf("outgoing request not delivered: %+v", out)
	}
	if w.a.registry.participant("b.test") != nil {
		t.Fatal("A filed B before B approved")
	}
	in := mustRequest(t, w.b, incoming)
	if in.RequestID != out.RequestID || in.Peer != "a.test" || in.State != statePending {
		t.Fatalf("B's incoming request: %+v", in)
	}
	if w.b.registry.participant("a.test") != nil {
		t.Fatal("B admitted A before its Operator approved")
	}

	got, err := w.b.svc.Approve(ctx, "bob", in.RequestID, nil)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got.State != stateGranted || got.DeliveredAt == "" {
		t.Fatalf("approval not delivered: %+v", got)
	}
	// B: A is a requester of the granted pack.
	ea := w.b.registry.participant("a.test")
	if ea["status"] != statusActive || !reflect.DeepEqual(exchangeView(ea).Requester, []string{pack("b.test", "job_posting_2.0")}) {
		t.Fatalf("B's entry for A: %+v", ea)
	}
	// A: B is a source, with the mapping given at connect, its key filed under the kid.
	eb := w.a.registry.participant("b.test")
	v := exchangeView(eb)
	if eb["status"] != statusActive || !reflect.DeepEqual(v.Source, []string{pack("b.test", "job_posting_2.0")}) || len(v.Mappings) != 1 {
		t.Fatalf("A's entry for B: %+v", v)
	}
	if k := asRecord(eb["keys"].([]any)[0]); k["osid"] != w.b.kid {
		t.Fatalf("B's key filed as %v, want %s", k["osid"], w.b.kid)
	}
	if v.Fingerprint == "" {
		t.Fatal("no key fingerprint")
	}
	if mustRequest(t, w.a, outgoing).State != stateGranted {
		t.Fatal("A's request not marked granted")
	}
	if a := actions(t, w.a); !reflect.DeepEqual(a, []string{"connect:ok", "accepted_received:ok"}) {
		t.Fatalf("A's events: %v", a)
	}
	if b := actions(t, w.b); !reflect.DeepEqual(b, []string{"request_received:ok", "approve:ok"}) {
		t.Fatalf("B's events: %v", b)
	}
	// The answer arriving again changes nothing.
	r := w.b.registry.all(entityRequest)[0]
	if err := w.a.svc.ReceiveAccepted(ctx, []byte(r["answer"].(string))); err != nil {
		t.Fatalf("repeated answer: %v", err)
	}
}

func TestApproveSubset(t *testing.T) {
	w := newWorld(t)
	packs := []string{pack("b.test", "job_posting_2.0"), pack("b.test", "profile_1.0")}
	if _, err := w.a.svc.Connect(context.Background(), "alice", "b.test", packs, nil); err != nil {
		t.Fatal(err)
	}
	in := mustRequest(t, w.b, incoming)
	if _, err := w.b.svc.Approve(context.Background(), "bob", in.RequestID, []string{pack("b.test", "profile_1.0")}); err != nil {
		t.Fatal(err)
	}
	if got := exchangeView(w.a.registry.participant("b.test")).Source; !reflect.DeepEqual(got, []string{pack("b.test", "profile_1.0")}) {
		t.Fatalf("A copies %v, want only the granted pack", got)
	}
	if _, err := w.b.svc.Approve(context.Background(), "bob", in.RequestID, nil); statusOf(err) != http.StatusConflict {
		t.Fatalf("approving twice: %v", err)
	}
}

func TestApproveRefusesPackNotAskedFor(t *testing.T) {
	w := newWorld(t)
	out := connect(t, w)
	_, err := w.b.svc.Approve(context.Background(), "bob", out.RequestID, []string{pack("b.test", "profile_1.0")})
	if statusOf(err) != http.StatusBadRequest {
		t.Fatalf("granted a pack not asked for: %v", err)
	}
}

func TestReject(t *testing.T) {
	w := newWorld(t)
	out := connect(t, w)
	if _, err := w.b.svc.Reject(context.Background(), "bob", out.RequestID); err != nil {
		t.Fatal(err)
	}
	if mustRequest(t, w.a, outgoing).State != stateDenied || w.a.registry.participant("b.test") != nil {
		t.Fatal("A did not record the denial, or filed B")
	}
	if w.b.registry.participant("a.test") != nil {
		t.Fatal("B filed A on a rejection")
	}
}

func TestConnectChecks(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	cases := map[string]struct {
		packs []string
		maps  []Mapping
		want  int
	}{
		"no packs":           {nil, nil, http.StatusBadRequest},
		"pack not published": {[]string{pack("b.test", "other_1.0")}, nil, http.StatusBadRequest},
		"mapping target":     {[]string{pack("b.test", "job_posting_2.0")}, []Mapping{{SchemaPack: pack("b.test", "job_posting_2.0"), MapTo: pack("a.test", "nope_1.0")}}, http.StatusBadRequest},
		"mapping pack":       {[]string{pack("b.test", "job_posting_2.0")}, []Mapping{{SchemaPack: pack("b.test", "profile_1.0"), MapTo: pack("a.test", "profile_1.0")}}, http.StatusBadRequest},
		"mapping not https":  {[]string{pack("b.test", "job_posting_2.0")}, []Mapping{{SchemaPack: pack("b.test", "job_posting_2.0"), MapTo: pack("a.test", "profile_1.0"), Mapping: "http://x"}}, http.StatusBadRequest},
	}
	for name, c := range cases {
		if _, err := w.a.svc.Connect(ctx, "alice", "b.test", c.packs, c.maps); statusOf(err) != c.want {
			t.Errorf("%s: got %v, want %d", name, err, c.want)
		}
	}
	if _, err := w.a.svc.Connect(ctx, "alice", "a.test", []string{pack("a.test", "profile_1.0")}, nil); statusOf(err) != http.StatusBadRequest {
		t.Errorf("connecting to itself: %v", err)
	}
	if _, err := w.a.svc.Connect(ctx, "alice", "nobody.test", []string{"https://nobody.test/x"}, nil); statusOf(err) != http.StatusBadGateway {
		t.Errorf("unreachable peer: %v", err)
	}
	connect(t, w)
	if _, err := w.a.svc.Connect(ctx, "alice", "b.test", []string{pack("b.test", "profile_1.0")}, nil); statusOf(err) != http.StatusConflict {
		t.Errorf("second pending request: %v", err)
	}
}

func TestConnectRefusesAgeGatedTarget(t *testing.T) {
	w := newWorld(t)
	w.a.signals.gated = true
	_, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{pack("b.test", "job_posting_2.0")}, nil)
	if statusOf(err) != http.StatusBadRequest || !strings.Contains(err.Error(), "age-gated") {
		t.Fatalf("age-gated target from a source that does not age-gate: %v", err)
	}
	w.b.gated = []string{"bluedots/jobs"}
	if _, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{pack("b.test", "job_posting_2.0")}, nil); err != nil {
		t.Fatalf("source that age-gates refused: %v", err)
	}
}

func TestDeliveryFailureKeptForResend(t *testing.T) {
	w := newWorld(t)
	// B's documents stay readable; only the message to B is lost.
	sender := w.a.svc.Sender
	w.a.svc.Sender = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	out := connect(t, w)
	if out.DeliveryError == "" || out.DeliveredAt != "" {
		t.Fatalf("failed delivery not recorded: %+v", out)
	}
	if len(w.b.registry.all(entityRequest)) != 0 {
		t.Fatal("B received a request that was not delivered")
	}
	w.a.svc.Sender = sender
	got, err := w.a.svc.Resend(context.Background(), "alice", out.RequestID)
	if err != nil || got.DeliveredAt == "" || got.DeliveryError != "" {
		t.Fatalf("resend: %+v %v", got, err)
	}
	if mustRequest(t, w.b, incoming).RequestID != out.RequestID {
		t.Fatal("B did not receive the resent request")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExpiry(t *testing.T) {
	w := newWorld(t)
	out := connect(t, w)
	w.now = w.now.Add(8 * 24 * time.Hour)
	if _, err := w.b.svc.Approve(context.Background(), "bob", out.RequestID, nil); statusOf(err) != http.StatusConflict {
		t.Fatalf("approved an expired request: %v", err)
	}
	if mustRequest(t, w.b, incoming).State != stateExpired {
		t.Fatal("expired request not marked")
	}
	if mustRequest(t, w.a, outgoing).State != stateExpired {
		t.Fatal("A's expired request not marked")
	}
}

func TestReceiveRefusesBadMessages(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	doc := w.a.registry.all(entityRequest)[0]["document"].(string)

	if err := w.b.svc.ReceiveRequest(ctx, []byte(strings.Replace(doc, "job_posting_2.0", "profile_1.0", 1))); statusOf(err) != http.StatusUnauthorized {
		t.Errorf("tampered request: %v", err)
	}
	if err := w.a.svc.ReceiveRequest(ctx, []byte(doc)); statusOf(err) != http.StatusBadRequest {
		t.Errorf("request meant for another exchange: %v", err)
	}
	if err := w.b.svc.ReceiveRequest(ctx, []byte(`{"version":"1.0","type":"grant"}`)); statusOf(err) != http.StatusBadRequest {
		t.Errorf("wrong type: %v", err)
	}
	// Signed by B's key but claiming to come from A.
	forged, _ := Sign(map[string]any{"version": "1.0", "type": "request", "requestId": out.RequestID, "from": "a.test",
		"to": "b.test", "schemaPacks": []any{pack("b.test", "profile_1.0")}, "issuedAt": formatUTC(w.now),
		"expiresAt": formatUTC(w.now.Add(time.Hour))}, w.b.seed, w.b.kid)
	raw, _ := jsonText(forged)
	if err := w.b.svc.ReceiveRequest(ctx, raw); statusOf(err) != http.StatusUnauthorized {
		t.Errorf("forged sender: %v", err)
	}
	// An answer to a request never sent.
	grant, _ := Sign(map[string]any{"version": "1.0", "type": "grant", "requestId": "00000000-0000-4000-8000-000000000000",
		"from": "b.test", "to": "a.test", "schemaPacks": []any{pack("b.test", "profile_1.0")}, "decision": "granted",
		"issuedAt": formatUTC(w.now), "expiresAt": formatUTC(w.now.Add(time.Hour))}, w.b.seed, w.b.kid)
	raw, _ = jsonText(grant)
	if err := w.a.svc.ReceiveAccepted(ctx, raw); statusOf(err) != http.StatusNotFound {
		t.Errorf("answer to an unknown request: %v", err)
	}
	// Repeated request is filed once.
	if err := w.b.svc.ReceiveRequest(ctx, []byte(doc)); err != nil {
		t.Errorf("repeated request: %v", err)
	}
	if n := len(w.b.registry.all(entityRequest)); n != 1 {
		t.Errorf("B holds %d requests, want 1", n)
	}
}

func TestGrantOfPackNotAskedForRefused(t *testing.T) {
	w := newWorld(t)
	out := connect(t, w)
	grant, _ := Sign(map[string]any{"version": "1.0", "type": "grant", "requestId": out.RequestID,
		"from": "b.test", "to": "a.test", "schemaPacks": []any{pack("b.test", "profile_1.0")}, "decision": "granted",
		"issuedAt": formatUTC(w.now), "expiresAt": formatUTC(w.now.Add(time.Hour))}, w.b.seed, w.b.kid)
	raw, _ := jsonText(grant)
	if err := w.a.svc.ReceiveAccepted(context.Background(), raw); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("grant widened the request: %v", err)
	}
}

func handshaken(t *testing.T) *world {
	w := newWorld(t)
	out := connect(t, w)
	if _, err := w.b.svc.Approve(context.Background(), "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestSuspendResumeRemove(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	if err := w.a.svc.Resume(ctx, "alice", "b.test"); statusOf(err) != http.StatusConflict {
		t.Fatalf("resumed an active peer: %v", err)
	}
	n, err := w.a.svc.Suspend(ctx, "alice", "b.test")
	if err != nil || n != 2 {
		t.Fatalf("suspend: %d %v", n, err)
	}
	e := w.a.registry.participant("b.test")
	if e["status"] != statusSuspended || len(exchangeView(e).Source) != 1 {
		t.Fatalf("suspended entry: %+v", e)
	}
	if !reflect.DeepEqual(w.a.signals.purged, []string{"b.test"}) {
		t.Fatalf("purged %v", w.a.signals.purged)
	}
	if _, err := w.a.svc.Suspend(ctx, "alice", "b.test"); statusOf(err) != http.StatusConflict {
		t.Fatalf("suspended twice: %v", err)
	}
	if err := w.a.svc.Resume(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	if w.a.registry.participant("b.test")["status"] != statusActive {
		t.Fatal("not active after resume")
	}
	// B gives, copies nothing: suspending A there purges nothing.
	if _, err := w.b.svc.Suspend(ctx, "bob", "a.test"); err != nil || len(w.b.signals.purged) != 0 {
		t.Fatalf("giver-side suspend purged %v: %v", w.b.signals.purged, err)
	}
	if _, err := w.a.svc.Remove(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	if w.a.registry.participant("b.test") != nil || len(w.a.signals.purged) != 2 {
		t.Fatal("remove left the entry or did not purge")
	}
	if _, err := w.a.svc.Remove(ctx, "alice", "b.test"); statusOf(err) != http.StatusNotFound {
		t.Fatalf("removed twice: %v", err)
	}
	want := []string{"connect:ok", "accepted_received:ok", "suspend:ok", "resume:ok", "remove:ok"}
	if got := actions(t, w.a); !reflect.DeepEqual(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	ev, _ := w.a.svc.Events(ctx, "b.test")
	if ev[0].Actor != "alice" || ev[0].StatusBefore != statusActive || ev[0].StatusAfter != statusAbsent {
		t.Fatalf("remove event: %+v", ev[0])
	}
}

func TestSetMappings(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	v2 := []Mapping{{SchemaPack: pack("b.test", "job_posting_2.0"), MapTo: pack("a.test", "job_posting_2.0"),
		Mapping: "https://a.test/mappings/b.test/job_posting_2.0_v2.yaml"}}
	got, err := w.a.svc.SetMappings(ctx, "alice", "b.test", v2)
	if err != nil || !reflect.DeepEqual(got.Mappings, v2) {
		t.Fatalf("set mappings: %+v %v", got.Mappings, err)
	}
	if _, err := w.a.svc.SetMappings(ctx, "alice", "b.test", []Mapping{{SchemaPack: pack("b.test", "profile_1.0"), MapTo: pack("a.test", "profile_1.0")}}); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("mapping a pack not copied: %v", err)
	}
	if _, err := w.b.svc.SetMappings(ctx, "bob", "a.test", v2); statusOf(err) != http.StatusConflict {
		t.Fatalf("mappings on a giver-only peer: %v", err)
	}
	got, err = w.a.svc.SetMappings(ctx, "alice", "b.test", nil)
	if err != nil || len(got.Mappings) != 0 {
		t.Fatalf("clearing mappings: %+v %v", got.Mappings, err)
	}
}

func TestRegistryFailureIsRecorded(t *testing.T) {
	w := handshaken(t)
	w.a.registry.failOn = "PUT Participant"
	if _, err := w.a.svc.Suspend(context.Background(), "alice", "b.test"); err == nil {
		t.Fatal("suspend succeeded with the registry refusing")
	}
	w.a.registry.failOn = ""
	ev, _ := w.a.svc.Events(context.Background(), "b.test")
	if ev[0].Action != "suspend" || ev[0].Result != "error" || ev[0].Error == "" {
		t.Fatalf("failed suspend not recorded: %+v", ev[0])
	}
	if len(w.a.signals.purged) != 0 {
		t.Fatal("purged although the suspend failed")
	}
}

func TestExchangesList(t *testing.T) {
	w := handshaken(t)
	list, err := w.a.svc.Exchanges(context.Background())
	if err != nil || len(list) != 1 || list[0].ID != "b.test" || list[0].Name != "Exchange b.test" {
		t.Fatalf("exchanges: %+v %v", list, err)
	}
	if _, err := w.a.svc.Exchange(context.Background(), "a.test"); statusOf(err) != http.StatusNotFound {
		t.Fatalf("own entry shown as a peer: %v", err)
	}
	p, err := w.a.svc.Preview(context.Background(), "b.test")
	if err != nil || p.Fingerprint == "" || len(p.SchemaPacks) != 2 || len(p.OwnSchemas) != 2 {
		t.Fatalf("preview: %+v %v", p, err)
	}
}
