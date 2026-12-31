package handshake

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func jobPack(id string) string     { return pack(id, "job_posting_2.0") }
func profilePack(id string) string { return pack(id, "profile_1.0") }

func codeOf(err error) (string, []string) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, e.Packs
	}
	return "", nil
}

func requestOf(t *testing.T, x *exchange, id string) RequestView {
	t.Helper()
	list, err := x.svc.Requests(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.RequestID == id {
			return r
		}
	}
	t.Fatalf("%s holds no request %s", x.id, id)
	return RequestView{}
}

func connectProfile(t *testing.T, w *world) RequestView {
	t.Helper()
	v, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{profilePack("b.test")}, nil)
	if err != nil {
		t.Fatalf("connect profile: %v", err)
	}
	return v
}

// ---- Q2: one relationship per exchange ----------------------------------------

func TestConnectRefusesPacksAlreadyGranted(t *testing.T) {
	w := handshaken(t) // A copies B's job postings
	ctx := context.Background()
	for _, suspended := range []bool{false, true} {
		if suspended {
			if _, err := w.a.svc.Suspend(ctx, "alice", "b.test"); err != nil {
				t.Fatal(err)
			}
		}
		_, err := w.a.svc.Connect(ctx, "alice", "b.test", []string{jobPack("b.test"), profilePack("b.test")}, nil)
		code, packs := codeOf(err)
		if statusOf(err) != http.StatusConflict || code != "PACKS_ALREADY_GRANTED" || !reflect.DeepEqual(packs, []string{jobPack("b.test")}) {
			t.Fatalf("suspended=%v: got %v (%s %v)", suspended, err, code, packs)
		}
	}
	if len(w.b.registry.all(entityRequest)) != 1 {
		t.Fatal("a refused connect filed a request")
	}
}

func TestConnectRefusesWhileRequestPending(t *testing.T) {
	w := newWorld(t)
	out := connect(t, w)
	_, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{profilePack("b.test")}, nil)
	code, packs := codeOf(err)
	if statusOf(err) != http.StatusConflict || code != "REQUEST_PENDING" || !reflect.DeepEqual(packs, out.SchemaPacks) {
		t.Fatalf("got %v (%s %v)", err, code, packs)
	}
	// A pending request that has expired no longer blocks.
	w.now = w.now.Add(8 * 24 * 3600 * 1e9)
	if _, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{profilePack("b.test")}, nil); err != nil {
		t.Fatalf("connect after the pending one expired: %v", err)
	}
}

func TestNewPacksAreAddedWithoutDisturbingGranted(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	before := exchangeView(w.a.registry.participant("b.test"))
	out := connectProfile(t, w)
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatalf("approve: %v", err)
	}
	both := []string{jobPack("b.test"), profilePack("b.test")}
	a := exchangeView(w.a.registry.participant("b.test"))
	if !reflect.DeepEqual(a.Source, both) {
		t.Fatalf("A copies %v, want %v", a.Source, both)
	}
	if !reflect.DeepEqual(a.Mappings, before.Mappings) || len(a.Mappings) != 1 {
		t.Fatalf("mappings changed: %+v, was %+v", a.Mappings, before.Mappings)
	}
	if got := exchangeView(w.b.registry.participant("a.test")).Requester; !reflect.DeepEqual(got, both) {
		t.Fatalf("B grants %v, want %v", got, both)
	}
	if st := w.a.registry.participant("b.test")["status"]; st != statusActive {
		t.Fatalf("status %v", st)
	}
}

func TestNewPacksKeepASuspension(t *testing.T) {
	w := handshaken(t)
	ctx := context.Background()
	if _, err := w.a.svc.Suspend(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	out := connectProfile(t, w)
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	e := w.a.registry.participant("b.test")
	if e["status"] != statusSuspended || len(exchangeView(e).Source) != 2 {
		t.Fatalf("A's entry for B: %v %+v", e["status"], exchangeView(e))
	}
}

func TestPreviewConnection(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	none := ConnectionView{Status: "none", GrantedPacks: []string{}, PendingPacks: []string{}}
	v, err := w.a.svc.Preview(ctx, "b.test")
	if err != nil || !reflect.DeepEqual(v.Connection, none) {
		t.Fatalf("before: %+v %v", v.Connection, err)
	}
	out := connect(t, w)
	v, _ = w.a.svc.Preview(ctx, "b.test")
	want := ConnectionView{Status: "none", GrantedPacks: []string{}, PendingRequestID: out.RequestID, PendingPacks: []string{jobPack("b.test")}}
	if !reflect.DeepEqual(v.Connection, want) {
		t.Fatalf("pending: %+v", v.Connection)
	}
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	v, _ = w.a.svc.Preview(ctx, "b.test")
	want = ConnectionView{Status: "active", GrantedPacks: []string{jobPack("b.test")}, PendingPacks: []string{}}
	if !reflect.DeepEqual(v.Connection, want) {
		t.Fatalf("active: %+v", v.Connection)
	}
	if _, err := w.a.svc.Suspend(ctx, "alice", "b.test"); err != nil {
		t.Fatal(err)
	}
	connectProfile(t, w)
	v, _ = w.a.svc.Preview(ctx, "b.test")
	if v.Connection.Status != "suspended" || len(v.Connection.GrantedPacks) != 1 || len(v.Connection.PendingPacks) != 1 || v.Connection.PendingRequestID == "" {
		t.Fatalf("suspended with a pending request: %+v", v.Connection)
	}
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), `"connection":{"status":"suspended","grantedPacks":[`) {
		t.Fatalf("JSON shape: %s", raw)
	}
}

// ---- Q3: edit the mappings of a pending request --------------------------------

func TestSetRequestMappings(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	v2 := []Mapping{{SchemaPack: jobPack("b.test"), MapTo: jobPack("a.test"), Mapping: "https://a.test/mappings/b.test/v2.yaml"}}
	got, err := w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID, v2)
	if err != nil || !reflect.DeepEqual(got.Mappings, v2) || got.State != statePending {
		t.Fatalf("edit: %+v %v", got, err)
	}
	if !reflect.DeepEqual(requestOf(t, w.a, out.RequestID).Mappings, v2) {
		t.Fatal("not stored")
	}
	if a := actions(t, w.a); !reflect.DeepEqual(a, []string{"connect:ok", "mappings:ok"}) {
		t.Fatalf("events: %v", a)
	}
	if len(requestOf(t, w.b, out.RequestID).Mappings) != 0 {
		t.Fatal("the other exchange was told the mappings")
	}
	// Same item rules as connect.
	bad := map[string][]Mapping{
		"pack not asked": {{SchemaPack: profilePack("b.test"), MapTo: profilePack("a.test")}},
		"foreign target": {{SchemaPack: jobPack("b.test"), MapTo: jobPack("c.test")}},
		"http url":       {{SchemaPack: jobPack("b.test"), MapTo: jobPack("a.test"), Mapping: "http://x/y"}},
	}
	for name, m := range bad {
		if _, err := w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID, m); statusOf(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID, []Mapping{{SchemaPack: jobPack("b.test"), MapTo: jobPack("a.test"), Content: "required: ["}})
	if code, _ := codeOf(err); statusOf(err) != http.StatusBadRequest || code != "MAPPING_INVALID" {
		t.Errorf("content that does not check: %v", err)
	}
	if !reflect.DeepEqual(requestOf(t, w.a, out.RequestID).Mappings, v2) {
		t.Fatal("a refused edit changed the mappings")
	}
	// The stored mappings are what the answer applies.
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	if got := exchangeView(w.a.registry.participant("b.test")).Mappings; !reflect.DeepEqual(got, v2) {
		t.Fatalf("applied %+v, want %+v", got, v2)
	}
}

func TestSetRequestMappingsSavesContent(t *testing.T) {
	w := newWorld(t)
	publisherOf(t, w.a)
	out := connect(t, w)
	got, err := w.a.svc.SetRequestMappings(context.Background(), "alice", out.RequestID,
		[]Mapping{{SchemaPack: jobPack("b.test"), MapTo: jobPack("a.test"), Content: goodYAML}})
	if err != nil || len(got.Mappings) != 1 || !strings.HasPrefix(got.Mappings[0].Mapping, "https://a.test/mappings/b.test/") {
		t.Fatalf("content edit: %+v %v", got.Mappings, err)
	}
	if got.Mappings[0].Content != "" {
		t.Fatal("content kept in the request")
	}
	files, _ := os.ReadDir(w.a.svc.Publisher.Dir + "/mappings/b.test")
	if len(files) != 1 {
		t.Fatalf("files saved: %v", files)
	}
}

func TestRequestMapping(t *testing.T) {
	w := newWorld(t)
	publisherOf(t, w.a)
	ctx := context.Background()
	out := connect(t, w)
	bPack, aPack := jobPack("b.test"), jobPack("a.test")
	if _, err := w.a.svc.RequestMapping(ctx, out.RequestID, ""); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("no pack: %v", err)
	}
	if _, err := w.a.svc.RequestMapping(ctx, "nope", bPack); statusOf(err) != http.StatusNotFound {
		t.Fatalf("unknown request: %v", err)
	}
	if _, err := w.a.svc.RequestMapping(ctx, "11111111-1111-4111-8111-111111111111", bPack); statusOf(err) != http.StatusNotFound {
		t.Fatalf("absent request: %v", err)
	}
	// Saved content is read back from the volume.
	if _, err := w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID,
		[]Mapping{{SchemaPack: bPack, MapTo: aPack, Content: goodYAML}}); err != nil {
		t.Fatal(err)
	}
	mv, err := w.a.svc.RequestMapping(ctx, out.RequestID, bPack)
	if err != nil || mv.Content != goodYAML || mv.Format != "yaml" || mv.MapTo != aPack ||
		!strings.HasPrefix(mv.URL, "https://a.test/mappings/b.test/") {
		t.Fatalf("read back: %+v %v", mv, err)
	}
	if _, err := w.a.svc.RequestMapping(ctx, out.RequestID, profilePack("b.test")); statusOf(err) != http.StatusNotFound {
		t.Fatalf("no mapping for the pack: %v", err)
	}
	// A mapping at a URL that cannot be fetched.
	if _, err := w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID,
		[]Mapping{{SchemaPack: bPack, MapTo: aPack, Mapping: "https://c.test/m.yaml"}}); err != nil {
		t.Fatal(err)
	}
	w.rt.down["c.test"] = true
	if _, err := w.a.svc.RequestMapping(ctx, out.RequestID, bPack); statusOf(err) != http.StatusBadGateway {
		t.Fatalf("unreachable: %v", err)
	}
}

func TestSetRequestMappingsPendingOnly(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	m := []Mapping{{SchemaPack: jobPack("b.test"), MapTo: jobPack("a.test")}}
	out := connect(t, w)
	in := mustRequest(t, w.b, incoming)
	check := func(name string, err error) {
		t.Helper()
		if code, _ := codeOf(err); statusOf(err) != http.StatusConflict || code != "NOT_PENDING" {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := w.b.svc.SetRequestMappings(ctx, "bob", in.RequestID, m)
	check("incoming request", err)
	if _, err := w.a.svc.SetRequestMappings(ctx, "alice", "00000000-0000-4000-8000-000000000000", m); statusOf(err) != http.StatusNotFound {
		t.Errorf("unknown request: %v", err)
	}
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	_, err = w.a.svc.SetRequestMappings(ctx, "alice", out.RequestID, m)
	check("granted", err)

	w2 := newWorld(t)
	o2 := connect(t, w2)
	if _, err := w2.a.svc.Withdraw(ctx, "alice", o2.RequestID); err != nil {
		t.Fatal(err)
	}
	_, err = w2.a.svc.SetRequestMappings(ctx, "alice", o2.RequestID, m)
	check("withdrawn", err)

	w3 := newWorld(t)
	o3 := connect(t, w3)
	w3.now = w3.now.Add(8 * 24 * 3600 * 1e9)
	_, err = w3.a.svc.SetRequestMappings(ctx, "alice", o3.RequestID, m)
	check("expired", err)
}

// ---- Q4: withdraw ----------------------------------------------------------------

func TestWithdraw(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	got, err := w.a.svc.Withdraw(ctx, "alice", out.RequestID)
	if err != nil || got.State != stateWithdrawn || got.DeliveredAt == "" || got.DeliveryError != "" {
		t.Fatalf("withdraw: %+v %v", got, err)
	}
	if in := requestOf(t, w.b, out.RequestID); in.State != stateWithdrawn {
		t.Fatalf("B's request: %+v", in)
	}
	if a := actions(t, w.a); !reflect.DeepEqual(a, []string{"connect:ok", "withdraw:ok"}) {
		t.Fatalf("A's events: %v", a)
	}
	if b := actions(t, w.b); !reflect.DeepEqual(b, []string{"request_received:ok", "withdrawn_received:ok"}) {
		t.Fatalf("B's events: %v", b)
	}
	evs, _ := w.a.svc.Events(ctx, "")
	if evs[0].Actor != "alice" || evs[0].Action != "withdraw" || evs[0].RequestID != out.RequestID {
		t.Fatalf("withdraw event: %+v", evs[0])
	}
	if evs, _ := w.b.svc.Events(ctx, ""); evs[0].Actor != ActorPeer {
		t.Fatalf("withdrawn_received actor: %+v", evs[0])
	}
	// B can no longer answer it.
	for name, fn := range map[string]func() error{
		"approve": func() error { _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); return err },
		"reject":  func() error { _, err := w.b.svc.Reject(ctx, "bob", out.RequestID); return err },
	} {
		err := fn()
		if code, _ := codeOf(err); statusOf(err) != http.StatusConflict || code != "NOT_PENDING" {
			t.Errorf("%s after withdraw: %v", name, err)
		}
	}
	if w.b.registry.participant("a.test") != nil {
		t.Fatal("B admitted A")
	}
	// Withdrawing again, and a new request for the same packs, after the first.
	_, err = w.a.svc.Withdraw(ctx, "alice", out.RequestID)
	if code, _ := codeOf(err); code != "NOT_PENDING" {
		t.Fatalf("withdraw twice: %v", err)
	}
	if _, err := w.a.svc.Connect(ctx, "alice", "b.test", []string{jobPack("b.test")}, nil); err != nil {
		t.Fatalf("new request after withdrawing: %v", err)
	}
}

func TestWithdrawNotPending(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	in := mustRequest(t, w.b, incoming)
	if _, err := w.b.svc.Withdraw(ctx, "bob", in.RequestID); statusOf(err) != http.StatusConflict {
		t.Fatalf("withdrawing an incoming request: %v", err)
	}
	if _, err := w.a.svc.Withdraw(ctx, "alice", "00000000-0000-4000-8000-000000000000"); statusOf(err) != http.StatusNotFound {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	_, err := w.a.svc.Withdraw(ctx, "alice", out.RequestID)
	if code, _ := codeOf(err); statusOf(err) != http.StatusConflict || code != "NOT_PENDING" {
		t.Fatalf("withdrawing a granted request: %v", err)
	}
	if mustRequest(t, w.a, outgoing).State != stateGranted {
		t.Fatal("state changed")
	}
}

func TestWithdrawUndeliveredThenResend(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	w.rt.down["b.test"] = true
	got, err := w.a.svc.Withdraw(ctx, "alice", out.RequestID)
	if err != nil || got.State != stateWithdrawn || got.DeliveredAt != "" || got.DeliveryError == "" {
		t.Fatalf("undelivered withdraw: %+v %v", got, err)
	}
	if requestOf(t, w.b, out.RequestID).State != statePending {
		t.Fatal("B withdrew a request it was not told about")
	}
	w.rt.down["b.test"] = false
	got, err = w.a.svc.Resend(ctx, "alice", out.RequestID)
	if err != nil || got.State != stateWithdrawn || got.DeliveredAt == "" || got.DeliveryError != "" {
		t.Fatalf("resend: %+v %v", got, err)
	}
	if requestOf(t, w.b, out.RequestID).State != stateWithdrawn {
		t.Fatal("B not told by the resend")
	}
	// Sent once more, B accepts it again.
	if got, err = w.a.svc.Resend(ctx, "alice", out.RequestID); err != nil || got.DeliveryError != "" {
		t.Fatalf("second resend: %+v %v", got, err)
	}
	if n := len(w.b.registry.all(entityRequest)); n != 1 {
		t.Fatalf("B holds %d requests", n)
	}
}

func TestAcceptedAfterWithdrawRefused(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	out := connect(t, w)
	// B answers while A is unreachable, then A withdraws (B refuses it: already granted).
	orig := w.rt.hosts["a.test"]
	w.rt.hosts["a.test"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/handshake/accepted") {
			http.Error(rw, "refused", http.StatusBadRequest)
			return
		}
		orig.ServeHTTP(rw, r)
	})
	if got, err := w.b.svc.Approve(ctx, "bob", out.RequestID, nil); err != nil || got.DeliveryError == "" {
		t.Fatalf("approve: %+v %v", got, err)
	}
	w.rt.hosts["a.test"] = orig
	if _, err := w.a.svc.Withdraw(ctx, "alice", out.RequestID); err != nil {
		t.Fatal(err)
	}
	answer, _ := w.b.registry.all(entityRequest)[0]["answer"].(string)
	err := w.a.svc.ReceiveAccepted(ctx, []byte(answer))
	if statusOf(err) != http.StatusConflict {
		t.Fatalf("accepted after withdraw: %v", err)
	}
	if mustRequest(t, w.a, outgoing).State != stateWithdrawn || w.a.registry.participant("b.test") != nil {
		t.Fatal("the grant was applied to a withdrawn request")
	}
}

func TestReceiveWithdrawnChecks(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	send := func(from *exchange, requestID, to string) []byte {
		msg := Message{Type: typeWithdrawn, RequestID: requestID, From: from.id, To: to, IssuedAt: w.clock()}
		doc, err := from.svc.sign(ctx, msg.document())
		if err != nil {
			t.Fatal(err)
		}
		return []byte(doc)
	}
	const unknown = "00000000-0000-4000-8000-000000000000"
	if err := w.b.svc.ReceiveWithdrawn(ctx, send(w.a, unknown, "b.test")); statusOf(err) != http.StatusConflict {
		t.Errorf("unknown request: %v", err)
	}
	// A request B sent to A is not one A can withdraw for B.
	out, err := w.b.svc.Connect(ctx, "bob", "a.test", []string{jobPack("a.test")}, []Mapping{{SchemaPack: jobPack("a.test"), MapTo: jobPack("b.test")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.b.svc.ReceiveWithdrawn(ctx, send(w.a, out.RequestID, "b.test")); statusOf(err) != http.StatusConflict {
		t.Errorf("request B sent: %v", err)
	}
	if mustRequest(t, w.b, outgoing).State != statePending {
		t.Fatal("changed")
	}
	// Bad signature, wrong addressee, wrong type.
	good := send(w.b, out.RequestID, "a.test")
	var doc map[string]any
	_ = json.Unmarshal(good, &doc)
	doc["requestId"] = "11111111-1111-4111-8111-111111111111"
	tampered, _ := json.Marshal(doc)
	if err := w.a.svc.ReceiveWithdrawn(ctx, tampered); statusOf(err) != http.StatusUnauthorized {
		t.Errorf("tampered: %v", err)
	}
	if err := w.a.svc.ReceiveWithdrawn(ctx, send(w.b, out.RequestID, "c.test")); statusOf(err) != http.StatusBadRequest {
		t.Errorf("wrong addressee: %v", err)
	}
	if err := w.a.svc.ReceiveRequest(ctx, good); statusOf(err) != http.StatusBadRequest {
		t.Errorf("withdrawn body taken as a request: %v", err)
	}
	// Withdrawing an already answered request is refused.
	in := mustRequest(t, w.a, incoming)
	if _, err := w.a.svc.Reject(ctx, "alice", in.RequestID); err != nil {
		t.Fatal(err)
	}
	if err := w.a.svc.ReceiveWithdrawn(ctx, good); statusOf(err) != http.StatusConflict {
		t.Errorf("withdrawn after rejected: %v", err)
	}
	// The body names the request and nothing more.
	if _, has := doc["schemaPacks"]; has || doc["type"] != "withdrawn" || doc["requestId"] != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("body: %v", doc)
	}
}

// ---- HTTP ------------------------------------------------------------------------

func TestRequestRoutes(t *testing.T) {
	w := newWorld(t)
	op := OperatorRoutes(w.a.svc, "/exchange/v1/operator/")
	call := func(method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		op.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	out := connect(t, w)
	code, body := call("POST", "/exchange/v1/operator/exchanges", `{"domain":"b.test","schemaPacks":["`+profilePack("b.test")+`"]}`)
	if code != 409 || body["error"] != "REQUEST_PENDING" || !reflect.DeepEqual(body["packs"], []any{jobPack("b.test")}) {
		t.Fatalf("pending: %d %v", code, body)
	}
	code, body = call("PUT", "/exchange/v1/operator/requests/"+out.RequestID+"/mappings",
		`{"mappings":[{"schemaPack":"`+jobPack("b.test")+`","mapTo":"`+jobPack("a.test")+`","mapping":"https://a.test/m.yaml"}]}`)
	if code != 200 || body["state"] != "pending" || len(body["mappings"].([]any)) != 1 {
		t.Fatalf("edit: %d %v", code, body)
	}
	code, body = call("POST", "/exchange/v1/operator/requests/"+out.RequestID+"/withdraw", "")
	if code != 200 || body["state"] != "withdrawn" || body["deliveredAt"] == nil {
		t.Fatalf("withdraw: %d %v", code, body)
	}
	code, body = call("POST", "/exchange/v1/operator/requests/"+out.RequestID+"/withdraw", "")
	if code != 409 || body["error"] != "NOT_PENDING" {
		t.Fatalf("withdraw again: %d %v", code, body)
	}
	code, body = call("PUT", "/exchange/v1/operator/requests/"+out.RequestID+"/mappings", `{"mappings":[]}`)
	if code != 409 || body["error"] != "NOT_PENDING" {
		t.Fatalf("edit withdrawn: %d %v", code, body)
	}
	code, body = call("POST", "/exchange/v1/operator/exchanges/preview", `{"domain":"b.test"}`)
	if code != 200 || asRecord(body["connection"])["status"] != "none" {
		t.Fatalf("preview: %d %v", code, body)
	}

	// The receiving route.
	hs := HandshakeRoutes(w.b.svc, "/exchange/v1/handshake/")
	o2 := connectProfile(t, w)
	if _, err := w.a.svc.Withdraw(context.Background(), "alice", o2.RequestID); err != nil {
		t.Fatal(err)
	}
	doc := w.a.registry.all(entityRequest)
	var answer string
	for _, r := range doc {
		if r["requestId"] == o2.RequestID {
			answer, _ = r["answer"].(string)
		}
	}
	rec := httptest.NewRecorder()
	hs.ServeHTTP(rec, httptest.NewRequest("POST", "/exchange/v1/handshake/withdrawn", strings.NewReader(answer)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("withdrawn route: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	hs.ServeHTTP(rec, httptest.NewRequest("POST", "/exchange/v1/handshake/withdrawn", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body: %d", rec.Code)
	}
}

// ---- registry schemas -------------------------------------------------------------

func enumOf(t *testing.T, file, def, prop string) []string {
	t.Helper()
	raw, err := os.ReadFile("../../../deploy/exchange/registry/schemas/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Definitions map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Definitions[def].Properties[prop].Enum
}

func TestRegistrySchemaEnums(t *testing.T) {
	has := func(list []string, want ...string) bool {
		set := setOf(list)
		for _, w := range want {
			if !set[w] {
				return false
			}
		}
		return true
	}
	if got := enumOf(t, "HandshakeRequest.json", "HandshakeRequest", "state"); !has(got, stateWithdrawn, statePending, stateGranted, stateDenied, stateExpired) {
		t.Errorf("HandshakeRequest.state: %v", got)
	}
	if got := enumOf(t, "HandshakeEvent.json", "HandshakeEvent", "action"); !has(got, "withdraw", "withdrawn_received", "mappings", "resend", "sync") {
		t.Errorf("HandshakeEvent.action: %v", got)
	}
}
