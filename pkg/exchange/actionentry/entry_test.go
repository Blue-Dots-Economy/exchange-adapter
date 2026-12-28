package actionentry

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/core/module/handler"
	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
)

const perform = "/api/v1/action/perform"

// ---- W5: proxy ------------------------------------------------------------

func TestTheUsersHeadersAndBodyAreForwardedWithTheAdapterToken(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performBody = envelopeOf(localEntry(0))
	body := `[{"source_item_id":"s","target_item_id":"t","action_type":"apply"}]`

	res := r.perform(t, perform+"?dry=1", body, map[string]string{
		"Cookie":                   "sid=abc",
		"X-Csrf-Token":             "csrf-1",
		"Authorization":            "Bearer the-users-own",
		"X-Acting-Org-Id":          "org-7",
		"Content-Type":             "application/json",
		"X-Exchange-Service-Token": "Bearer forged-by-the-caller",
		"X-Forwarded-For":          "198.51.100.1",
		"Accept-Encoding":          "gzip",
		"Connection":               "keep-alive",
	})
	_ = readBody(t, res)

	if len(r.dpg.performReqs) != 1 {
		t.Fatalf("signals-dpg performs = %d", len(r.dpg.performReqs))
	}
	got := r.dpg.performReqs[0]
	if got.URL.Path != perform || got.URL.RawQuery != "dry=1" || got.Method != http.MethodPost {
		t.Errorf("forwarded %s %s?%s", got.Method, got.URL.Path, got.URL.RawQuery)
	}
	for name, want := range map[string]string{
		"Cookie": "sid=abc", "X-Csrf-Token": "csrf-1", "Authorization": "Bearer the-users-own",
		"X-Acting-Org-Id": "org-7", "Content-Type": "application/json",
	} {
		if got.Header.Get(name) != want {
			t.Errorf("%s = %q, want the user's %q passed unchanged", name, got.Header.Get(name), want)
		}
	}
	if v := got.Header.Values(ServiceTokenHeader); len(v) != 1 || v[0] != "Bearer adapter-token-0" {
		t.Errorf("%s = %v, want only the Adapter's token, not the caller's", ServiceTokenHeader, v)
	}
	if got.Header.Get("X-Forwarded-For") != "198.51.100.1, 203.0.113.9" {
		t.Errorf("X-Forwarded-For = %q, want the client appended", got.Header.Get("X-Forwarded-For"))
	}
	if got.Header.Get("Accept-Encoding") == "gzip" {
		t.Error("Accept-Encoding gzip was forwarded; the Adapter must read the answer")
	}
	if string(r.dpg.performBody_[0]) != body {
		t.Errorf("body = %q, want it unchanged", r.dpg.performBody_[0])
	}
}

func TestACallerCannotChooseTheServiceTokenEvenWhenTheAdapterHasNone(t *testing.T) {
	r := newRig(t, time.Second)
	r.token.fail = errors.New("issuer down")
	r.dpg.performBody = envelopeOf(localEntry(0))
	res := r.perform(t, perform, `[]`, map[string]string{ServiceTokenHeader: "Bearer forged"})
	if res.StatusCode != http.StatusCreated {
		t.Errorf("a local perform must still work without a token: %d", res.StatusCode)
	}
	if v := r.dpg.performReqs[0].Header.Values(ServiceTokenHeader); len(v) != 0 {
		t.Errorf("%s = %v, want none", ServiceTokenHeader, v)
	}
}

func TestALocalAnswerIsPassedBackByteForByteWithItsCookies(t *testing.T) {
	r := newRig(t, time.Second)
	// Odd spacing and key order on purpose: nothing may be re-encoded.
	answer := "{ \"summary\" : {\"failed\":0,\"total\":1,\"succeeded\":1},\n \"results\":[ {\"status\":\"success\",\"index\":0,\"n\":1.0} ] }"
	r.dpg.performBody = answer
	r.dpg.performStatus = http.StatusCreated
	r.dpg.performHeader = http.Header{
		"Content-Type": {"application/json; charset=utf-8"},
		"Set-Cookie":   {"sid=new; Path=/; HttpOnly", "csrf=tok; Path=/"},
		"X-Request-Id": {"req-9"},
	}
	res := r.perform(t, perform, `[]`, nil)
	if got := readBody(t, res); got != answer {
		t.Errorf("body re-encoded:\n got %q\nwant %q", got, answer)
	}
	if res.StatusCode != http.StatusCreated {
		t.Errorf("status = %d", res.StatusCode)
	}
	if cookies := res.Header.Values("Set-Cookie"); len(cookies) != 2 || cookies[0] != "sid=new; Path=/; HttpOnly" || cookies[1] != "csrf=tok; Path=/" {
		t.Errorf("Set-Cookie = %v, want both cookies back", cookies)
	}
	if res.Header.Get("X-Request-Id") != "req-9" || res.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("headers = %v", res.Header)
	}
	if len(r.peer.received) != 0 || len(r.dpg.updates) != 0 {
		t.Error("an answer with no copy entry reached a peer or update-status")
	}
}

func TestAnswersThatAreNotAnEnvelopeAreNeverTouched(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"request error":              {http.StatusBadRequest, `{"error":"BULK_EMPTY_ARRAY","message":"Request body must be a non-empty array."}`},
		"not signed in":              {http.StatusUnauthorized, `{"error":"UNAUTHORIZED"}`},
		"plain text":                 {http.StatusInternalServerError, "boom"},
		"mentions the word exchange": {http.StatusOK, `{"results":"exchange"}`},
		"results not a list":         {http.StatusOK, `{"results":{"exchange":{}}}`},
	} {
		r := newRig(t, time.Second)
		r.dpg.performStatus, r.dpg.performBody = tc.status, tc.body
		res := r.perform(t, perform, `[]`, nil)
		if res.StatusCode != tc.status || readBody(t, res) != tc.body {
			t.Errorf("%s: not passed back unchanged", name)
		}
	}
}

func TestOnlyThePerformPathsAreServedAndOnlyByPost(t *testing.T) {
	r := newRig(t, time.Second)
	for _, path := range []string{"/api/v1/action/fetch", "/api/v1/network/action/perform", "/api/v1/action/perform/other", "/api/v1/action/update-status/other", "/"} {
		if res := r.perform(t, path, `[]`, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404 (the Adapter is not a general proxy)", path, res.StatusCode)
		}
	}
	req := httptestRequest(http.MethodGet, perform)
	rec := newRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Errorf("GET: %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
	if len(r.dpg.performReqs) != 0 {
		t.Error("a refused call reached signals-dpg")
	}
	if res := r.perform(t, "/api/v1/action/perform/bulk", `[]`, nil); res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		t.Errorf("bulk path: %d", res.StatusCode)
	}
}

func TestAnUnreachableSignalsDpgIsABadGateway(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.srv.Close()
	res := r.perform(t, perform, `[]`, nil)
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.StatusCode)
	}
}

// ---- W6-W8: a copy entry --------------------------------------------------

func TestACopyEntryIsConfirmedWithBAndTheRowAndEntryAreUpdated(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	r.peer.mode.result = &actionmsg.Result{ActionID: actionID, ActionStatus: "created", UpdateCount: 2}

	res := r.perform(t, perform, `[{"x":1}]`, map[string]string{"Cookie": "sid=abc"})
	body := readBody(t, res)

	// What B received (W6, W7): a confirm, signed, with the target in B's pack.
	if len(r.peer.received) != 1 || r.peer.paths[0] != "POST /confirm" {
		t.Fatalf("B received %v", r.peer.paths)
	}
	becknContext, request, err := actionmsg.DecodeConfirm(r.peer.received[0])
	if err != nil {
		t.Fatal(err)
	}
	if becknContext["action"] != "confirm" || becknContext["senderId"] != ownID || becknContext["receiverId"] != peerID ||
		becknContext["transactionId"] != actionID || becknContext["messageId"] != "msg-fixed" || becknContext["version"] != "2.0.0" {
		t.Errorf("confirm context = %v", becknContext)
	}
	target, _ := request.TargetItem()
	source, _ := request.SourceItem()
	if target.Network != "blue_dot" || target.Domain != "jobs" || target.Type != "job_posting_1.0" ||
		target.ID != "22222222-2222-2222-2222-222222222222" || target.InstanceURL != "https://api.b.example" {
		t.Errorf("target sent = %+v, want B's pack with the copy's id and instance URL", target)
	}
	if source.Network != ownID || source.ID != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("source sent = %+v, want this exchange's id as the source network", source)
	}
	if raw, _ := request.JSON(); !strings.Contains(string(raw), "PRIVATE-FIELD") || !strings.Contains(string(raw), `"exchange_gate"`) {
		t.Errorf("the request B received lost members of the prepared request: %s", raw)
	}
	if !strings.HasPrefix(r.peer.auths[0], "Signature keyId=\"exchange-a.local|key-a|ed25519\"") {
		t.Errorf("confirm Authorization = %q, want A's signature", r.peer.auths[0])
	}

	// The copy row (W8, C102).
	if len(r.dpg.updates) != 1 || len(r.dpg.updates[0]) != 1 {
		t.Fatalf("update-status calls = %v", r.dpg.updates)
	}
	if r.dpg.updateAuths[0] != "Bearer adapter-token-0|" {
		t.Errorf("update-status credentials = %q, want the Adapter's token and no x-api-key", r.dpg.updateAuths[0])
	}
	u := r.dpg.updates[0][0]
	ex, _ := u["exchange"].(map[string]any)
	if u["action_id"] != actionID || u["action_status"] != "created" || ex["peer"] != peerID || ex["update_count"] != float64(2) {
		t.Errorf("update-status entry = %v", u)
	}
	if _, has := ex["error_code"]; has {
		t.Errorf("an error code on a created action: %v", u)
	}

	// The entry the app sees (R22-5).
	results, summary := decodeEnvelope(t, body)
	if res.StatusCode != http.StatusCreated || len(results) != 1 {
		t.Fatalf("status %d, results %v", res.StatusCode, results)
	}
	e := results[0]
	if _, has := e["exchange"]; has {
		t.Error("the exchange block reached the browser")
	}
	if e["status"] != "success" || e["action_status"] != "created" || e["update_count"] != float64(2) || e["action_id"] != actionID {
		t.Errorf("entry = %v", e)
	}
	if strings.Contains(body, "PRIVATE-FIELD") || strings.Contains(body, "source_item_owner") || strings.Contains(body, "requirements_snapshot") {
		t.Errorf("the prepared request reached the browser: %s", body)
	}
	if summary["total"] != float64(1) || summary["succeeded"] != float64(1) || summary["failed"] != float64(0) {
		t.Errorf("summary = %v", summary)
	}
}

func TestBsRefusalsFailTheRowAndTheEntry(t *testing.T) {
	for name, tc := range map[string]struct {
		bCode, wantCode, wantMessage string
	}{
		"limit reached":    {"ACTION_LIMIT_REACHED", "ACTION_LIMIT_REACHED", "because"},
		"minor blocked":    {"MINOR_ACTION_CHANGE_BLOCKED", "MINOR_ACTION_CHANGE_BLOCKED", "because"},
		"item not found":   {"TARGET_ITEM_NOT_FOUND", "ITEM_NOT_AVAILABLE", notAvailableText},
		"profile not live": {"PROFILE_NOT_LIVE", "ITEM_NOT_AVAILABLE", notAvailableText},
		"id conflict":      {"ACTION_ID_CONFLICT", "ACTION_ID_CONFLICT", "because"},
	} {
		r := newRig(t, 2*time.Second)
		r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
		r.peer.mode.result = &actionmsg.Result{Error: &actionmsg.Error{Code: tc.bCode, Message: "because"}}
		res := r.perform(t, perform, `[]`, nil)
		body := readBody(t, res)
		results, summary := decodeEnvelope(t, body)

		e := results[0]
		if e["status"] != "error" || e["error"] != tc.wantCode || e["message"] != tc.wantMessage || e["index"] != float64(0) {
			t.Errorf("%s: entry = %v", name, e)
		}
		for _, leftover := range []string{"exchange", "action_id", "action_status", "update_count"} {
			if _, has := e[leftover]; has {
				t.Errorf("%s: an error entry keeps %q", name, leftover)
			}
		}
		if res.StatusCode != http.StatusUnprocessableEntity || summary["failed"] != float64(1) || summary["succeeded"] != float64(0) {
			t.Errorf("%s: status %d, summary %v; want 422 with the failure counted", name, res.StatusCode, summary)
		}
		u := r.dpg.updates[0][0]
		ex, _ := u["exchange"].(map[string]any)
		if u["action_status"] != "failed" || ex["error_code"] != tc.wantCode || u["remarks"] != tc.wantMessage {
			t.Errorf("%s: update-status entry = %v", name, u)
		}
	}
}

func TestANackWithAnAuthCodeIsNotAdmitted(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	r.peer.mode.nackCode = "AUT_UNAUTHORIZED_ACTION"
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["error"] != "EXCHANGE_NOT_ADMITTED" || results[0]["status"] != "error" {
		t.Errorf("entry = %v", results[0])
	}
	u := r.dpg.updates[0][0]
	if u["action_status"] != "failed" || u["exchange"].(map[string]any)["error_code"] != "EXCHANGE_NOT_ADMITTED" {
		t.Errorf("update-status entry = %v", u)
	}
}

func TestNoAnswerLeavesTheRowRequestedAndTheEntryPending(t *testing.T) {
	cases := map[string]peerMode{
		"unsigned answer":            {unsigned: true},
		"signed with another key":    {signWith: &keypair{}},
		"signed in another name":     {keyIDSubject: "someone-else.local"},
		"answer for another request": {transaction: "44444444-4444-4444-4444-444444444444"},
		"server error":               {status: http.StatusBadGateway},
		"unsigned auth nack":         {nackCode: "AUT_UNAUTHORIZED_ACTION", unsigned: true},
		"non auth nack":              {nackCode: "NET_DOWNSTREAM_UNAVAILABLE"},
		"timeout":                    {sleep: 600 * time.Millisecond},
	}
	for name, mode := range cases {
		r := newRig(t, 200*time.Millisecond)
		if mode.signWith != nil {
			other := newKeypair(t, 9)
			mode.signWith = &other
		}
		r.peer.mode = mode
		r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
		started := time.Now()
		res := r.perform(t, perform, `[]`, nil)
		results, summary := decodeEnvelope(t, readBody(t, res))

		e := results[0]
		if res.StatusCode != http.StatusCreated || e["status"] != "success" || e["action_status"] != "requested" {
			t.Errorf("%s: status %d, entry %v; want success, requested", name, res.StatusCode, e)
		}
		if _, has := e["exchange"]; has {
			t.Errorf("%s: the exchange block reached the browser", name)
		}
		if summary["succeeded"] != float64(1) {
			t.Errorf("%s: summary %v", name, summary)
		}
		if len(r.dpg.updates) != 0 {
			t.Errorf("%s: the copy row was written without a verified answer: %v", name, r.dpg.updates)
		}
		if name == "timeout" && time.Since(started) > 550*time.Millisecond {
			t.Errorf("timeout: took %v, want the confirm timeout of 200ms", time.Since(started))
		}
	}
}

func TestMixedAnswersRecomputeSummaryAndCode(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.performStatus = http.StatusMultiStatus
	r.dpg.performBody = envelopeOf(localEntry(0), copyEntry(1, actionID), errorEntryJSON(2))
	r.peer.mode.result = &actionmsg.Result{Error: &actionmsg.Error{Code: "ACTION_LIMIT_REACHED", Message: "one is open"}}

	res := r.perform(t, "/api/v1/action/perform/bulk", `[1,2,3]`, nil)
	results, summary := decodeEnvelope(t, readBody(t, res))
	if res.StatusCode != http.StatusMultiStatus || len(results) != 3 {
		t.Fatalf("status %d, results %v", res.StatusCode, results)
	}
	if summary["total"] != float64(3) || summary["succeeded"] != float64(1) || summary["failed"] != float64(2) {
		t.Errorf("summary = %v, want 1 of 3 succeeded", summary)
	}
	if results[0]["action_status"] != "created" || results[0]["status"] != "success" {
		t.Errorf("the local entry changed: %v", results[0])
	}
	if results[1]["error"] != "ACTION_LIMIT_REACHED" {
		t.Errorf("the copy entry = %v", results[1])
	}
	if results[2]["error"] != "ACTION_LIMIT_REACHED" || results[2]["message"] != "one is open" {
		t.Errorf("A's own error entry changed: %v", results[2])
	}

	// A copy that succeeds where the call as a whole had all failed upstream.
	r2 := newRig(t, 2*time.Second)
	r2.dpg.performBody = envelopeOf(copyEntry(0, actionID), copyEntry(1, "55555555-5555-5555-5555-555555555555"))
	res = r2.perform(t, perform, `[]`, nil)
	if res.StatusCode != http.StatusCreated {
		t.Errorf("all copies succeeded: status %d, want 201", res.StatusCode)
	}
	if len(r2.peer.received) != 2 || len(r2.dpg.updates) != 2 {
		t.Errorf("confirms %d, row updates %d; want one each per copy entry", len(r2.peer.received), len(r2.dpg.updates))
	}
}

func TestAStatusUpdateThatFailsDoesNotChangeWhatTheUserIsTold(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.updateStatus = http.StatusInternalServerError
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["status"] != "success" || results[0]["action_status"] != "created" {
		t.Errorf("entry = %v, want B's answer to stand", results[0])
	}
}

func TestARejectedTokenIsDroppedAndUpdateStatusRepeated(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.updateStatus = http.StatusUnauthorized
	err := r.h.applyStatus(context.Background(), statusUpdate{ActionID: actionID, Peer: peerID, ActionStatus: "created"})
	if err == nil {
		t.Error("two 401s were not an error")
	}
	if r.token.dropped != 1 || len(r.dpg.updateAuths) != 2 {
		t.Errorf("token dropped %d times, update-status called %d times; want one drop and one repeat", r.token.dropped, len(r.dpg.updateAuths))
	}
	if r.dpg.updateAuths[0] == r.dpg.updateAuths[1] {
		t.Error("the repeat used the rejected token")
	}
}

func TestAnUpdateEntryRefusedInsideA200IsAnError(t *testing.T) {
	r := newRig(t, 2*time.Second)
	r.dpg.updateReply = `{"results":[{"index":0,"status":"error","error":"NOT_EXCHANGE_ROW","message":"x"}],"summary":{"total":1,"succeeded":0,"failed":1}}`
	err := r.h.applyStatus(context.Background(), statusUpdate{ActionID: actionID, Peer: peerID, ActionStatus: "created"})
	if err == nil || !strings.Contains(err.Error(), "NOT_EXCHANGE_ROW") {
		t.Errorf("err = %v, want the refused entry reported", err)
	}
}

// ---- W6: routing ----------------------------------------------------------

func requestFor(t *testing.T, network, domain, itemType string) actionmsg.Request {
	t.Helper()
	raw := strings.NewReplacer(`"item_network": "exchange-b.local"`, `"item_network": "`+network+`"`,
		`"item_domain": "jobs", "item_type": "job_posting_2.0"`, `"item_domain": "`+domain+`", "item_type": "`+itemType+`"`).Replace(privateRequest)
	req, err := actionmsg.ParseRequest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRoutingMapsTheCopyBackToBsPack(t *testing.T) {
	reg := fakeRegistry{networks: []model.AdmittedNetwork{peerNetwork("https://exchange-b.local/discover")}}
	rt, err := route(context.Background(), reg, ownID, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0"))
	if err != nil {
		t.Fatal(err)
	}
	target, _ := rt.Request.TargetItem()
	source, _ := rt.Request.SourceItem()
	if target.Network != "blue_dot" || target.Domain != "jobs" || target.Type != "job_posting_1.0" || source.Network != ownID {
		t.Errorf("routed target %+v, source %+v", target, source)
	}
	if rt.Destination != "https://exchange-b.local/confirm" {
		t.Errorf("destination = %q, want the origin of the registry baseUrl plus /confirm", rt.Destination)
	}
}

func TestRoutingWithoutAMappingUsesThePackItself(t *testing.T) {
	n := peerNetwork("https://exchange-b.local:8443/discover")
	n.Source = &model.FederationDirection{SchemaPacks: []string{packB}}
	reg := fakeRegistry{networks: []model.AdmittedNetwork{n}}
	rt, err := route(context.Background(), reg, ownID, peerID, requestFor(t, peerID, "jobs", "job_posting_1.0"))
	if err != nil {
		t.Fatal(err)
	}
	if target, _ := rt.Request.TargetItem(); target.Type != "job_posting_1.0" || target.Network != "blue_dot" {
		t.Errorf("target = %+v", target)
	}
	if rt.Destination != "https://exchange-b.local:8443/confirm" {
		t.Errorf("destination = %q", rt.Destination)
	}
}

func TestRoutingRefusesWhatIsNotAdmitted(t *testing.T) {
	two := peerNetwork("https://exchange-b.local/discover")
	two.Source.SchemaPacks = append(two.Source.SchemaPacks, "https://exchange-b.local/schemas/blue_dot/jobs/job_posting_3.0/attributes.yaml")
	two.Source.SchemaMappings = append(two.Source.SchemaMappings, model.SchemaMapping{
		SchemaPack: "https://exchange-b.local/schemas/blue_dot/jobs/job_posting_3.0/attributes.yaml", MapTo: packA})
	requesterOnly := peerNetwork("https://exchange-b.local/discover")
	requesterOnly.Source, requesterOnly.Requester = nil, &model.FederationDirection{SchemaPacks: []string{packB}}
	badURL := peerNetwork("ftp://exchange-b.local/discover")

	for name, tc := range map[string]struct {
		networks []model.AdmittedNetwork
		peer     string
		request  actionmsg.Request
	}{
		"unknown peer":             {[]model.AdmittedNetwork{peerNetwork("https://x/discover")}, "other.local", requestFor(t, "other.local", "jobs", "job_posting_2.0")},
		"no networks":              {nil, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0")},
		"we only give to the peer": {[]model.AdmittedNetwork{requesterOnly}, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0")},
		"pack not agreed (type)":   {[]model.AdmittedNetwork{peerNetwork("https://x/discover")}, peerID, requestFor(t, peerID, "jobs", "job_posting_9.0")},
		"pack not agreed (domain)": {[]model.AdmittedNetwork{peerNetwork("https://x/discover")}, peerID, requestFor(t, peerID, "services", "job_posting_2.0")},
		"two packs reach the copy": {[]model.AdmittedNetwork{two}, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0")},
		"copy of another exchange": {[]model.AdmittedNetwork{peerNetwork("https://x/discover")}, peerID, requestFor(t, "third.local", "jobs", "job_posting_2.0")},
		"no peer named":            {[]model.AdmittedNetwork{peerNetwork("https://x/discover")}, "", requestFor(t, peerID, "jobs", "job_posting_2.0")},
	} {
		_, err := route(context.Background(), fakeRegistry{networks: tc.networks}, ownID, tc.peer, tc.request)
		if !errors.Is(err, ErrNotAdmitted) {
			t.Errorf("%s: err = %v, want ErrNotAdmitted", name, err)
		}
	}
	// An address a confirm cannot go to is an error, not a refusal to admit.
	if _, err := route(context.Background(), fakeRegistry{networks: []model.AdmittedNetwork{badURL}}, ownID, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0")); err == nil {
		t.Error("a non-http peer address was accepted")
	}
	// A registry that cannot be asked is not "not admitted".
	_, err := route(context.Background(), fakeRegistry{err: errors.New("down")}, ownID, peerID, requestFor(t, peerID, "jobs", "job_posting_2.0"))
	if err == nil || errors.Is(err, ErrNotAdmitted) {
		t.Errorf("registry down: err = %v, want a plain error", err)
	}
}

func TestAnUnadmittedPeerSendsNothingAndFailsTheRow(t *testing.T) {
	r := newRig(t, time.Second)
	r.reg.networks = nil
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["error"] != "EXCHANGE_NOT_ADMITTED" || results[0]["status"] != "error" {
		t.Errorf("entry = %v", results[0])
	}
	if len(r.peer.received) != 0 {
		t.Error("a confirm was sent to an exchange that is not admitted")
	}
	if u := r.dpg.updates[0][0]; u["action_status"] != "failed" || u["exchange"].(map[string]any)["error_code"] != "EXCHANGE_NOT_ADMITTED" {
		t.Errorf("update-status entry = %v", u)
	}
}

func TestARegistryThatCannotBeAskedLeavesTheRowRequested(t *testing.T) {
	r := newRig(t, time.Second)
	r.reg.err = errors.New("registry down")
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["status"] != "success" || results[0]["action_status"] != "requested" {
		t.Errorf("entry = %v", results[0])
	}
	if len(r.peer.received) != 0 || len(r.dpg.updates) != 0 {
		t.Error("something was sent or written without a route")
	}
}

func TestAnUnreadableExchangeBlockIsAnErrorEntryNotALeak(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performBody = `{"results":[{"index":0,"status":"success","action_id":"` + actionID + `","exchange":{"peer":"exchange-b.local","request":"secret"}}],"summary":{"total":1,"succeeded":1,"failed":0}}`
	res := r.perform(t, perform, `[]`, nil)
	body := readBody(t, res)
	results, _ := decodeEnvelope(t, body)
	if results[0]["status"] != "error" || results[0]["error"] != "INTERNAL_SERVER_ERROR" || strings.Contains(body, "secret") {
		t.Errorf("entry = %v", results[0])
	}
}

// ---- configuration --------------------------------------------------------

func TestHandlerSettingsAreChecked(t *testing.T) {
	t.Setenv("ACTION_ENTRY_SECRET", "s")
	good := map[string]string{
		"signalsDpgUrl": "http://signals-api:2742", "confirmTimeout": "10s",
		"tokenUrl": "http://kc:8080/realms/r/protocol/openid-connect/token", "clientId": "exchange-adapter", "clientSecretEnv": "ACTION_ENTRY_SECRET",
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, tc := range map[string]struct {
		subscriber string
		settings   map[string]string
	}{
		"no subscriberId":     {"", good},
		"no signalsDpgUrl":    {ownID, with("signalsDpgUrl", "")},
		"bad signalsDpgUrl":   {ownID, with("signalsDpgUrl", "nope")},
		"bad confirmTimeout":  {ownID, with("confirmTimeout", "soon")},
		"zero confirmTimeout": {ownID, with("confirmTimeout", "0s")},
		"no tokenUrl":         {ownID, with("tokenUrl", "")},
		"no clientId":         {ownID, with("clientId", "")},
		"no clientSecretEnv":  {ownID, with("clientSecretEnv", "")},
		"no plugins":          {ownID, good},
	} {
		_, err := NewHandler(context.Background(), nil, &handler.Config{SubscriberID: tc.subscriber, Settings: tc.settings}, "m")
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServiceTokenHeaderIsTheContractsName(t *testing.T) {
	if http.CanonicalHeaderKey(ServiceTokenHeader) != "X-Exchange-Service-Token" {
		t.Errorf("header = %q", ServiceTokenHeader)
	}
}
