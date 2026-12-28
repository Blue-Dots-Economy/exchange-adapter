package actionentry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
)

const updateStatus = "/api/v1/action/update-status"

func statusEntry(index int, block string) string {
	return fmt.Sprintf(`{"index":%d,"status":"success","action_id":%q,"action_status":"accepted","update_count":1,"exchange":%s}`,
		index, actionID, block)
}

func statusBlockJSON(contact string) string {
	c := ""
	if contact != "" {
		c = `,"contact":` + contact
	}
	return fmt.Sprintf(`{"peer":%q,"kind":"status","action_id":%q,"action_status":"accepted","update_count":1%s}`, peerID, actionID, c)
}

const contactJSON = `{"name":"SECRET-NAME","email":"secret@example.org","phone":"555-0100"}`

func (r *rig) update(t *testing.T, body string) *http.Response {
	t.Helper()
	return r.perform(t, updateStatus, body, map[string]string{"Cookie": "sid=abc"})
}

// ---- W12: pass-through ----------------------------------------------------

func TestUpdateStatusWithNoExchangeEntryIsPassedBackByteForByte(t *testing.T) {
	r := newRig(t, time.Second)
	answer := "{ \"results\" : [ {\"index\":0,\"status\":\"success\"} ],\n \"summary\":{\"total\":1,\"succeeded\":1,\"failed\":0} }"
	r.dpg.performBody = answer
	r.dpg.performStatus = http.StatusOK
	res := r.update(t, `[{"action_id":"x","action_status":"accepted"}]`)
	if got := readBody(t, res); got != answer || res.StatusCode != http.StatusOK {
		t.Errorf("answer = %d %q, want it unchanged", res.StatusCode, got)
	}
	if len(r.dpg.performReqs) != 1 || r.dpg.performReqs[0].URL.Path != updateStatus {
		t.Fatalf("forwarded %v", r.dpg.performReqs)
	}
	got := r.dpg.performReqs[0]
	if got.Header.Get("Cookie") != "sid=abc" || got.Header.Get(ServiceTokenHeader) != "Bearer adapter-token-0" {
		t.Errorf("headers: cookie %q, token %q", got.Header.Get("Cookie"), got.Header.Get(ServiceTokenHeader))
	}
	if len(r.peer.wire) != 0 {
		t.Error("a message went to the peer")
	}
}

// ---- W12: kind status -----------------------------------------------------

func TestAStatusEntryIsSentToAAsAnEncryptedOnStatusAndTheBlockRemoved(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performStatus = http.StatusOK
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON(contactJSON)), localEntry(1))
	res := r.update(t, `[]`)
	body := readBody(t, res)

	if len(r.peer.received) != 1 || r.peer.paths[0] != "POST /on_status" {
		t.Fatalf("the peer received %v", r.peer.paths)
	}
	_, st, err := actionmsg.DecodeOnStatus(r.peer.received[0])
	if err != nil {
		t.Fatal(err)
	}
	if st.ActionID != actionID || st.ActionStatus != "accepted" || st.UpdateCount != 1 || st.Contact["email"] != "secret@example.org" {
		t.Errorf("on_status = %+v", st)
	}
	if strings.Contains(string(r.peer.wire[0]), "SECRET-NAME") || strings.Contains(string(r.peer.wire[0]), "accepted") {
		t.Errorf("the message on the wire shows its action: %s", r.peer.wire[0])
	}
	if !strings.HasPrefix(r.peer.auths[0], `Signature keyId="exchange-a.local|key-a|ed25519"`) {
		t.Errorf("Authorization = %q", r.peer.auths[0])
	}
	if strings.Contains(body, `"exchange"`) || strings.Contains(body, "SECRET") {
		t.Errorf("the answer still carries the block or the contact: %s", body)
	}
	results, summary := decodeEnvelope(t, body)
	if res.StatusCode != http.StatusOK || len(results) != 2 || summary["succeeded"] != float64(2) {
		t.Errorf("answer %d %v %v, want 200 with both entries", res.StatusCode, results, summary)
	}
	if r.store.count() != 0 {
		t.Error("an acknowledged on_status was queued")
	}
}

func TestAnOnStatusWithNoContactCarriesNoContact(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON("")))
	r.update(t, `[]`)
	_, st, err := actionmsg.DecodeOnStatus(r.peer.received[0])
	if err != nil || st.Contact != nil {
		t.Errorf("status %+v, %v", st, err)
	}
}

func TestAStatusToAPeerThatCannotBeReachedIsQueuedAndTheOwnersAnswerStands(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.peer.mode.status = http.StatusBadGateway
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON(contactJSON)))
	res := r.update(t, `[]`)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if res.StatusCode != http.StatusOK || results[0]["status"] != "success" {
		t.Fatalf("the owner's answer was changed: %d %v", res.StatusCode, results)
	}
	if r.store.count() != 1 {
		t.Fatalf("queued = %d, want 1", r.store.count())
	}
	for _, record := range r.store.records {
		if strings.Contains(string(record), "SECRET") || strings.Contains(string(record), "accepted") {
			t.Errorf("the queue holds the payload readable: %s", record)
		}
	}

	// Nothing is due yet.
	r.h.RetryDue(context.Background())
	if len(r.peer.wire) != 1 {
		t.Fatalf("the peer was sent to again before the wait: %d", len(r.peer.wire))
	}
	// A is back: the retry delivers the same action and update count.
	r.peer.mode.status = 0
	r.store.makeDue()
	r.h.RetryDue(context.Background())
	if len(r.peer.received) != 2 {
		t.Fatalf("the peer received %d, want the resend", len(r.peer.received))
	}
	_, resent, err := actionmsg.DecodeOnStatus(r.peer.received[1])
	if err != nil || resent.ActionID != actionID || resent.UpdateCount != 1 || resent.Contact["name"] != "SECRET-NAME" {
		t.Errorf("resent %+v, %v", resent, err)
	}
	if r.store.count() != 0 {
		t.Error("a delivered retry stayed queued")
	}
}

func TestARetryThatKeepsFailingBacksOffAndGivesUpAfterADay(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	r.queue = NewQueue(r.store, r.ring, ownID, clock)
	r.h.queue = r.queue
	r.peer.mode.status = http.StatusBadGateway
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON("")))
	r.update(t, `[]`)

	waits := []time.Duration{}
	for i := 0; i < 8; i++ {
		var due time.Time
		for _, d := range r.store.due {
			due = d
		}
		waits = append(waits, due.Sub(now))
		now = due
		r.h.RetryDue(context.Background())
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("wait %d = %s, want %s", i, waits[i], want[i])
		}
	}
	// A day after the first attempt it is dropped.
	now = now.Add(RetryGiveUp)
	r.store.makeDue()
	r.h.RetryDue(context.Background())
	if r.store.count() != 0 {
		t.Error("a message older than a day is still queued")
	}
}

func TestAStatusRefusedForAGoodReasonIsNotRetried(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.nackCode = "NOT_EXCHANGE_ROW"
	r.peer.mode.status = http.StatusBadRequest
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON("")))
	r.update(t, `[]`)
	if r.store.count() != 0 {
		t.Error("a message the peer refused outright was queued")
	}
	r.peer.mode.nackCode = "AUT_UNAUTHORIZED_ACTION"
	r.update(t, `[]`)
	if r.store.count() != 0 {
		t.Error("a message refused as not admitted was queued")
	}
}

func TestAStatusToAPeerWithNoPublishedKeyIsNotSentAndIsQueued(t *testing.T) {
	r := newRig(t, time.Second)
	r.ring.peers = map[string]string{}
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON(contactJSON)))
	res := r.update(t, `[]`)
	if res.StatusCode != http.StatusOK {
		t.Errorf("status %d", res.StatusCode)
	}
	if len(r.peer.wire) != 0 {
		t.Fatal("something was sent to a peer with no published encryption key")
	}
	if r.store.count() != 1 {
		t.Errorf("queued = %d: the key may be published later", r.store.count())
	}
}

func TestAnUnknownPeerIsNeverSentAStatus(t *testing.T) {
	r := newRig(t, time.Second)
	r.reg.networks = nil
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON("")))
	r.update(t, `[]`)
	if len(r.peer.wire) != 0 || r.store.count() != 0 {
		t.Errorf("sent %d, queued %d", len(r.peer.wire), r.store.count())
	}
}

func TestOnStatusIsOnlySentToAnExchangeThatMayAskUs(t *testing.T) {
	r := newRig(t, time.Second)
	r.reg.networks[0].Requester = nil // a source of ours only
	r.dpg.performBody = envelopeOf(statusEntry(0, statusBlockJSON("")))
	r.update(t, `[]`)
	if len(r.peer.wire) != 0 {
		t.Error("an on_status went to an exchange that is not a requester")
	}
	r.reg.networks[0].Requester = r.reg.networks[0].Source
	r.update(t, `[]`)
	if len(r.peer.wire) != 1 {
		t.Errorf("a requester was not sent its answer: %d", len(r.peer.wire))
	}
}

// ---- W12: kind cancel -----------------------------------------------------

func cancelBlock() string {
	return fmt.Sprintf(`{"peer":%q,"kind":"cancel","action_id":%q,"action_status":"cancelled"}`, peerID, actionID)
}

func cancelEntry(index int) string {
	return fmt.Sprintf(`{"index":%d,"status":"success","action_id":%q,"action_status":"requested","update_count":0,"exchange":%s}`,
		index, actionID, cancelBlock())
}

func TestACancelIsSentToBAndOnCancelAppliedToTheCopyRow(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.result = &actionmsg.Result{ActionID: actionID, ActionStatus: "cancelled", UpdateCount: 1}
	r.dpg.performBody = envelopeOf(cancelEntry(0))
	res := r.update(t, `[]`)

	if len(r.peer.received) != 1 || r.peer.paths[0] != "POST /cancel" {
		t.Fatalf("the peer received %v", r.peer.paths)
	}
	if _, c, err := actionmsg.DecodeCancel(r.peer.received[0]); err != nil || c.ActionID != actionID {
		t.Errorf("cancel = %+v, %v", c, err)
	}
	if strings.Contains(string(r.peer.wire[0]), actionID+`"`) && strings.Contains(string(r.peer.wire[0]), "action_status") {
		t.Errorf("the cancel's action is in clear: %s", r.peer.wire[0])
	}
	if len(r.dpg.updates) != 1 {
		t.Fatalf("copy row updates = %d", len(r.dpg.updates))
	}
	u := r.dpg.updates[0][0]
	exchange, _ := u["exchange"].(map[string]any)
	if u["action_id"] != actionID || u["action_status"] != "cancelled" || exchange["peer"] != peerID || exchange["update_count"] != float64(1) {
		t.Errorf("row update = %v", u)
	}
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["status"] != "success" || results[0]["action_status"] != "cancelled" || results[0]["update_count"] != float64(1) {
		t.Errorf("entry = %v", results[0])
	}
	if _, has := results[0]["exchange"]; has {
		t.Error("the block was not removed")
	}
}

func TestACancelBAlreadyAnsweredLeavesTheRowAndFailsTheEntry(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.result = &actionmsg.Result{Error: &actionmsg.Error{Code: "RECEIVER_ALREADY_ACTED", Message: "already answered"}}
	r.dpg.performBody = envelopeOf(cancelEntry(0), localEntry(1))
	res := r.update(t, `[]`)
	results, summary := decodeEnvelope(t, readBody(t, res))
	if len(r.dpg.updates) != 0 {
		t.Error("the copy row was changed")
	}
	if results[0]["status"] != "error" || results[0]["error"] != "RECEIVER_ALREADY_ACTED" || results[0]["message"] != "already answered" {
		t.Errorf("entry = %v", results[0])
	}
	if res.StatusCode != http.StatusMultiStatus || summary["failed"] != float64(1) || summary["succeeded"] != float64(1) {
		t.Errorf("answer %d %v", res.StatusCode, summary)
	}
}

func TestACancelThatGetsNoAnswerFailsTheEntryAndChangesNothing(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.peer.mode.status = http.StatusBadGateway
	r.dpg.performBody = envelopeOf(cancelEntry(0))
	res := r.update(t, `[]`)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["error"] != "EXCHANGE_UNAVAILABLE" || len(r.dpg.updates) != 0 || res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("entry %v, updates %d, status %d", results[0], len(r.dpg.updates), res.StatusCode)
	}
	if r.store.count() != 0 {
		t.Error("a cancel was queued: it must not be applied later without the user")
	}
}

func TestACancelToAnExchangeThatIsNotAdmittedIsRefused(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.nackCode = "AUT_UNAUTHORIZED_ACTION"
	r.peer.mode.status = http.StatusBadRequest
	r.dpg.performBody = envelopeOf(cancelEntry(0))
	results, _ := decodeEnvelope(t, readBody(t, r.update(t, `[]`)))
	if results[0]["error"] != "EXCHANGE_NOT_ADMITTED" {
		t.Errorf("entry = %v", results[0])
	}
}

func TestAnAnswerThatIsNotEncryptedIsNoAnswer(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.plainAnswer = true
	r.peer.mode.result = &actionmsg.Result{ActionID: actionID, ActionStatus: "cancelled", UpdateCount: 1}
	r.dpg.performBody = envelopeOf(cancelEntry(0))
	results, _ := decodeEnvelope(t, readBody(t, r.update(t, `[]`)))
	if results[0]["error"] != "EXCHANGE_UNAVAILABLE" || len(r.dpg.updates) != 0 {
		t.Errorf("a plain-text on_cancel was taken: %v, updates %d", results[0], len(r.dpg.updates))
	}
}

// ---- W12: kind contact and the internal route -----------------------------

func contactBlock() string {
	return fmt.Sprintf(`{"peer":%q,"kind":"contact","action_id":%q,"action_status":"accepted","contact":%s}`, peerID, actionID, contactJSON)
}

func TestAContactEntryIsSentToBAsAnUpdate(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performBody = envelopeOf(statusEntry(0, contactBlock()))
	body := readBody(t, r.update(t, `[]`))
	if len(r.peer.received) != 1 || r.peer.paths[0] != "POST /update" {
		t.Fatalf("the peer received %v", r.peer.paths)
	}
	_, u, err := actionmsg.DecodeUpdate(r.peer.received[0])
	if err != nil || u.ActionID != actionID || u.ActionStatus != "accepted" || u.Contact["phone"] != "555-0100" {
		t.Errorf("update = %+v, %v", u, err)
	}
	if strings.Contains(string(r.peer.wire[0]), "SECRET") || strings.Contains(body, "SECRET") {
		t.Error("the contact is readable on the wire or in the answer")
	}
}

func (r *rig) internal(t *testing.T, remote, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, pathInternalUpdate, strings.NewReader(body))
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec
}

func TestTheInternalUpdateRouteSendsAnUpdateForLoopbackOnly(t *testing.T) {
	r := newRig(t, time.Second)
	body := fmt.Sprintf(`{"peer":%q,"action_id":%q,"action_status":"accepted","contact":%s}`, peerID, actionID, contactJSON)

	if rec := r.internal(t, "203.0.113.9:1", body); rec.Code != http.StatusNotFound || len(r.peer.wire) != 0 {
		t.Errorf("a non-loopback caller got %d, sent %d", rec.Code, len(r.peer.wire))
	}
	if rec := r.internal(t, "127.0.0.1:1", body); rec.Code != http.StatusAccepted {
		t.Fatalf("loopback got %d", rec.Code)
	}
	if len(r.peer.received) != 1 || r.peer.paths[0] != "POST /update" {
		t.Fatalf("the peer received %v", r.peer.paths)
	}
	for name, bad := range map[string]string{
		"no contact": fmt.Sprintf(`{"peer":%q,"action_id":%q,"action_status":"accepted"}`, peerID, actionID),
		"no status":  fmt.Sprintf(`{"peer":%q,"action_id":%q,"contact":%s}`, peerID, actionID, contactJSON),
		"not json":   `nope`,
	} {
		if rec := r.internal(t, "127.0.0.1:1", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, pathInternalUpdate, nil)
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
}

func TestAnUpdateThatGetsNoAnswerIsQueuedAndResentOnce(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.peer.mode.status = http.StatusBadGateway
	body := fmt.Sprintf(`{"peer":%q,"action_id":%q,"action_status":"accepted","contact":%s}`, peerID, actionID, contactJSON)
	r.internal(t, "127.0.0.1:1", body)
	r.internal(t, "127.0.0.1:1", body)
	if r.store.count() != 1 {
		t.Fatalf("queued = %d, want the same update kept once", r.store.count())
	}
	r.peer.mode.status = 0
	r.store.makeDue()
	r.h.RetryDue(context.Background())
	if r.store.count() != 0 {
		t.Error("the resent update stayed queued")
	}
	if got := r.peer.paths[len(r.peer.paths)-1]; got != "POST /update" {
		t.Errorf("last path %q", got)
	}
}

// ---- W14: confirm retry ---------------------------------------------------

func TestAConfirmThatGotNoAnswerIsResentAndTheAnswerWrittenToTheRow(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.peer.mode.status = http.StatusBadGateway
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["action_status"] != "requested" {
		t.Fatalf("entry = %v", results[0])
	}
	if r.store.count() != 1 {
		t.Fatalf("queued = %d", r.store.count())
	}
	for _, record := range r.store.records {
		if strings.Contains(string(record), "PRIVATE-FIELD") {
			t.Error("the queue holds the user's private fields readable")
		}
	}

	r.peer.mode.status = 0
	r.peer.mode.result = &actionmsg.Result{ActionID: actionID, ActionStatus: "created", UpdateCount: 0}
	r.store.makeDue()
	r.h.RetryDue(context.Background())

	if len(r.peer.received) != 2 {
		t.Fatalf("confirms received = %d", len(r.peer.received))
	}
	_, resent, err := actionmsg.DecodeConfirm(r.peer.received[1])
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := resent.JSON()
	if !strings.Contains(string(raw), "PRIVATE-FIELD") {
		t.Error("the resent confirm lost the prepared request")
	}
	if len(r.dpg.updates) != 1 || r.dpg.updates[0][0]["action_status"] != "created" {
		t.Errorf("row updates = %v", r.dpg.updates)
	}
	if r.store.count() != 0 {
		t.Error("an answered confirm stayed queued")
	}
}

func TestAnAnswerThatCannotBeWrittenToTheRowIsResentUntilItIs(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.peer.mode.result = &actionmsg.Result{ActionID: actionID, ActionStatus: "created", UpdateCount: 0}
	r.dpg.updateStatus = http.StatusUnprocessableEntity
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	res := r.perform(t, perform, `[]`, nil)
	results, _ := decodeEnvelope(t, readBody(t, res))
	if results[0]["action_status"] != "created" {
		t.Fatalf("entry = %v: B's answer stands for the user", results[0])
	}
	if r.store.count() != 1 {
		t.Fatalf("queued = %d: the row stays requested, so the confirm is resent", r.store.count())
	}

	r.store.makeDue()
	r.h.RetryDue(context.Background())
	if r.store.count() != 1 {
		t.Fatalf("queued = %d: still not written, still queued", r.store.count())
	}

	r.dpg.updateStatus = http.StatusOK
	r.store.makeDue()
	r.h.RetryDue(context.Background())
	if r.store.count() != 0 {
		t.Error("a confirm whose answer was written stayed queued")
	}
	if len(r.dpg.updates) != 3 {
		t.Errorf("row writes = %d, want 3", len(r.dpg.updates))
	}
}

func TestAConfirmToAPeerWithNoPublishedKeyIsNotSentAndTheRowFails(t *testing.T) {
	r := newRig(t, time.Second)
	r.ring.peers = map[string]string{}
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	results, _ := decodeEnvelope(t, readBody(t, r.perform(t, perform, `[]`, nil)))
	if len(r.peer.wire) != 0 {
		t.Fatal("a confirm went to a peer with no published key")
	}
	if results[0]["error"] != "EXCHANGE_NOT_ADMITTED" {
		t.Errorf("entry = %v", results[0])
	}
	if len(r.dpg.updates) != 1 || r.dpg.updates[0][0]["action_status"] != "failed" {
		t.Errorf("row updates = %v", r.dpg.updates)
	}
}

func TestTheConfirmOnTheWireShowsNoPrivateField(t *testing.T) {
	r := newRig(t, time.Second)
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	r.perform(t, perform, `[]`, nil)
	if len(r.peer.wire) != 1 {
		t.Fatalf("wire = %d", len(r.peer.wire))
	}
	for _, leak := range []string{"PRIVATE-FIELD", "action_type", "requirements_snapshot", "ref-1"} {
		if strings.Contains(string(r.peer.wire[0]), leak) {
			t.Errorf("the confirm on the wire shows %q", leak)
		}
	}
	var in struct {
		Context map[string]any `json:"context"`
		Message struct {
			Action map[string]any `json:"action"`
		} `json:"message"`
	}
	if err := json.Unmarshal(r.peer.wire[0], &in); err != nil {
		t.Fatal(err)
	}
	if in.Context["senderId"] != ownID || in.Message.Action["alg"] != "HPKE-X25519-SHA256-AES256GCM" || in.Message.Action["kid"] == "" {
		t.Errorf("wire = %s", r.peer.wire[0])
	}
}

func TestAPlainTextConfirmAnswerIsNoAnswer(t *testing.T) {
	r := newRig(t, time.Second)
	r.peer.mode.plainAnswer = true
	r.dpg.performBody = envelopeOf(copyEntry(0, actionID))
	results, _ := decodeEnvelope(t, readBody(t, r.perform(t, perform, `[]`, nil)))
	if results[0]["action_status"] != "requested" || len(r.dpg.updates) != 0 {
		t.Errorf("a plain-text on_confirm was taken: %v, updates %d", results[0], len(r.dpg.updates))
	}
}
