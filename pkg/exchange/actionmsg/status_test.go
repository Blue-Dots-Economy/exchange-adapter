package actionmsg

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var at = time.Unix(0, 0)

func ctxFor(action string) map[string]any {
	return MessageContext(action, "2.0.0", "b.local", "a.local", "tx-1", "m-1", at)
}

func TestOnStatusRoundTrip(t *testing.T) {
	in := Status{ActionID: "tx-1", ActionStatus: "accepted", UpdateCount: 2, Contact: Contact{"name": "Meera", "phone": "1"}}
	body, err := EncodeOnStatus(ctxFor(ActionOnStatus), in)
	if err != nil {
		t.Fatal(err)
	}
	c, out, err := DecodeOnStatus(body)
	if err != nil {
		t.Fatal(err)
	}
	if out.ActionStatus != "accepted" || out.UpdateCount != 2 || out.Contact["name"] != "Meera" || c["messageId"] != "m-1" {
		t.Errorf("round trip = %+v %v", out, c)
	}
}

func TestOnStatusWithoutContactOmitsIt(t *testing.T) {
	body, _ := EncodeOnStatus(ctxFor(ActionOnStatus), Status{ActionID: "tx-1", ActionStatus: "rejected", UpdateCount: 1})
	if strings.Contains(string(body), "contact") {
		t.Errorf("body mentions contact: %s", body)
	}
	if _, out, err := DecodeOnStatus(body); err != nil || out.Contact != nil {
		t.Errorf("decoded %+v, %v", out, err)
	}
}

func TestOnStatusRefusals(t *testing.T) {
	good := `{"context":{"action":"on_status","transactionId":"tx-1"},"message":{"action":%s}}`
	cases := map[string]string{
		"no update count":       `{"action_id":"tx-1","action_status":"accepted"}`,
		"negative count":        `{"action_id":"tx-1","action_status":"accepted","update_count":-1}`,
		"no status":             `{"action_id":"tx-1","update_count":1}`,
		"other transaction":     `{"action_id":"tx-2","action_status":"accepted","update_count":1}`,
		"extra contact field":   `{"action_id":"tx-1","action_status":"accepted","update_count":1,"contact":{"name":"x","address":"y"}}`,
		"contact not strings":   `{"action_id":"tx-1","action_status":"accepted","update_count":1,"contact":{"name":1}}`,
		"contact not an object": `{"action_id":"tx-1","action_status":"accepted","update_count":1,"contact":"x"}`,
	}
	for name, action := range cases {
		if _, _, err := DecodeOnStatus([]byte(strings.Replace(good, "%s", action, 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := DecodeOnStatus([]byte(`{"context":{"action":"update","transactionId":"tx-1"},"message":{"action":{}}}`)); err == nil {
		t.Error("an update was read as an on_status")
	}
	if _, _, err := DecodeOnStatus([]byte(`{"context":{"action":"on_status"},"message":{}}`)); err == nil {
		t.Error("a message with no action was accepted")
	}
}

func TestErrorsNeverCarryContact(t *testing.T) {
	body := `{"context":{"action":"on_status","transactionId":"tx-1"},"message":{"action":{"action_id":"tx-1","action_status":"a","update_count":1,"contact":{"name":"SECRET-NAME","x":"y"}}}}`
	_, _, err := DecodeOnStatus([]byte(body))
	if err == nil || strings.Contains(err.Error(), "SECRET-NAME") {
		t.Errorf("err = %v", err)
	}
}

func TestUpdateRoundTripAndRefusals(t *testing.T) {
	body, err := EncodeUpdate(ctxFor(ActionUpdate), ContactUpdate{ActionID: "tx-1", ActionStatus: "accepted", Contact: Contact{"email": "a@b"}})
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := DecodeUpdate(body)
	if err != nil || out.Contact["email"] != "a@b" || out.ActionStatus != "accepted" {
		t.Fatalf("round trip = %+v, %v", out, err)
	}
	if _, err := EncodeUpdate(ctxFor(ActionUpdate), ContactUpdate{ActionID: "tx-1", ActionStatus: "accepted"}); err == nil {
		t.Error("an update with no contact was built")
	}
	for name, action := range map[string]string{
		"empty contact": `{"action_id":"tx-1","action_status":"accepted","contact":{}}`,
		"no contact":    `{"action_id":"tx-1","action_status":"accepted"}`,
		"no status":     `{"action_id":"tx-1","contact":{"name":"x"}}`,
		"other action":  `{"action_id":"tx-9","action_status":"accepted","contact":{"name":"x"}}`,
	} {
		raw := `{"context":{"action":"update","transactionId":"tx-1"},"message":{"action":` + action + `}}`
		if _, _, err := DecodeUpdate([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCancelAsksForCancelledOnly(t *testing.T) {
	body, err := EncodeCancel(ctxFor(ActionCancel), "tx-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, c, err := DecodeCancel(body); err != nil || c.ActionStatus != "cancelled" {
		t.Fatalf("round trip = %+v, %v", c, err)
	}
	raw := `{"context":{"action":"cancel","transactionId":"tx-1"},"message":{"action":{"action_id":"tx-1","action_status":"accepted"}}}`
	if _, _, err := DecodeCancel([]byte(raw)); err == nil {
		t.Error("a cancel asking for another status was accepted")
	}
}

func TestOnCancelAnswers(t *testing.T) {
	in := map[string]any{"action": ActionCancel, "senderId": "a.local", "receiverId": "b.local", "transactionId": "tx-1", "messageId": "m-1"}
	answerCtx := AnswerContext(in, ActionOnCancel, at)
	if answerCtx["action"] != ActionOnCancel || answerCtx["senderId"] != "b.local" || answerCtx["receiverId"] != "a.local" {
		t.Fatalf("answer context = %v", answerCtx)
	}
	body, _ := EncodeOnCancel(answerCtx, Result{ActionID: "tx-1", ActionStatus: "cancelled", UpdateCount: 1})
	r, err := DecodeOnCancel(body, "tx-1", "m-1")
	if err != nil || r.ActionStatus != "cancelled" || r.UpdateCount != 1 {
		t.Fatalf("answer = %+v, %v", r, err)
	}
	refused, _ := EncodeOnCancel(answerCtx, Result{Error: &Error{Code: "RECEIVER_ALREADY_ACTED", Message: "answered"}})
	r, err = DecodeOnCancel(refused, "tx-1", "m-1")
	if err != nil || r.Error == nil || r.Error.Code != "RECEIVER_ALREADY_ACTED" {
		t.Fatalf("refusal = %+v, %v", r, err)
	}
	// An on_confirm is not an on_cancel; another message id is not this one's answer.
	confirmAnswer, _ := EncodeOnConfirm(AnswerContext(in, ActionOnConfirm, at), Result{ActionID: "tx-1", ActionStatus: "x"})
	if _, err := DecodeOnCancel(confirmAnswer, "tx-1", "m-1"); err == nil {
		t.Error("an on_confirm was read as an on_cancel")
	}
	if _, err := DecodeOnCancel(body, "tx-1", "m-2"); err == nil {
		t.Error("an answer for another message was accepted")
	}
}

func TestIsActionNamesTheSixMessages(t *testing.T) {
	for _, a := range []string{"confirm", "on_confirm", "on_status", "update", "cancel", "on_cancel"} {
		if !IsAction(a) {
			t.Errorf("%s is not an action message", a)
		}
	}
	for _, a := range []string{"discover", "on_discover", "", "select"} {
		if IsAction(a) {
			t.Errorf("%s is an action message", a)
		}
	}
	_ = json.Valid
}
