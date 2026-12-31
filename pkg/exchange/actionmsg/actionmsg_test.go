package actionmsg

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const sampleRequest = `{
  "action_type": "apply",
  "source_item": {"item_network": "blue_dot", "item_domain": "jobs", "item_type": "profile_1.0", "item_id": "11111111-1111-1111-1111-111111111111", "item_instance_url": "https://api.a.example", "extra": 7},
  "target_item": {"item_network": "exchange-b.local", "item_domain": "jobs", "item_type": "job_posting_2.0", "item_id": "22222222-2222-2222-2222-222222222222", "item_instance_url": "https://api.b.example"},
  "source_item_owner": "ref-1",
  "requirements_snapshot": {"cv": {"name": "x"}, "n": 1.5},
  "consent": {"acknowledged": true, "version": 1, "brand": null},
  "exchange_gate": {"channel": "self", "age": "adult", "guardian": "not_required"}
}`

const actionID = "33333333-3333-3333-3333-333333333333"

func mustParse(t *testing.T) Request {
	t.Helper()
	r, err := ParseRequest([]byte(sampleRequest))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfirmRoundTripKeepsEveryMember(t *testing.T) {
	req := mustParse(t)
	ctx := ConfirmContext("2.0.0", "exchange-a.local", "exchange-b.local", actionID, "msg-1", time.Unix(0, 0))
	body, err := EncodeConfirm(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	gotCtx, got, err := DecodeConfirm(body)
	if err != nil {
		t.Fatal(err)
	}
	if gotCtx["action"] != "confirm" || gotCtx["transactionId"] != actionID || gotCtx["messageId"] != "msg-1" ||
		gotCtx["senderId"] != "exchange-a.local" || gotCtx["receiverId"] != "exchange-b.local" || gotCtx["version"] != "2.0.0" {
		t.Errorf("context = %v", gotCtx)
	}
	var want, have map[string]any
	_ = json.Unmarshal([]byte(sampleRequest), &want)
	raw, _ := got.JSON()
	_ = json.Unmarshal(raw, &have)
	wantJSON, _ := json.Marshal(want)
	haveJSON, _ := json.Marshal(have)
	if string(wantJSON) != string(haveJSON) {
		t.Errorf("request changed in the round trip:\n want %s\n have %s", wantJSON, haveJSON)
	}
	if !strings.Contains(string(raw), `"n":1.5`) {
		t.Errorf("a number was rewritten: %s", raw)
	}
}

func TestRewritesTouchOnlyTheNamedMembers(t *testing.T) {
	req := mustParse(t)
	out, err := req.WithTarget("blue_dot", "jobs", "job_posting_1.0")
	if err != nil {
		t.Fatal(err)
	}
	out, err = out.WithSourceNetwork("exchange-a.local")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := out.TargetItem()
	source, _ := out.SourceItem()
	if target.Network != "blue_dot" || target.Type != "job_posting_1.0" || target.Domain != "jobs" ||
		target.ID != "22222222-2222-2222-2222-222222222222" || target.InstanceURL != "https://api.b.example" {
		t.Errorf("target = %+v", target)
	}
	if source.Network != "exchange-a.local" || source.ID != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("source = %+v", source)
	}
	raw, _ := out.JSON()
	if !strings.Contains(string(raw), `"extra":7`) || !strings.Contains(string(raw), `"exchange_gate"`) || !strings.Contains(string(raw), `"source_item_owner":"ref-1"`) {
		t.Errorf("an unrelated member was lost: %s", raw)
	}
	// The original is not changed.
	if orig, _ := req.TargetItem(); orig.Network != "exchange-b.local" {
		t.Errorf("WithTarget changed its receiver: %+v", orig)
	}
}

func TestWithActionID(t *testing.T) {
	out := mustParse(t).WithActionID(actionID)
	raw, _ := out.JSON()
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m["action_id"] != actionID {
		t.Errorf("action_id = %v", m["action_id"])
	}
	// An id the request already carried is replaced.
	out = out.WithActionID("other")
	raw, _ = out.JSON()
	_ = json.Unmarshal(raw, &m)
	if m["action_id"] != "other" {
		t.Errorf("action_id not replaced: %v", m["action_id"])
	}
}

func TestParseRequestRefusals(t *testing.T) {
	for name, raw := range map[string]string{
		"not an object":   `[1]`,
		"no action type":  `{"source_item":{},"target_item":{}}`,
		"no source":       `{"action_type":"apply","target_item":{}}`,
		"no target":       `{"action_type":"apply","source_item":{}}`,
		"source not item": `{"action_type":"apply","source_item":"x","target_item":{}}`,
		"not json":        `{`,
		"null":            `null`,
	} {
		if _, err := ParseRequest([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeConfirmRefusals(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   `x`,
		"no context": `{"message":{"action":{}}}`,
		"no action":  `{"context":{"action":"confirm"},"message":{}}`,
		"bad action": `{"context":{"action":"confirm"},"message":{"action":{"action_type":"a"}}}`,
	} {
		if _, _, err := DecodeConfirm([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOnConfirmRoundTrip(t *testing.T) {
	in := ConfirmContext("2.0.0", "exchange-a.local", "exchange-b.local", actionID, "msg-1", time.Unix(0, 0))
	answerCtx := OnConfirmContext(in, time.Unix(100, 0))
	if answerCtx["action"] != "on_confirm" || answerCtx["senderId"] != "exchange-b.local" || answerCtx["receiverId"] != "exchange-a.local" ||
		answerCtx["transactionId"] != actionID || answerCtx["messageId"] != "msg-1" {
		t.Fatalf("answer context = %v", answerCtx)
	}

	body, err := EncodeOnConfirm(answerCtx, Result{ActionID: actionID, ActionStatus: "created", UpdateCount: 2})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeOnConfirm(body, actionID, "msg-1")
	if err != nil || got.Error != nil || got.ActionID != actionID || got.ActionStatus != "created" || got.UpdateCount != 2 {
		t.Errorf("action answer = %+v, %v", got, err)
	}

	body, _ = EncodeOnConfirm(answerCtx, Result{Error: &Error{Code: "ACTION_LIMIT_REACHED", Message: "one is open"}})
	got, err = DecodeOnConfirm(body, actionID, "msg-1")
	if err != nil || got.Error == nil || got.Error.Code != "ACTION_LIMIT_REACHED" || got.Error.Message != "one is open" {
		t.Errorf("error answer = %+v, %v", got, err)
	}
}

func TestDecodeOnConfirmRefusesWhatIsNotThisAnswer(t *testing.T) {
	answerCtx := OnConfirmContext(ConfirmContext("2.0.0", "a", "b", actionID, "msg-1", time.Now()), time.Now())
	ok, _ := EncodeOnConfirm(answerCtx, Result{ActionID: actionID, ActionStatus: "created"})

	if _, err := DecodeOnConfirm(ok, "another-transaction", "msg-1"); err == nil {
		t.Error("answer for another transaction accepted")
	}
	if _, err := DecodeOnConfirm(ok, actionID, "msg-2"); err == nil {
		t.Error("answer for another message accepted")
	}
	wrongAction := OnConfirmContext(answerCtx, time.Now())
	wrongAction["action"] = "on_discover"
	body, _ := EncodeOnConfirm(wrongAction, Result{ActionID: actionID, ActionStatus: "created"})
	if _, err := DecodeOnConfirm(body, actionID, "msg-1"); err == nil {
		t.Error("an on_discover taken for an on_confirm")
	}
	for name, raw := range map[string]string{
		"neither":         `{"context":{"action":"on_confirm","transactionId":"` + actionID + `","messageId":"msg-1"},"message":{}}`,
		"other action id": `{"context":{"action":"on_confirm","transactionId":"` + actionID + `","messageId":"msg-1"},"message":{"action":{"action_id":"x","action_status":"created","update_count":0}}}`,
		"no status":       `{"context":{"action":"on_confirm","transactionId":"` + actionID + `","messageId":"msg-1"},"message":{"action":{"action_id":"` + actionID + `","update_count":0}}}`,
		"no count":        `{"context":{"action":"on_confirm","transactionId":"` + actionID + `","messageId":"msg-1"},"message":{"action":{"action_id":"` + actionID + `","action_status":"created"}}}`,
		"not json":        `{`,
	} {
		if _, err := DecodeOnConfirm([]byte(raw), actionID, "msg-1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
