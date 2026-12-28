// Package actionmsg builds and reads the action messages between two
// exchanges: Beckn confirm (A asks B to act on a record of B's) and its answer
// on_confirm (C103 of docs/plans/R2.1-R2.3-Contracts.md).
//
// message.action is the only part of these messages that becomes encrypted to
// the receiving exchange later (R22-9). Everything that puts it into a message
// or takes it out goes through the four functions below, one pair per side:
//
//	sending exchange:   EncodeConfirm (builds confirm)    DecodeOnConfirm (reads the answer)
//	receiving exchange: DecodeConfirm (reads confirm)     EncodeOnConfirm (builds the answer)
//
// so encryption is added in those four places and nowhere else.
package actionmsg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Beckn actions of this exchange.
const (
	ActionConfirm   = "confirm"
	ActionOnConfirm = "on_confirm"
)

// Item is a record an action names, as signals-dpg writes it.
type Item struct {
	Network     string `json:"item_network"`
	Domain      string `json:"item_domain"`
	Type        string `json:"item_type"`
	ID          string `json:"item_id"`
	InstanceURL string `json:"item_instance_url"`
}

// Request is the prepared request of C100 (the body of C101 without action_id).
// Only the fields the Adapter reads or rewrites are typed; every other member
// (requirements_snapshot, consent, exchange_gate, ...) is carried exactly as
// received, so the Adapter never needs to know them.
type Request struct {
	fields map[string]json.RawMessage
}

// ParseRequest reads a request from JSON. It must be an object naming an
// action type, a source item and a target item.
func ParseRequest(raw []byte) (Request, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return Request{}, errors.New("the action is not a JSON object")
	}
	r := Request{fields: fields}
	if r.ActionType() == "" {
		return Request{}, errors.New("the action names no action_type")
	}
	if _, err := r.SourceItem(); err != nil {
		return Request{}, err
	}
	if _, err := r.TargetItem(); err != nil {
		return Request{}, err
	}
	return r, nil
}

// ActionType is the action asked for, or "".
func (r Request) ActionType() string {
	var s string
	_ = json.Unmarshal(r.fields["action_type"], &s)
	return s
}

// SourceItem is the record the user acts from.
func (r Request) SourceItem() (Item, error) { return r.item("source_item") }

// TargetItem is the record acted on.
func (r Request) TargetItem() (Item, error) { return r.item("target_item") }

func (r Request) item(name string) (Item, error) {
	var it Item
	raw, ok := r.fields[name]
	if !ok {
		return Item{}, fmt.Errorf("the action names no %s", name)
	}
	if err := json.Unmarshal(raw, &it); err != nil {
		return Item{}, fmt.Errorf("%s is not an item: %w", name, err)
	}
	return it, nil
}

// WithTarget is r with the target's network, domain and type replaced. The
// item id, the instance URL and every other member are kept.
func (r Request) WithTarget(network, domain, itemType string) (Request, error) {
	return r.withItem("target_item", map[string]string{
		"item_network": network, "item_domain": domain, "item_type": itemType,
	})
}

// WithSourceNetwork is r with the source's network replaced.
func (r Request) WithSourceNetwork(network string) (Request, error) {
	return r.withItem("source_item", map[string]string{"item_network": network})
}

func (r Request) withItem(name string, set map[string]string) (Request, error) {
	var item map[string]json.RawMessage
	if err := json.Unmarshal(r.fields[name], &item); err != nil || item == nil {
		return Request{}, fmt.Errorf("%s is not an item", name)
	}
	for k, v := range set {
		raw, _ := json.Marshal(v)
		item[k] = raw
	}
	rewritten, err := json.Marshal(item)
	if err != nil {
		return Request{}, err
	}
	return r.with(name, rewritten), nil
}

// with is r with one member replaced; r itself is not changed.
func (r Request) with(name string, value json.RawMessage) Request {
	fields := make(map[string]json.RawMessage, len(r.fields)+1)
	for k, v := range r.fields {
		fields[k] = v
	}
	fields[name] = value
	return Request{fields: fields}
}

// WithActionID is r with action_id set: the body of C101 that signals-dpg B
// takes. The id is the Beckn transactionId.
func (r Request) WithActionID(id string) Request {
	raw, _ := json.Marshal(id)
	return r.with("action_id", raw)
}

// JSON is the request as JSON.
func (r Request) JSON() ([]byte, error) { return json.Marshal(r.fields) }

// MarshalJSON lets a Request be embedded in a document.
func (r Request) MarshalJSON() ([]byte, error) { return r.JSON() }

// Result is B's answer: the action it holds, or the reason it refused.
type Result struct {
	ActionID     string
	ActionStatus string
	UpdateCount  int
	// Error is set when signals-dpg B refused the request. ActionID,
	// ActionStatus and UpdateCount are then empty.
	Error *Error
}

// Error is a refusal, as signals-dpg answers it: its code and message.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ---- sending exchange ----------------------------------------------------

// ConfirmContext is the context of a confirm from `from` to `to`. actionID is
// the transactionId (R21-4); every send has its own messageId.
func ConfirmContext(version, from, to, actionID, messageID string, now time.Time) map[string]any {
	return map[string]any{
		"action":        ActionConfirm,
		"version":       version,
		"senderId":      from,
		"receiverId":    to,
		"networkId":     []string{from},
		"messageId":     messageID,
		"transactionId": actionID,
		"timestamp":     now.UTC().Format(time.RFC3339),
	}
}

// EncodeConfirm builds a confirm: the context and message.action.
func EncodeConfirm(context map[string]any, request Request) ([]byte, error) {
	action, err := request.JSON()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"context": context,
		"message": map[string]json.RawMessage{"action": action},
	})
}

// DecodeOnConfirm reads the answer to a confirm. It checks the answer is an
// on_confirm for the same transaction and message, so a signed answer meant for
// another request cannot be taken for this one.
func DecodeOnConfirm(body []byte, actionID, messageID string) (Result, error) {
	return decodeAnswer(body, ActionOnConfirm, actionID, messageID)
}

// decodeAnswer reads the synchronous answer to a message: an on_confirm or an
// on_cancel.
func decodeAnswer(body []byte, want, actionID, messageID string) (Result, error) {
	var in struct {
		Context map[string]any  `json:"context"`
		Message json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, errors.New("the answer is not JSON")
	}
	if got, _ := in.Context["action"].(string); got != want {
		return Result{}, fmt.Errorf("the answer is a %q, not an %s", got, want)
	}
	if got, _ := in.Context["transactionId"].(string); got != actionID {
		return Result{}, errors.New("the answer is for another transaction")
	}
	if got, _ := in.Context["messageId"].(string); got != messageID {
		return Result{}, errors.New("the answer is for another message")
	}
	var message struct {
		Action *struct {
			ActionID     string `json:"action_id"`
			ActionStatus string `json:"action_status"`
			UpdateCount  *int   `json:"update_count"`
		} `json:"action"`
		Error *Error `json:"error"`
	}
	if err := json.Unmarshal(in.Message, &message); err != nil {
		return Result{}, errors.New("the answer has no readable message")
	}
	switch {
	case message.Error != nil && message.Error.Code != "":
		return Result{Error: message.Error}, nil
	case message.Action != nil:
		a := message.Action
		if a.ActionID != actionID || a.ActionStatus == "" || a.UpdateCount == nil {
			return Result{}, errors.New("the answer's action is incomplete or for another action")
		}
		return Result{ActionID: a.ActionID, ActionStatus: a.ActionStatus, UpdateCount: *a.UpdateCount}, nil
	}
	return Result{}, errors.New("the answer carries neither an action nor an error")
}

// ---- receiving exchange --------------------------------------------------

// DecodeConfirm reads a confirm: its context and the request in message.action.
func DecodeConfirm(body []byte) (map[string]any, Request, error) {
	var in struct {
		Context map[string]any `json:"context"`
		Message struct {
			Action json.RawMessage `json:"action"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, Request{}, errors.New("the message is not JSON")
	}
	if in.Context == nil {
		return nil, Request{}, errors.New("the message has no context")
	}
	if len(bytes.TrimSpace(in.Message.Action)) == 0 {
		return in.Context, Request{}, errors.New("the message has no action")
	}
	request, err := ParseRequest(in.Message.Action)
	return in.Context, request, err
}

// OnConfirmContext is the context of the answer to a confirm: the request's
// own turned round, with the same transaction and message ids.
func OnConfirmContext(in map[string]any, now time.Time) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	out["action"] = ActionOnConfirm
	delete(out, "senderId")
	delete(out, "receiverId")
	if receiver, ok := in["receiverId"]; ok {
		out["senderId"] = receiver
	}
	if sender, ok := in["senderId"]; ok {
		out["receiverId"] = sender
	}
	out["timestamp"] = now.UTC().Format(time.RFC3339)
	return out
}

// EncodeOnConfirm builds the answer to a confirm: B's action, or its refusal.
func EncodeOnConfirm(context map[string]any, result Result) ([]byte, error) {
	return encodeAnswer(context, result)
}

// encodeAnswer builds the synchronous answer to a message: an action, or the
// refusal as message.error (codes and messages only, never encrypted).
func encodeAnswer(context map[string]any, result Result) ([]byte, error) {
	var message map[string]any
	if result.Error != nil {
		message = map[string]any{"error": map[string]string{
			"code": result.Error.Code, "message": result.Error.Message,
		}}
	} else {
		message = map[string]any{"action": map[string]any{
			"action_id":     result.ActionID,
			"action_status": result.ActionStatus,
			"update_count":  result.UpdateCount,
		}}
	}
	return json.Marshal(map[string]any{"context": context, "message": message})
}
