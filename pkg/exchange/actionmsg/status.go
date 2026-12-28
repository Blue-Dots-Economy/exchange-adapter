package actionmsg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The messages of R2.5 (C115 of docs/plans/R2.4-R2.5-Contracts.md): B tells A
// the status of its answer (on_status), A cancels a request B has not answered
// (cancel, answered by on_cancel) and A sends its user's contact after B
// accepted (update). As for confirm, message.action is built and read in one
// pair of functions per message and side; the envelope of C120 is applied to
// the whole body where a message is sent and opened where it is taken in
// (exchangeenvelope), so nothing here sees a ciphertext.
const (
	ActionOnStatus = "on_status"
	ActionUpdate   = "update"
	ActionCancel   = "cancel"
	ActionOnCancel = "on_cancel"
)

// IsAction reports whether action is one of the messages whose message.action
// is encrypted to the receiver (C120).
func IsAction(action string) bool {
	switch action {
	case ActionConfirm, ActionOnConfirm, ActionOnStatus, ActionUpdate, ActionCancel, ActionOnCancel:
		return true
	}
	return false
}

// StatusCancelled is the status a cancel asks for.
const StatusCancelled = "cancelled"

// Contact is a person's contact details (C116): the canonical keys name, email
// and phone, values only. It is personal data: never logged, never part of an
// error message.
type Contact map[string]string

// ParseContact reads a contact and refuses anything but the three keys with
// string values.
func ParseContact(raw []byte) (Contact, error) {
	var c Contact
	if err := json.Unmarshal(raw, &c); err != nil || c == nil {
		return nil, errors.New("the contact is not an object of strings")
	}
	for k := range c {
		if k != "name" && k != "email" && k != "phone" {
			return nil, errors.New("the contact holds a field that is not name, email or phone")
		}
	}
	return c, nil
}

// MessageContext is the context of a message from `from` to `to`; actionID is
// the transactionId and every send has its own messageId (C115).
func MessageContext(action, version, from, to, actionID, messageID string, now time.Time) map[string]any {
	return map[string]any{
		"action":        action,
		"version":       version,
		"senderId":      from,
		"receiverId":    to,
		"networkId":     []string{from},
		"messageId":     messageID,
		"transactionId": actionID,
		"timestamp":     now.UTC().Format(time.RFC3339),
	}
}

// AnswerContext is the context of the synchronous answer to a message: the
// message's own turned round, with the same transaction and message ids.
func AnswerContext(in map[string]any, action string, now time.Time) map[string]any {
	out := OnConfirmContext(in, now)
	out["action"] = action
	return out
}

func encode(context map[string]any, action any) ([]byte, error) {
	raw, err := json.Marshal(action)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"context": context,
		"message": map[string]json.RawMessage{"action": raw},
	})
}

// decode reads the context and message.action of a message of the wanted kind.
func decode(body []byte, want string) (map[string]any, json.RawMessage, error) {
	var in struct {
		Context map[string]any `json:"context"`
		Message struct {
			Action json.RawMessage `json:"action"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, nil, errors.New("the message is not JSON")
	}
	if in.Context == nil {
		return nil, nil, errors.New("the message has no context")
	}
	if got, _ := in.Context["action"].(string); got != want {
		return nil, nil, fmt.Errorf("the message is a %q, not a %s", got, want)
	}
	if len(bytes.TrimSpace(in.Message.Action)) == 0 {
		return in.Context, nil, errors.New("the message has no action")
	}
	return in.Context, in.Message.Action, nil
}

// sameTransaction refuses an action naming another action than the
// transaction the message belongs to.
func sameTransaction(context map[string]any, actionID string) error {
	if got, _ := context["transactionId"].(string); got == "" || got != actionID {
		return errors.New("the message's action is not the transaction's")
	}
	return nil
}

// Status is B's answer for A's copy row (on_status).
type Status struct {
	ActionID     string  `json:"action_id"`
	ActionStatus string  `json:"action_status"`
	UpdateCount  int     `json:"update_count"`
	Contact      Contact `json:"contact,omitempty"`
}

// EncodeOnStatus builds an on_status.
func EncodeOnStatus(context map[string]any, s Status) ([]byte, error) {
	if s.ActionID == "" || s.ActionStatus == "" {
		return nil, errors.New("an on_status names an action and a status")
	}
	return encode(context, s)
}

// DecodeOnStatus reads an on_status.
func DecodeOnStatus(body []byte) (map[string]any, Status, error) {
	context, raw, err := decode(body, ActionOnStatus)
	if err != nil {
		return context, Status{}, err
	}
	var s struct {
		ActionID     string          `json:"action_id"`
		ActionStatus string          `json:"action_status"`
		UpdateCount  *int            `json:"update_count"`
		Contact      json.RawMessage `json:"contact"`
	}
	if err := json.Unmarshal(raw, &s); err != nil || s.ActionID == "" || s.ActionStatus == "" || s.UpdateCount == nil || *s.UpdateCount < 0 {
		return context, Status{}, errors.New("the on_status action is incomplete")
	}
	if err := sameTransaction(context, s.ActionID); err != nil {
		return context, Status{}, err
	}
	out := Status{ActionID: s.ActionID, ActionStatus: s.ActionStatus, UpdateCount: *s.UpdateCount}
	if len(bytes.TrimSpace(s.Contact)) > 0 && !bytes.Equal(bytes.TrimSpace(s.Contact), []byte("null")) {
		if out.Contact, err = ParseContact(s.Contact); err != nil {
			return context, Status{}, err
		}
	}
	return context, out, nil
}

// ContactUpdate is A's contact for B's row (update). ActionStatus is the status
// A applied from B's on_status, which B's signals-dpg checks against the row's
// current status before it stores the contact (C102 additions). C115 lists
// {action_id, contact} only; the status is added because the receiving
// Adapter cannot know it otherwise.
type ContactUpdate struct {
	ActionID     string  `json:"action_id"`
	ActionStatus string  `json:"action_status"`
	Contact      Contact `json:"contact"`
}

// EncodeUpdate builds an update.
func EncodeUpdate(context map[string]any, u ContactUpdate) ([]byte, error) {
	if u.ActionID == "" || u.ActionStatus == "" || len(u.Contact) == 0 {
		return nil, errors.New("an update names an action, its status and a contact")
	}
	return encode(context, u)
}

// DecodeUpdate reads an update.
func DecodeUpdate(body []byte) (map[string]any, ContactUpdate, error) {
	context, raw, err := decode(body, ActionUpdate)
	if err != nil {
		return context, ContactUpdate{}, err
	}
	var in struct {
		ActionID     string          `json:"action_id"`
		ActionStatus string          `json:"action_status"`
		Contact      json.RawMessage `json:"contact"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || in.ActionID == "" || in.ActionStatus == "" {
		return context, ContactUpdate{}, errors.New("the update action is incomplete")
	}
	if err := sameTransaction(context, in.ActionID); err != nil {
		return context, ContactUpdate{}, err
	}
	c, err := ParseContact(in.Contact)
	if err != nil || len(c) == 0 {
		return context, ContactUpdate{}, errors.New("the update carries no contact")
	}
	return context, ContactUpdate{ActionID: in.ActionID, ActionStatus: in.ActionStatus, Contact: c}, nil
}

// Cancel is A's cancel of a request B has not answered.
type Cancel struct {
	ActionID     string `json:"action_id"`
	ActionStatus string `json:"action_status"`
}

// EncodeCancel builds a cancel.
func EncodeCancel(context map[string]any, actionID string) ([]byte, error) {
	if actionID == "" {
		return nil, errors.New("a cancel names an action")
	}
	return encode(context, Cancel{ActionID: actionID, ActionStatus: StatusCancelled})
}

// DecodeCancel reads a cancel. It asks for cancelled and nothing else.
func DecodeCancel(body []byte) (map[string]any, Cancel, error) {
	context, raw, err := decode(body, ActionCancel)
	if err != nil {
		return context, Cancel{}, err
	}
	var c Cancel
	if err := json.Unmarshal(raw, &c); err != nil || c.ActionID == "" || c.ActionStatus != StatusCancelled {
		return context, Cancel{}, errors.New("the cancel action is incomplete")
	}
	if err := sameTransaction(context, c.ActionID); err != nil {
		return context, Cancel{}, err
	}
	return context, c, nil
}

// EncodeOnCancel builds the answer to a cancel: B's action, or its refusal.
func EncodeOnCancel(context map[string]any, result Result) ([]byte, error) {
	return encodeAnswer(context, result)
}

// DecodeOnCancel reads the answer to a cancel.
func DecodeOnCancel(body []byte, actionID, messageID string) (Result, error) {
	return decodeAnswer(body, ActionOnCancel, actionID, messageID)
}
