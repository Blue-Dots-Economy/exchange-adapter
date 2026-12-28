package exchangeaction

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/google/uuid"
)

// The receiver steps of R2.5 (W13, C115): on_status (B tells A the answer to a
// request A sent), update (A sends its user's contact to B, after B accepted)
// and cancel (A withdraws a request B has not answered). Each comes from an
// exchange the step's predecessors verified: signature (validateSign), active
// agreement in the right direction (checkCrossNetworkRequester) and a
// decrypted action (openAction). That the row belongs to the sender is
// signals-dpg's check, through exchange.peer (C102 additions).
//
// What reaches signals-dpg is the Adapter's own call to update-status, with the
// Adapter's Keycloak token. No body, contact or token is ever logged.

const (
	updateStatusPath = "/api/v1/action/update-status"
	internalUpdate   = "/exchange/v1/internal/update"
	// handOverTimeout bounds the hand-over of a contact to this Adapter's own
	// action entry; the send to the other exchange is its job, not the ack's.
	handOverTimeout = 5 * time.Second
)

func notOpened() error {
	return model.NewBadReqErr(exchangeenvelope.CodeEncryptionFailed,
		errors.New("the message's action was not decrypted: list openAction before exchangeAction"))
}

// statusEntry is one entry of update-status's bulk answer, as far as this step
// reads it.
type statusEntry struct {
	Status       string `json:"status"`
	Error        string `json:"error"`
	Message      string `json:"message"`
	ActionStatus string `json:"action_status"`
	UpdateCount  *int   `json:"update_count"`
	Exchange     *struct {
		Peer     string          `json:"peer"`
		Kind     string          `json:"kind"`
		ActionID string          `json:"action_id"`
		Contact  json.RawMessage `json:"contact"`
	} `json:"exchange"`
}

func (s *Step) runPeerMessage(ctx *model.StepContext, action string) error {
	if !exchangeenvelope.Opened(ctx) {
		return notOpened()
	}
	becknContext, sender, err := peerContext(ctx.Body)
	if err != nil {
		return model.NewBadReqErr("", err)
	}
	switch action {
	case actionmsg.ActionOnStatus:
		_, st, err := actionmsg.DecodeOnStatus(ctx.Body)
		if err != nil {
			return model.NewBadReqErr("", err)
		}
		return s.onStatus(ctx, sender, st)
	case actionmsg.ActionUpdate:
		_, u, err := actionmsg.DecodeUpdate(ctx.Body)
		if err != nil {
			return model.NewBadReqErr("", err)
		}
		return s.onUpdate(ctx, sender, u)
	default:
		_, c, err := actionmsg.DecodeCancel(ctx.Body)
		if err != nil {
			return model.NewBadReqErr("", err)
		}
		return s.onCancel(ctx, becknContext, sender, c)
	}
}

// peerContext reads and checks the context of a message: a sender, a
// transaction that is an action id, a message id.
func peerContext(body []byte) (map[string]any, string, error) {
	_, becknContext, becknErr := model.ExtractContext(body)
	if becknErr != nil {
		return nil, "", errors.New("the message has no context")
	}
	sender := model.ResolveCallerID(becknContext, model.RoleBPP)
	if sender == "" {
		return nil, "", errors.New("context.senderId is missing")
	}
	transactionID, _ := becknContext["transactionId"].(string)
	if _, err := uuid.Parse(transactionID); err != nil {
		return nil, "", errors.New("context.transactionId is not the action's id (a UUID)")
	}
	if _, ok := becknContext["messageId"].(string); !ok {
		return nil, "", errors.New("context.messageId is missing")
	}
	return becknContext, sender, nil
}

// onStatus applies B's answer to A's copy row (R25-2) and, when signals-dpg A
// answers with the acting user's contact for the first time a reveal status is
// applied, hands it to this Adapter's action entry to send to B as an update
// (R25-5).
func (s *Step) onStatus(ctx *model.StepContext, sender string, st actionmsg.Status) error {
	exchange := map[string]any{"peer": sender, "update_count": st.UpdateCount}
	if st.Contact != nil {
		exchange["contact"] = st.Contact
	}
	entry, err := s.updateStatus(ctx, map[string]any{
		"action_id": st.ActionID, "action_status": st.ActionStatus, "exchange": exchange,
	})
	if err != nil {
		log.Errorf(ctx, err, "exchangeAction: signals-dpg did not take an on_status from %s", sender)
		return downstreamUnavailable("this exchange could not take the status")
	}
	if entry.Status != "success" {
		return refusal(entry)
	}
	if entry.Exchange != nil && entry.Exchange.Kind == "contact" && hasContent(entry.Exchange.Contact) {
		// A failed hand-over is logged, not refused: B's status is applied, and
		// a resent on_status would not bring the contact block again.
		if err := s.handOver(ctx, sender, st, entry.Exchange.Contact); err != nil {
			log.Errorf(ctx, err, "exchangeAction: the contact for action %s could not be handed over to be sent to %s", st.ActionID, sender)
		}
	}
	log.Infof(ctx, "exchangeAction: applied an on_status from %s (%s)", sender, st.ActionStatus)
	return nil
}

// onUpdate stores A's contact on B's row (R25-5). signals-dpg refuses it unless
// the row's status reveals contact (CONTACT_NOT_REVEALED).
func (s *Step) onUpdate(ctx *model.StepContext, sender string, u actionmsg.ContactUpdate) error {
	entry, err := s.updateStatus(ctx, map[string]any{
		"action_id": u.ActionID, "action_status": u.ActionStatus,
		"exchange": map[string]any{"peer": sender, "contact": u.Contact},
	})
	if err != nil {
		log.Errorf(ctx, err, "exchangeAction: signals-dpg did not take an update from %s", sender)
		return downstreamUnavailable("this exchange could not take the contact")
	}
	if entry.Status != "success" {
		return refusal(entry)
	}
	log.Infof(ctx, "exchangeAction: stored a contact from %s", sender)
	return nil
}

// onCancel applies A's cancel on B's row, for the source of that request only,
// and answers with on_cancel: B's action, or the code signals-dpg refused with
// (R25-3, for example RECEIVER_ALREADY_ACTED).
func (s *Step) onCancel(ctx *model.StepContext, becknContext map[string]any, sender string, c actionmsg.Cancel) error {
	entry, err := s.updateStatus(ctx, map[string]any{
		"action_id": c.ActionID, "action_status": actionmsg.StatusCancelled,
		"exchange": map[string]any{"peer": sender},
	})
	if err != nil {
		log.Errorf(ctx, err, "exchangeAction: signals-dpg did not take a cancel from %s", sender)
		return downstreamUnavailable("this exchange could not take the cancel")
	}
	result := actionmsg.Result{Error: &actionmsg.Error{Code: entry.Error, Message: entry.Message}}
	switch {
	case entry.Status == "success" && entry.ActionStatus != "" && entry.UpdateCount != nil:
		result = actionmsg.Result{ActionID: c.ActionID, ActionStatus: entry.ActionStatus, UpdateCount: *entry.UpdateCount}
	case entry.Status == "success":
		log.Errorf(ctx, errors.New("incomplete entry"), "exchangeAction: signals-dpg's answer to a cancel names no status or update count")
		return downstreamUnavailable("this exchange could not take the cancel")
	case entry.Error == "":
		return downstreamUnavailable("this exchange could not take the cancel")
	}
	out, err := actionmsg.EncodeOnCancel(actionmsg.AnswerContext(becknContext, actionmsg.ActionOnCancel, s.now()), result)
	if err != nil {
		return fmt.Errorf("exchangeAction: building the answer: %w", err)
	}
	ctx.ResponseBody = out
	if result.Error != nil {
		log.Infof(ctx, "exchangeAction: refused a cancel from %s: %s", sender, result.Error.Code)
	} else {
		log.Infof(ctx, "exchangeAction: took a cancel from %s", sender)
	}
	return nil
}

// updateStatus calls signals-dpg's update-status as the Adapter with one entry
// and reads the one entry back. The error is for anything that is not an
// answer about the entry: signals-dpg down, not trusting the token, or an
// answer that is not the bulk envelope.
func (s *Step) updateStatus(ctx context.Context, entry map[string]any) (statusEntry, error) {
	body, err := json.Marshal([]any{entry})
	if err != nil {
		return statusEntry{}, err
	}
	status, raw, err := s.postTo(ctx, updateStatusPath, body)
	if err != nil {
		return statusEntry{}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status >= 500 || status == http.StatusNotFound {
		return statusEntry{}, fmt.Errorf("signals-dpg answered %d", status)
	}
	var envelope struct {
		Results []statusEntry `json:"results"`
		Error   string        `json:"error"`
		Message string        `json:"message"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return statusEntry{}, fmt.Errorf("signals-dpg answered %d with something that is not readable", status)
	}
	if len(envelope.Results) != 1 {
		if envelope.Error != "" {
			// A request-level refusal: the entry was not even looked at.
			return statusEntry{Status: "error", Error: envelope.Error, Message: envelope.Message}, nil
		}
		return statusEntry{}, fmt.Errorf("signals-dpg answered %d with %d entries for one", status, len(envelope.Results))
	}
	return envelope.Results[0], nil
}

// refusal is the NACK for an entry signals-dpg refused: its code, so the other
// exchange can tell a row that does not exist from one that is not its own.
func refusal(e statusEntry) error {
	code := e.Error
	if code == "" {
		code = "INVALID_PAYLOAD"
	}
	status := http.StatusBadRequest
	switch code {
	case "ACTION_NOT_FOUND":
		status = http.StatusNotFound
	case "NOT_EXCHANGE_ROW", "CONTACT_NOT_REVEALED", "RECEIVER_ALREADY_ACTED", "ACTION_CANCELLED":
		status = http.StatusConflict
	}
	return model.NewCodedErr(status, code, errors.New(e.Message))
}

// handOver gives the acting user's contact to this Adapter's action entry, which
// holds the keys to send it to B as an update. Loopback, never logged.
func (s *Step) handOver(ctx context.Context, peer string, st actionmsg.Status, contact json.RawMessage) error {
	body, err := json.Marshal(map[string]any{
		"peer": peer, "action_id": st.ActionID, "action_status": st.ActionStatus, "contact": contact,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, handOverTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.AdapterURL+internalUpdate, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("the action entry could not be reached: %w", err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxResponseBytes))
	if res.StatusCode != http.StatusAccepted {
		return fmt.Errorf("the action entry answered %d", res.StatusCode)
	}
	return nil
}

func hasContent(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null"
}
