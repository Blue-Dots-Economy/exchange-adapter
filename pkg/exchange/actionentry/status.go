package actionentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// R2.5: the update-status path (W12). signals-dpg answers the user's call and,
// for an action between exchanges, adds an "exchange" block to the entry (C114);
// the Adapter then tells the other exchange and removes the block.
//
//	kind status   B's owner responded: send on_status to A
//	kind cancel   A's user cancels a copy: send cancel to B, apply its on_cancel
//	kind contact  send update to B (the acting user's contact, after acceptance)
//
// None of these bodies is logged: they carry contact details.

const (
	// pathInternalUpdate is where this Adapter's own receiver hands over the
	// acting user's contact, after it applied B's status, so the update is sent
	// from the module that holds the keys. Loopback only, and not routed by any
	// front door.
	pathInternalUpdate = "/exchange/v1/internal/update"

	kindStatus  = "status"
	kindCancel  = "cancel"
	kindContact = "contact"

	codeUnavailable    = "EXCHANGE_UNAVAILABLE"
	unavailableText    = "The other exchange could not be reached. Please try again."
	codeEncryption     = exchangeenvelope.CodeEncryptionFailed
	notDeliveredFormat = "actionEntry: %s for action %s to %s: %s"
)

// statusExchange is the "exchange" member of an update-status entry (C114,
// C102 additions).
type statusExchange struct {
	Peer         string          `json:"peer"`
	Kind         string          `json:"kind"`
	ActionID     string          `json:"action_id"`
	ActionStatus string          `json:"action_status"`
	UpdateCount  *int            `json:"update_count"`
	Contact      json.RawMessage `json:"contact"`
}

// completeStatusEntry sends what an update-status entry asks for and returns the
// entry the app sees: without the exchange block.
func (h *Handler) completeStatusEntry(ctx context.Context, e entry) entry {
	clean := without(e, "exchange")
	var st string
	_ = json.Unmarshal(e["status"], &st)
	if st != "success" {
		return clean
	}
	var block statusExchange
	if err := json.Unmarshal(e["exchange"], &block); err != nil || block.Peer == "" || block.ActionID == "" {
		// The status change itself was made by signals-dpg; what was meant for
		// the other exchange is lost, which is logged.
		log.Errorf(ctx, errors.New("unreadable exchange block"), "actionEntry: an update-status entry has no readable exchange block")
		return clean
	}
	switch block.Kind {
	case kindStatus:
		h.sendStatus(ctx, block)
		return clean
	case kindContact:
		h.sendContact(ctx, block)
		return clean
	case kindCancel:
		return h.sendCancel(ctx, e, block)
	}
	log.Errorf(ctx, errors.New("unknown kind"), "actionEntry: an update-status entry names a kind this Adapter does not know")
	return clean
}

func without(e entry, name string) entry {
	out := make(entry, len(e))
	for k, v := range e {
		if k != name {
			out[k] = v
		}
	}
	return out
}

// peerRole is what the peer is to us in the agreement.
type peerRole int

const (
	asRequester peerRole = iota // the peer may ask us: B answering A
	asSource                    // we take the peer's records: A writing to B
)

// peer finds an exchange we agreed with in the role a message needs.
func (h *Handler) peer(ctx context.Context, id string, role peerRole) (model.AdmittedNetwork, error) {
	networks, err := h.registry.AdmittedNetworks(ctx)
	if err != nil {
		return model.AdmittedNetwork{}, fmt.Errorf("the registry could not be asked: %w", err)
	}
	for _, n := range networks {
		if n.ID != id {
			continue
		}
		if (role == asRequester && n.IsRequester()) || (role == asSource && n.IsSource()) {
			return n, nil
		}
	}
	return model.AdmittedNetwork{}, fmt.Errorf("%w: %s", ErrNotAdmitted, id)
}

// deliver sends one message that has no answer content (on_status, update) and
// classifies what became of it.
func (h *Handler) deliver(ctx context.Context, peerID string, role peerRole, action, actionID string,
	encode func(map[string]any) ([]byte, error)) outcome {
	peer, err := h.peer(ctx, peerID, role)
	switch {
	case errors.Is(err, ErrNotAdmitted):
		return outcome{kind: notAdmitted, reason: err.Error()}
	case err != nil:
		return outcome{reason: err.Error()}
	}
	destination, err := endpointURL(peer.DiscoveryURL, "/"+action)
	if err != nil {
		return outcome{kind: notAdmitted, reason: err.Error()}
	}
	return h.sender.call(ctx, peerID, destination, action, actionID, h.sender.newID(), encode)
}

// needsRetry: no answer, a key not yet published, or a payload the peer could
// not decrypt (its key may have rotated). A refusal for any other reason will
// not change by sending again.
func needsRetry(o outcome) bool {
	return o.kind == noAnswer || (o.kind == notAdmitted && o.retry) ||
		(o.kind == refused && o.code == codeEncryption)
}

// sendStatus tells A what B's owner answered (R25-2). It is sent once; what
// got no answer is queued for retry (R25-7). The owner's answer on B stands
// whatever becomes of it.
func (h *Handler) sendStatus(ctx context.Context, b statusExchange) {
	if b.ActionStatus == "" || b.UpdateCount == nil {
		log.Errorf(ctx, errors.New("incomplete status block"), "actionEntry: a status entry for action %s names no status or update count", b.ActionID)
		return
	}
	st := actionmsg.Status{ActionID: b.ActionID, ActionStatus: b.ActionStatus, UpdateCount: *b.UpdateCount}
	if hasContent(b.Contact) {
		c, err := actionmsg.ParseContact(b.Contact)
		if err != nil {
			log.Errorf(ctx, err, "actionEntry: the contact of action %s is not sent: it is not a contact", b.ActionID)
			return
		}
		st.Contact = c
	}
	h.deliverStatus(ctx, b.Peer, st, true)
}

// deliverStatus sends an on_status; enqueue says whether a failure that may pass
// is queued (a retry that fails does not queue itself again).
func (h *Handler) deliverStatus(ctx context.Context, peerID string, st actionmsg.Status, enqueue bool) outcome {
	out := h.deliver(ctx, peerID, asRequester, actionmsg.ActionOnStatus, st.ActionID,
		func(c map[string]any) ([]byte, error) { return actionmsg.EncodeOnStatus(c, st) })
	h.logDelivery(ctx, "on_status", st.ActionID, peerID, out)
	if enqueue && needsRetry(out) {
		h.enqueue(ctx, jobOnStatus, peerID, st.ActionID, fmt.Sprint(st.UpdateCount), st)
	}
	return out
}

// sendContact sends the acting user's contact to B (R25-5).
func (h *Handler) sendContact(ctx context.Context, b statusExchange) {
	c, err := actionmsg.ParseContact(b.Contact)
	if err != nil || len(c) == 0 || b.ActionStatus == "" {
		log.Errorf(ctx, errors.New("incomplete contact block"), "actionEntry: the contact for action %s is not sent: the block is incomplete", b.ActionID)
		return
	}
	h.deliverContact(ctx, b.Peer, actionmsg.ContactUpdate{ActionID: b.ActionID, ActionStatus: b.ActionStatus, Contact: c}, true)
}

func (h *Handler) deliverContact(ctx context.Context, peerID string, u actionmsg.ContactUpdate, enqueue bool) outcome {
	out := h.deliver(ctx, peerID, asSource, actionmsg.ActionUpdate, u.ActionID,
		func(c map[string]any) ([]byte, error) { return actionmsg.EncodeUpdate(c, u) })
	h.logDelivery(ctx, "update", u.ActionID, peerID, out)
	if enqueue && needsRetry(out) {
		h.enqueue(ctx, jobUpdate, peerID, u.ActionID, u.ActionStatus, u)
	}
	return out
}

func (h *Handler) logDelivery(ctx context.Context, what, actionID, peerID string, o outcome) {
	if o.kind == acked {
		return
	}
	log.Warnf(ctx, notDeliveredFormat, what, actionID, peerID, o.reason)
}

func (h *Handler) enqueue(ctx context.Context, kind, peerID, actionID, discriminator string, payload any) {
	if h.queue == nil {
		log.Warnf(ctx, "actionEntry: no retry queue: the %s for action %s to %s is not retried", kind, actionID, peerID)
		return
	}
	if err := h.queue.Enqueue(ctx, kind, peerID, actionID, discriminator, payload); err != nil {
		log.Errorf(ctx, err, "actionEntry: the %s for action %s to %s could not be queued for retry", kind, actionID, peerID)
	}
}

// sendCancel sends A's user's cancel to B and applies B's answer to the copy
// row (R25-3). The row is changed only by B's on_cancel.
func (h *Handler) sendCancel(ctx context.Context, e entry, b statusExchange) entry {
	messageID := h.sender.newID()
	peer, err := h.peer(ctx, b.Peer, asSource)
	if err != nil {
		log.Infof(ctx, "actionEntry: cancel of action %s not sent to %s: %v", b.ActionID, b.Peer, err)
		if errors.Is(err, ErrNotAdmitted) {
			return errorEntry(e, codeNotAdmitted, notAdmittedText)
		}
		return errorEntry(e, codeUnavailable, unavailableText)
	}
	destination, err := endpointURL(peer.DiscoveryURL, "/"+actionmsg.ActionCancel)
	if err != nil {
		return errorEntry(e, codeNotAdmitted, notAdmittedText)
	}
	out := h.sender.call(ctx, b.Peer, destination, actionmsg.ActionCancel, b.ActionID, messageID,
		func(c map[string]any) ([]byte, error) { return actionmsg.EncodeCancel(c, b.ActionID) })
	h.logDelivery(ctx, "cancel", b.ActionID, b.Peer, out)
	if out.kind != acked {
		if out.kind == notAdmitted && !out.retry {
			return errorEntry(e, codeNotAdmitted, notAdmittedText)
		}
		return errorEntry(e, codeUnavailable, unavailableText)
	}
	result, err := actionmsg.DecodeOnCancel(out.answer, b.ActionID, messageID)
	if err != nil {
		log.Warnf(ctx, notDeliveredFormat, "on_cancel", b.ActionID, b.Peer, err.Error())
		return errorEntry(e, codeUnavailable, unavailableText)
	}
	if result.Error != nil {
		return errorEntry(e, result.Error.Code, result.Error.Message)
	}
	h.apply(ctx, statusUpdate{ActionID: b.ActionID, Peer: b.Peer, ActionStatus: result.ActionStatus, UpdateCount: result.UpdateCount})
	done := without(e, "exchange")
	done["action_status"] = mustMarshal(result.ActionStatus)
	done["update_count"] = mustMarshal(result.UpdateCount)
	return done
}

// serveInternalUpdate takes the acting user's contact from this Adapter's own
// receiver and sends it to B as an update (R25-5). Only loopback may call it.
func (h *Handler) serveInternalUpdate(w http.ResponseWriter, r *http.Request) {
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err != nil || !net.ParseIP(ip).IsLoopback() {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "use POST")
		return
	}
	var in statusExchange
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&in); err != nil ||
		strings.TrimSpace(in.Peer) == "" || strings.TrimSpace(in.ActionID) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "peer, action_id, action_status and contact are required")
		return
	}
	c, err := actionmsg.ParseContact(in.Contact)
	if err != nil || len(c) == 0 || in.ActionStatus == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "peer, action_id, action_status and contact are required")
		return
	}
	// Not tied to the caller's connection: it asked for a send and does not wait for it.
	ctx := context.WithoutCancel(r.Context())
	h.deliverContact(ctx, in.Peer, actionmsg.ContactUpdate{ActionID: in.ActionID, ActionStatus: in.ActionStatus, Contact: c}, true)
	w.WriteHeader(http.StatusAccepted)
}

func hasContent(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null"
}
