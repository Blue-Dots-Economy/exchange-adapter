package actionentry

import (
	"context"
	"encoding/json"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
)

// RetryEvery is how often the retry worker looks for a message that is due.
const RetryEvery = 15 * time.Second

// RunRetries sends the queued messages that are due, until ctx ends (R25-7,
// W14). Several workers may run (one per module of the same Adapter, or more
// Adapters on one Redis): a job is claimed atomically.
func (h *Handler) RunRetries(ctx context.Context, every time.Duration) {
	if h.queue == nil {
		return
	}
	if every <= 0 {
		every = RetryEvery
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		h.RetryDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RetryDue sends every queued message that is due now, once each.
func (h *Handler) RetryDue(ctx context.Context) {
	if h.queue == nil {
		return
	}
	for ctx.Err() == nil {
		j, payload, ok, err := h.queue.next(ctx)
		if err != nil {
			log.Errorf(ctx, err, "actionEntry: the retry queue could not be read")
			return
		}
		if !ok {
			return
		}
		if !h.runJob(ctx, j, payload) {
			if err := h.queue.done(ctx, j); err != nil {
				log.Errorf(ctx, err, "actionEntry: the %s for action %s could not be removed from the retry queue", j.Kind, j.ActionID)
			}
			continue
		}
		gaveUp, err := h.queue.retry(ctx, j)
		switch {
		case err != nil:
			log.Errorf(ctx, err, "actionEntry: the %s for action %s could not be rescheduled", j.Kind, j.ActionID)
		case gaveUp:
			log.Warnf(ctx, "actionEntry: the %s for action %s to %s is not delivered after %s; given up", j.Kind, j.ActionID, j.Peer, RetryGiveUp)
		}
	}
}

// runJob sends one queued message and reports whether it should be tried
// again. A message that is delivered, or refused for a reason that sending
// again will not change, is finished.
func (h *Handler) runJob(ctx context.Context, j job, payload []byte) (again bool) {
	switch j.Kind {
	case jobOnStatus:
		var st actionmsg.Status
		if json.Unmarshal(payload, &st) != nil {
			return false
		}
		return needsRetry(h.deliverStatus(ctx, j.Peer, st, false))
	case jobUpdate:
		var u actionmsg.ContactUpdate
		if json.Unmarshal(payload, &u) != nil {
			return false
		}
		return needsRetry(h.deliverContact(ctx, j.Peer, u, false))
	case jobConfirm:
		return h.retryConfirm(ctx, j, payload)
	}
	log.Errorf(ctx, nil, "actionEntry: a retry of an unknown kind %q was dropped", j.Kind)
	return false
}

// retryConfirm sends the confirm of a copy row that is still requested again.
// B answers a repeat with the action it holds (same action_id), and the answer
// is written to the copy row as on the first send; the user's own call was
// answered long ago, so there is no entry to rewrite.
func (h *Handler) retryConfirm(ctx context.Context, j job, payload []byte) bool {
	request, err := actionmsg.ParseRequest(payload)
	if err != nil {
		log.Errorf(ctx, err, "actionEntry: the confirm for action %s cannot be read again and is dropped", j.ActionID)
		return false
	}
	rt, err := route(ctx, h.registry, h.ownID, j.Peer, request)
	switch {
	case isNotAdmitted(err):
		h.apply(ctx, statusUpdate{ActionID: j.ActionID, Peer: j.Peer, ActionStatus: statusFailed,
			ErrorCode: codeNotAdmitted, Message: notAdmittedText})
		return false
	case err != nil:
		log.Errorf(ctx, err, "actionEntry: the confirm for action %s to %s could not be routed", j.ActionID, j.Peer)
		return true
	}
	out := h.sender.confirm(ctx, rt, j.ActionID)
	switch out.kind {
	case notAdmitted:
		if out.retry {
			return true
		}
		h.apply(ctx, statusUpdate{ActionID: j.ActionID, Peer: rt.Peer.ID, ActionStatus: statusFailed,
			ErrorCode: codeNotAdmitted, Message: notAdmittedText})
		return false
	case answered:
		// Retried until B's answer is written to the copy row.
		return !h.apply(ctx, statusFromResult(rt.Peer.ID, j.ActionID, out.result))
	}
	log.Warnf(ctx, "actionEntry: confirm retry for action %s to %s: %s", j.ActionID, rt.Peer.ID, out.reason)
	return true
}
