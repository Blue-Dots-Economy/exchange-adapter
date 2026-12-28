// Package actionentry is the Adapter's action entry (R2.2, W5-W8): the two
// perform paths of the exchange's own API host, served by the Adapter in front
// of signals-dpg.
//
// A perform call is passed to signals-dpg with the user's headers and body
// unchanged, plus the Adapter's Keycloak token in x-exchange-service-token.
// signals-dpg performs a local target as it always did. For a copy of another
// exchange's record it checks the acting user, keeps a copy row and returns an
// entry carrying an "exchange" block: the peer and the prepared request. For
// each such entry the Adapter routes the request to the peer's agreement and
// pack (route.go), sends it as a signed confirm and verifies the signed
// on_confirm (confirm.go), writes the answer to the copy row (apply.go), and
// rewrites the entry (Entry rewrite of docs/plans/R2.1-R2.3-Contracts.md).
//
// An answer with no "exchange" block is passed back byte for byte. The prepared
// request holds the user's private fields: it is never returned to the browser
// and never logged, and neither is any body.
package actionentry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/google/uuid"
)

const (
	pathPerform     = "/api/v1/action/perform"
	pathPerformBulk = "/api/v1/action/perform/bulk"

	// ServiceTokenHeader carries the Adapter's token to signals-dpg (A-4). Any
	// value the caller sent is replaced.
	ServiceTokenHeader = "x-exchange-service-token"

	maxRequestBytes  = 10 << 20
	maxResponseBytes = 32 << 20
	// copyConcurrency is how many copy entries of one bulk call are sent at once.
	copyConcurrency = 8

	codeNotAdmitted   = "EXCHANGE_NOT_ADMITTED"
	codeNotAvailable  = "ITEM_NOT_AVAILABLE"
	codeInternal      = "INTERNAL_SERVER_ERROR"
	statusFailed      = "failed"
	statusRequested   = "requested"
	notAvailableText  = "The record is no longer available on the other exchange."
	notAdmittedText   = "The other exchange does not accept this action for this record."
	internalErrorText = "An unexpected error occurred."
)

// hop-by-hop headers are not passed on (RFC 9110 7.6.1), and Accept-Encoding
// is not, so signals-dpg answers in a form the Adapter can read.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Handler serves the action entry.
type Handler struct {
	upstream       string // signals-dpg's base URL
	token          TokenSource
	upstreamClient *http.Client
	registry       Registry
	ownID          string
	sender         *sender
	queue          *Queue // nil: no retries
}

// Deps are what a Handler is built from.
type Deps struct {
	OwnID          string
	SignalsDpgURL  string
	Token          TokenSource
	Registry       Registry
	Signer         Signer
	Verifier       Verifier
	Keys           Keys         // encryption keys (C120, C121)
	Queue          *Queue       // retries (R25-7); nil sends once
	UpstreamClient *http.Client // calls to signals-dpg; nil means a 60 s client
	PeerClient     *http.Client // confirms; nil means a client with ConfirmTimeout
	ConfirmTimeout time.Duration
	Now            func() time.Time
	NewID          func() string
}

// New builds the Handler.
func New(d Deps) *Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = uuid.NewString
	}
	if d.ConfirmTimeout <= 0 {
		d.ConfirmTimeout = defaultConfirmTO
	}
	if d.UpstreamClient == nil {
		// No transparent decompression: the answer is read, and passed back, as
		// signals-dpg wrote it. Accept-Encoding is not forwarded either.
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DisableCompression = true
		d.UpstreamClient = &http.Client{Timeout: 60 * time.Second, Transport: transport}
	}
	if d.PeerClient == nil {
		d.PeerClient = &http.Client{Timeout: d.ConfirmTimeout}
	}
	return &Handler{
		upstream:       strings.TrimRight(d.SignalsDpgURL, "/"),
		token:          d.Token,
		upstreamClient: d.UpstreamClient,
		registry:       d.Registry,
		ownID:          d.OwnID,
		queue:          d.Queue,
		sender: &sender{
			ownID: d.OwnID, signer: d.Signer, verify: d.Verifier, keys: d.Keys, client: d.PeerClient,
			timeout: d.ConfirmTimeout, now: d.Now, newID: d.NewID,
		},
	}
}

// ServeHTTP passes a perform or update-status call through and completes the
// entries that name another exchange.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only the perform paths and update-status: a wrong module path must not
	// turn the Adapter into a proxy for the rest of signals-dpg's API.
	completeOne, okStatus := h.completeEntry, http.StatusCreated
	switch r.URL.Path {
	case pathPerform, pathPerformBulk:
	case updateStatusPath:
		completeOne, okStatus = h.completeStatusEntry, http.StatusOK
	case pathInternalUpdate:
		h.serveInternalUpdate(w, r)
		return
	default:
		writeError(w, http.StatusNotFound, "NOT_FOUND", "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "use POST")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "the request is too large")
		return
	}

	status, header, answer, err := h.forward(r, body)
	if err != nil {
		log.Errorf(r.Context(), err, "actionEntry: signals-dpg could not be reached")
		writeError(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "the service could not be reached")
		return
	}

	// Not tied to the user's connection: a confirm that was sent is answered and
	// written down even when the browser has gone, or B would hold an action
	// that A's row does not know. Each step has its own timeout.
	rewritten, newStatus, ok := h.complete(context.WithoutCancel(r.Context()), answer, okStatus, completeOne)
	if !ok {
		// Nothing to complete: the answer goes back as it came, byte for byte.
		copyHeader(w.Header(), header)
		w.WriteHeader(status)
		_, _ = w.Write(answer)
		return
	}
	copyHeader(w.Header(), header)
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	w.WriteHeader(newStatus)
	_, _ = w.Write(rewritten)
}

// forward sends the call to signals-dpg: the user's headers and body unchanged,
// with the Adapter's token in x-exchange-service-token in place of any value
// the caller sent. The token is a credential the caller must never choose, so
// it is removed even when the Adapter cannot get one (a local target still
// works; a copy target is then refused by signals-dpg as EXCHANGE_ROUTE_REQUIRED).
func (h *Handler) forward(r *http.Request, body []byte) (int, http.Header, []byte, error) {
	target := h.upstream + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	for name, values := range r.Header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	for _, name := range hopByHop {
		req.Header.Del(name)
	}
	req.Header.Del("Accept-Encoding")
	req.Header.Del("Content-Length")
	req.Header.Del(ServiceTokenHeader)
	if bearer, err := h.token.Bearer(r.Context()); err != nil {
		log.Warnf(r.Context(), "actionEntry: no Adapter token for signals-dpg; a copy target will be refused: %v", err)
	} else {
		req.Header.Set(ServiceTokenHeader, bearer)
	}
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		// Appended, never replaced: signals-dpg rate-limits on the client IP.
		if prior := r.Header.Get("X-Forwarded-For"); prior != "" {
			req.Header.Set("X-Forwarded-For", prior+", "+ip)
		} else {
			req.Header.Set("X-Forwarded-For", ip)
		}
	}

	res, err := h.upstreamClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(answer) > maxResponseBytes {
		return 0, nil, nil, fmt.Errorf("signals-dpg's answer is larger than %d bytes", maxResponseBytes)
	}
	return res.StatusCode, res.Header, answer, nil
}

func copyHeader(dst, src http.Header) {
	hidden := map[string]bool{}
	for _, name := range hopByHop {
		hidden[http.CanonicalHeaderKey(name)] = true
	}
	for name, values := range src {
		if hidden[http.CanonicalHeaderKey(name)] {
			continue
		}
		for _, v := range values {
			dst.Add(name, v)
		}
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": message})
}

type entry map[string]json.RawMessage

// complete finishes every entry of an answer that names another exchange and
// returns the rewritten answer and its HTTP code (R22-5): okStatus when every
// entry succeeded (201 for perform, 200 for update-status), 207 when some did,
// 422 when none did. ok is false when the answer has no entry with an
// "exchange" block: it is then passed on untouched.
func (h *Handler) complete(ctx context.Context, answer []byte, okStatus int,
	completeOne func(context.Context, entry) entry) (rewritten []byte, status int, ok bool) {
	if !bytes.Contains(answer, []byte(`"exchange"`)) {
		return nil, 0, false
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(answer, &envelope); err != nil {
		return nil, 0, false
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(envelope["results"], &raws); err != nil {
		return nil, 0, false
	}
	entries := make([]entry, len(raws))
	copies := false
	for i, raw := range raws {
		var e entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, 0, false
		}
		entries[i] = e
		if _, has := e["exchange"]; has {
			copies = true
		}
	}
	if !copies {
		return nil, 0, false
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, copyConcurrency)
	for i := range entries {
		if _, has := entries[i]["exchange"]; !has {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func(i int) {
			defer func() { <-slots; wg.Done() }()
			entries[i] = completeOne(ctx, entries[i])
		}(i)
	}
	wg.Wait()

	succeeded := 0
	out := make([]entry, len(entries))
	for i, e := range entries {
		out[i] = e
		var st string
		_ = json.Unmarshal(e["status"], &st)
		if st == "success" {
			succeeded++
		}
	}
	failed := len(out) - succeeded
	envelope["results"] = mustMarshal(out)
	envelope["summary"] = mustMarshal(map[string]int{"total": len(out), "succeeded": succeeded, "failed": failed})
	body, err := json.Marshal(envelope)
	if err != nil {
		return nil, 0, false
	}
	switch {
	case failed == 0:
		status = okStatus
	case succeeded == 0:
		status = http.StatusUnprocessableEntity
	default:
		status = http.StatusMultiStatus
	}
	return body, status, true
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// exchangeBlock is the "exchange" member of a copy entry (C100).
type exchangeBlock struct {
	Peer    string          `json:"peer"`
	Request json.RawMessage `json:"request"`
}

// completeEntry routes, sends and applies one copy entry and returns the entry
// the app will see: without the exchange block, and without the prepared
// request.
func (h *Handler) completeEntry(ctx context.Context, e entry) entry {
	delete2 := func(e entry) entry {
		out := make(entry, len(e))
		for k, v := range e {
			if k != "exchange" {
				out[k] = v
			}
		}
		return out
	}
	var st string
	_ = json.Unmarshal(e["status"], &st)
	if st != "success" {
		return delete2(e)
	}

	var block exchangeBlock
	var actionID string
	_ = json.Unmarshal(e["action_id"], &actionID)
	if err := json.Unmarshal(e["exchange"], &block); err != nil || actionID == "" {
		log.Errorf(ctx, errors.New("unreadable exchange block"), "actionEntry: a copy entry has no readable exchange block")
		return errorEntry(e, codeInternal, internalErrorText)
	}
	request, err := actionmsg.ParseRequest(block.Request)
	if err != nil {
		log.Errorf(ctx, err, "actionEntry: a copy entry carries no readable request (action %s)", actionID)
		return errorEntry(e, codeInternal, internalErrorText)
	}

	rt, err := route(ctx, h.registry, h.ownID, block.Peer, request)
	switch {
	case errors.Is(err, ErrNotAdmitted):
		log.Infof(ctx, "actionEntry: action %s not sent to %s: %v", actionID, block.Peer, err)
		h.apply(ctx, statusUpdate{ActionID: actionID, Peer: block.Peer, ActionStatus: statusFailed,
			ErrorCode: codeNotAdmitted, Message: notAdmittedText})
		return errorEntry(e, codeNotAdmitted, notAdmittedText)
	case err != nil:
		// A registry that cannot be asked is not an answer from the peer: the
		// row stays requested (R2.5 resends it).
		log.Errorf(ctx, err, "actionEntry: action %s to %s could not be routed", actionID, block.Peer)
		h.enqueue(ctx, jobConfirm, block.Peer, actionID, "0", block.Request)
		return delete2(e)
	}

	out := h.sender.confirm(ctx, rt, actionID)
	switch out.kind {
	case notAdmitted:
		log.Infof(ctx, "actionEntry: action %s: %s", actionID, out.reason)
		h.apply(ctx, statusUpdate{ActionID: actionID, Peer: rt.Peer.ID, ActionStatus: statusFailed,
			ErrorCode: codeNotAdmitted, Message: notAdmittedText})
		return errorEntry(e, codeNotAdmitted, notAdmittedText)
	case answered:
		return h.applyAnswer(ctx, e, rt.Peer.ID, actionID, out.result, block.Request)
	}
	// No answer: nothing is written, the row stays requested and the user is
	// told it is pending. Logged as EXCHANGE_UNAVAILABLE.
	log.Warnf(ctx, "actionEntry: EXCHANGE_UNAVAILABLE for action %s to %s: %s", actionID, rt.Peer.ID, out.reason)
	h.enqueue(ctx, jobConfirm, rt.Peer.ID, actionID, "0", block.Request)
	return delete2(e)
}

// statusFromResult is what B's answer writes to the copy row (C102, R22-5): its
// status, or failed with its code. A record that is gone or not live is
// ITEM_NOT_AVAILABLE.
func statusFromResult(peer, actionID string, result actionmsg.Result) statusUpdate {
	if result.Error == nil {
		return statusUpdate{ActionID: actionID, Peer: peer, ActionStatus: result.ActionStatus, UpdateCount: result.UpdateCount}
	}
	code, message := result.Error.Code, result.Error.Message
	if code == "TARGET_ITEM_NOT_FOUND" || code == "PROFILE_NOT_LIVE" {
		code, message = codeNotAvailable, notAvailableText
	}
	return statusUpdate{ActionID: actionID, Peer: peer, ActionStatus: statusFailed, ErrorCode: code, Message: message}
}

func isNotAdmitted(err error) bool { return errors.Is(err, ErrNotAdmitted) }

// applyAnswer writes B's verified answer to the copy row and shapes the entry.
func (h *Handler) applyAnswer(ctx context.Context, e entry, peer, actionID string, result actionmsg.Result, request json.RawMessage) entry {
	if !h.apply(ctx, statusFromResult(peer, actionID, result)) {
		// B's answer could not be written: the row stays requested, so the
		// confirm is resent and B's stored answer written again (R25-7).
		h.enqueue(ctx, jobConfirm, peer, actionID, "0", request)
	}
	if result.Error == nil {
		out := without(e, "exchange")
		out["action_status"] = mustMarshal(result.ActionStatus)
		out["update_count"] = mustMarshal(result.UpdateCount)
		return out
	}
	u := statusFromResult(peer, actionID, result)
	return errorEntry(e, u.ErrorCode, u.Message)
}

// apply writes to the copy row and reports whether it did. A failure is logged
// and does not change what the user is told: B's answer stands.
func (h *Handler) apply(ctx context.Context, u statusUpdate) bool {
	if err := h.applyStatus(ctx, u); err != nil {
		log.Errorf(ctx, err, "actionEntry: the copy row of action %s could not be updated", u.ActionID)
		return false
	}
	return true
}

// errorEntry is the error entry of the bulk envelope: index, status, error and
// message only. Nothing of the success entry stays, least of all the prepared
// request.
func errorEntry(e entry, code, message string) entry {
	out := entry{
		"status":  mustMarshal("error"),
		"error":   mustMarshal(code),
		"message": mustMarshal(message),
	}
	if index, ok := e["index"]; ok {
		out["index"] = index
	}
	return out
}
