package handshake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/jsonmapper"
)

// HandshakeRequest states.
const (
	statePending = "pending"
	stateGranted = "granted"
	stateDenied  = "denied"
	stateExpired = "expired"
	// stateWithdrawn: the taker withdrew a request that was pending.
	stateWithdrawn = "withdrawn"

	incoming = "incoming"
	outgoing = "outgoing"
)

// Paths on a peer's front door where handshake messages are sent.
const (
	PathRequest   = "/exchange/v1/handshake/request"
	PathAccepted  = "/exchange/v1/handshake/accepted"
	PathWithdrawn = "/exchange/v1/handshake/withdrawn"
)

// ActorPeer is the actor recorded for a change another exchange's message made.
const ActorPeer = "peer"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Keys reads this exchange's signing keyset.
type Keys interface {
	Keyset(ctx context.Context, keyID string) (*model.Keyset, error)
}

// Error is a failure with the HTTP status and code it is reported as.
type Error struct {
	Status  int
	Code    string
	Message string
	// Problems are listed in the answer when set: what is wrong with a
	// mapping the Operator wrote (MAPPING_INVALID).
	Problems []jsonmapper.Problem
	// Packs are listed in the answer when set: the packs a refusal is about
	// (PACKS_ALREADY_GRANTED, REQUEST_PENDING).
	Packs []string
}

func (e *Error) Error() string { return e.Message }

func fail(status int, code, format string, args ...any) error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func badRequest(err error) error {
	return fail(http.StatusBadRequest, "INVALID_REQUEST", "%s", err.Error())
}

func notFound(format string, args ...any) error {
	return fail(http.StatusNotFound, "NOT_FOUND", format, args...)
}

func conflict(format string, args ...any) error {
	return fail(http.StatusConflict, "CONFLICT", format, args...)
}

// notPending refuses a change that needs a pending request.
func notPending(format string, args ...any) error {
	return fail(http.StatusConflict, "NOT_PENDING", format, args...)
}

func peerFailed(err error) error {
	return fail(http.StatusBadGateway, "PEER_UNVERIFIED", "%s", err.Error())
}

// Service runs the handshake for one exchange. Its state lives in the registry.
type Service struct {
	ExchangeID string
	Registry   *Registry
	Fetcher    *Fetcher
	Signals    *Signals
	Keys       Keys
	Sender     *http.Client
	Scheme     string // https, except in tests
	RequestTTL time.Duration
	Now        func() time.Time
	// Publisher is set on the Operator module: this exchange's own entry and
	// published documents (register and publish).
	Publisher *Publisher
	// Mapper checks and runs a mapping the Operator wrote (M2, M3); one is made
	// on first use when nil.
	Mapper *jsonmapper.Mapper
	// Sample asks a peer for one record of a pack, as a sync does (M3). Nil
	// means no live sample can be taken.
	Sample SampleFunc
	// SyncNow starts a sync of one exchange now, due or not, in the
	// background (the crawler's SyncNow). Nil means this Adapter does not sync.
	SyncNow func(exchangeID string) error

	// checksMu keeps one read and write of a peer's schema checks at a time:
	// the sync's Gate and Report and the Operator's resume (R2.7).
	checksMu sync.Mutex
}

// What SyncNow answers when it cannot start a sync.
var (
	ErrSyncOff  = errors.New("syncing other exchanges is not enabled on this Adapter")
	ErrSyncBusy = errors.New("a sync is already running; try again when it ends")
)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ---- views ------------------------------------------------------------------

// ExchangeView is a peer as the Operator sees it.
type ExchangeView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	Source      []string  `json:"source"`
	Requester   []string  `json:"requester"`
	Mappings    []Mapping `json:"schemaMappings"`
	Revision    int64     `json:"descriptorRevision,omitempty"`
	Fingerprint string    `json:"keyFingerprint,omitempty"`
	// SchemaChecks is each agreed pack's schema check (R2.7): ok or paused.
	SchemaChecks []SchemaCheckView `json:"schemaChecks"`
}

// PreviewView is another exchange's verified documents, before connecting.
type PreviewView struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Operator         string   `json:"operator"`
	Status           string   `json:"status"`
	Revision         int64    `json:"revision"`
	Fingerprint      string   `json:"keyFingerprint"`
	SchemaPacks      []string `json:"schemaPacks"`
	AgeGatedDomains  []string `json:"ageGatedDomains"`
	OperatingProfile []string `json:"operatingProfile"`
	OwnSchemas       []string `json:"ownSchemas"`
	// Connection is what already stands between this exchange and that one.
	Connection ConnectionView `json:"connection"`
}

// ConnectionView is the relationship with an exchange, as the console needs it
// to offer only packs not yet granted or asked for (Q2).
type ConnectionView struct {
	// Status is active or suspended when it grants us packs, else none.
	Status           string   `json:"status"`
	GrantedPacks     []string `json:"grantedPacks"`
	PendingRequestID string   `json:"pendingRequestId,omitempty"`
	PendingPacks     []string `json:"pendingPacks"`
}

// RequestView is a HandshakeRequest.
type RequestView struct {
	RequestID     string    `json:"requestId"`
	Peer          string    `json:"peer"`
	Direction     string    `json:"direction"`
	State         string    `json:"state"`
	SchemaPacks   []string  `json:"schemaPacks"`
	GrantedPacks  []string  `json:"grantedPacks"`
	Mappings      []Mapping `json:"mappings"`
	IssuedAt      string    `json:"issuedAt"`
	ExpiresAt     string    `json:"expiresAt"`
	DeliveredAt   string    `json:"deliveredAt,omitempty"`
	DeliveryError string    `json:"deliveryError,omitempty"`
}

// EventView is a HandshakeEvent.
type EventView struct {
	ExchangeID   string   `json:"exchangeId"`
	RequestID    string   `json:"requestId,omitempty"`
	Action       string   `json:"action"`
	Actor        string   `json:"actor"`
	StatusBefore string   `json:"statusBefore,omitempty"`
	StatusAfter  string   `json:"statusAfter,omitempty"`
	SchemaPacks  []string `json:"schemaPacks,omitempty"`
	Result       string   `json:"result"`
	Error        string   `json:"error,omitempty"`
	// Detail is JSON text: why a pack's sync paused or its schema changed.
	Detail string `json:"detail,omitempty"`
	Time   string `json:"time"`
}

func exchangeView(e Record) ExchangeView {
	roles := asRecord(e["federationRole"])
	src := asRecord(roles[directionSource])
	v := ExchangeView{
		Source:       sorted(stringsOf(src["schemaPacks"])),
		Requester:    sorted(stringsOf(asRecord(roles[directionRequester])["schemaPacks"])),
		Mappings:     sortedMappings(mappingsOf(src["schemaMappings"])),
		Revision:     intOf(e["revision"]),
		Fingerprint:  keyFingerprint(e),
		SchemaChecks: schemaCheckViews(e),
	}
	v.ID, _ = e["participantId"].(string)
	v.Name, _ = e["name"].(string)
	v.Status, _ = e["status"].(string)
	return v
}

func requestView(r Record) RequestView {
	v := RequestView{
		SchemaPacks:  sorted(stringsOf(r["schemaPacks"])),
		GrantedPacks: sorted(stringsOf(r["grantedPacks"])),
		Mappings:     sortedMappings(mappingsOf(r["mappings"])),
	}
	for field, dst := range map[string]*string{
		"requestId": &v.RequestID, "peer": &v.Peer, "direction": &v.Direction, "state": &v.State,
		"issuedAt": &v.IssuedAt, "expiresAt": &v.ExpiresAt, "deliveredAt": &v.DeliveredAt,
		"deliveryError": &v.DeliveryError,
	} {
		*dst, _ = r[field].(string)
	}
	return v
}

// ---- Operator actions -------------------------------------------------------

// Exchanges lists every peer in the registry.
func (s *Service) Exchanges(ctx context.Context) ([]ExchangeView, error) {
	rows, err := s.Registry.Search(ctx, entityParticipant, nil)
	if err != nil {
		return nil, err
	}
	out := []ExchangeView{}
	for _, r := range rows {
		if id, _ := r["participantId"].(string); id == s.ExchangeID || r["type"] != "node" {
			continue
		}
		out = append(out, exchangeView(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Exchange returns one peer.
func (s *Service) Exchange(ctx context.Context, id string) (ExchangeView, error) {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return ExchangeView{}, err
	}
	return exchangeView(e), nil
}

func (s *Service) peerEntry(ctx context.Context, id string) (Record, error) {
	if id == s.ExchangeID {
		return nil, notFound("%s is this exchange, not a peer", id)
	}
	e, err := s.participant(ctx, id)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, notFound("%s is not in our registry", id)
	}
	return e, nil
}

// Preview fetches and verifies another exchange's documents.
func (s *Service) Preview(ctx context.Context, domain string) (PreviewView, error) {
	if domain == s.ExchangeID {
		return PreviewView{}, badRequest(errors.New("that is this exchange"))
	}
	p, err := s.Fetcher.Fetch(ctx, domain)
	if err != nil {
		return PreviewView{}, peerFailed(err)
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return PreviewView{}, err
	}
	operator := asRecord(p.Descriptor["operator"])
	v := PreviewView{
		ID: p.NetworkID(), Name: p.Name(), Status: p.Status(), Revision: p.Revision(),
		Fingerprint: p.Fingerprint(), SchemaPacks: sorted(p.SchemaPacks),
		AgeGatedDomains:  sorted(stringsOf(p.Descriptor["ageGatedDomains"])),
		OperatingProfile: stringsOf(p.Descriptor["operatingProfile"]),
		OwnSchemas:       []string{},
	}
	if v.Connection, err = s.connection(ctx, p.NetworkID()); err != nil {
		return PreviewView{}, err
	}
	v.Operator, _ = operator["name"].(string)
	for _, sc := range schemas {
		v.OwnSchemas = append(v.OwnSchemas, sc.PackURL(s.ExchangeID))
	}
	return v, nil
}

// Connect asks another exchange for its packs: a signed request it approves or rejects.
func (s *Service) Connect(ctx context.Context, actor, peerID string, packs []string, mappings []Mapping) (RequestView, error) {
	if peerID == s.ExchangeID {
		return RequestView{}, badRequest(errors.New("that is this exchange"))
	}
	packs = sorted(packs)
	if len(packs) == 0 {
		return RequestView{}, badRequest(errors.New("name the packs to ask for"))
	}
	if err := s.checkRelationship(ctx, peerID, packs); err != nil {
		return RequestView{}, err
	}
	p, err := s.Fetcher.Fetch(ctx, peerID)
	if err != nil {
		return RequestView{}, peerFailed(err)
	}
	if p.Status() != "Active" {
		return RequestView{}, conflict("%s declares itself %s", peerID, p.Status())
	}
	published := setOf(p.SchemaPacks)
	for _, pk := range packs {
		if !published[pk] {
			return RequestView{}, badRequest(fmt.Errorf("%s does not publish %s", peerID, pk))
		}
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return RequestView{}, err
	}
	if err := s.checkRequestMappings(ctx, p, packs, mappings, schemas); err != nil {
		return RequestView{}, err
	}
	if mappings, err = s.storeContents(peerID, mappings); err != nil {
		return RequestView{}, err
	}
	now := s.now()
	msg := Message{Type: typeRequest, RequestID: uuid.NewString(), From: s.ExchangeID, To: peerID,
		SchemaPacks: packs, IssuedAt: now, ExpiresAt: now.Add(s.ttl())}
	doc, err := s.sign(ctx, msg.document())
	if err != nil {
		return RequestView{}, err
	}
	maps := make([]any, 0, len(mappings))
	for _, m := range sortedMappings(mappings) {
		maps = append(maps, m.record())
	}
	rec := Record{
		"requestId": msg.RequestID, "peer": peerID, "direction": outgoing, "state": statePending,
		"schemaPacks": anyList(packs), "grantedPacks": []any{}, "mappings": maps,
		"issuedAt": formatUTC(msg.IssuedAt), "expiresAt": formatUTC(msg.ExpiresAt), "document": doc,
	}
	if err := s.Registry.Create(ctx, entityRequest, rec); err != nil {
		return RequestView{}, err
	}
	s.record(ctx, event{exchange: peerID, requestID: msg.RequestID, action: "connect", actor: actor, packs: packs})
	return s.deliver(ctx, msg.RequestID, peerID, PathRequest, doc)
}

// Requests lists HandshakeRequests, newest first. Pending ones past their
// expiry are marked expired.
func (s *Service) Requests(ctx context.Context, direction, state string) ([]RequestView, error) {
	filters := map[string]any{}
	if direction != "" {
		filters["direction"] = eq(direction)
	}
	rows, err := s.Registry.Search(ctx, entityRequest, filters)
	if err != nil {
		return nil, err
	}
	out := []RequestView{}
	for _, r := range rows {
		if r["state"] == statePending && s.expired(r) {
			r["state"] = stateExpired
			if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
				log.Errorf(ctx, err, "handshake: marking request %v expired", r["requestId"])
			}
		}
		if state != "" && r["state"] != state {
			continue
		}
		out = append(out, requestView(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt > out[j].IssuedAt })
	return out, nil
}

// Approve grants an incoming request, wholly or in part: the peer is admitted
// as a requester of the granted packs and told.
func (s *Service) Approve(ctx context.Context, actor, requestID string, packs []string) (RequestView, error) {
	r, err := s.pendingIncoming(ctx, requestID)
	if err != nil {
		return RequestView{}, err
	}
	peerID, _ := r["peer"].(string)
	asked := sorted(stringsOf(r["schemaPacks"]))
	granted := sorted(packs)
	if len(granted) == 0 {
		granted = asked
	}
	askedSet := setOf(asked)
	for _, p := range granted {
		if !askedSet[p] {
			return RequestView{}, badRequest(fmt.Errorf("%s was not asked for", p))
		}
	}
	own, err := s.Fetcher.Fetch(ctx, s.ExchangeID)
	if err != nil {
		return RequestView{}, fmt.Errorf("reading this exchange's own published documents: %w", err)
	}
	ownSet := setOf(own.SchemaPacks)
	for _, p := range granted {
		if !ownSet[p] {
			return RequestView{}, conflict("this exchange no longer publishes %s", p)
		}
	}
	p, err := s.Fetcher.Fetch(ctx, peerID)
	if err != nil {
		return RequestView{}, peerFailed(err)
	}
	if p.Status() != "Active" {
		return RequestView{}, conflict("%s declares itself %s", peerID, p.Status())
	}
	before := s.statusOf(ctx, peerID)
	entry, err := s.filePeer(ctx, p)
	if err == nil {
		heldPacks, _ := grantedIn(entry, directionRequester)
		err = s.admit(ctx, entry, directionRequester, union(heldPacks, granted), p.Revision())
	}
	if err != nil {
		s.record(ctx, event{exchange: peerID, requestID: requestID, action: "approve", actor: actor, before: before, packs: granted, err: err})
		return RequestView{}, err
	}
	msg := Message{Type: typeGrant, RequestID: requestID, From: s.ExchangeID, To: peerID, SchemaPacks: granted,
		Decision: decisionGranted, IssuedAt: s.now(), ExpiresAt: s.expiresAt(r)}
	answer, err := s.sign(ctx, msg.document())
	if err != nil {
		return RequestView{}, err
	}
	r["state"], r["grantedPacks"], r["answer"] = stateGranted, anyList(granted), answer
	if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
		return RequestView{}, err
	}
	s.record(ctx, event{exchange: peerID, requestID: requestID, action: "approve", actor: actor, before: before, after: s.statusOf(ctx, peerID), packs: granted})
	return s.deliver(ctx, requestID, peerID, PathAccepted, answer)
}

// Reject denies an incoming request and tells the peer.
func (s *Service) Reject(ctx context.Context, actor, requestID string) (RequestView, error) {
	r, err := s.pendingIncoming(ctx, requestID)
	if err != nil {
		return RequestView{}, err
	}
	peerID, _ := r["peer"].(string)
	msg := Message{Type: typeGrant, RequestID: requestID, From: s.ExchangeID, To: peerID,
		Decision: decisionDenied, IssuedAt: s.now(), ExpiresAt: s.expiresAt(r)}
	answer, err := s.sign(ctx, msg.document())
	if err != nil {
		return RequestView{}, err
	}
	r["state"], r["answer"] = stateDenied, answer
	if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
		return RequestView{}, err
	}
	s.record(ctx, event{exchange: peerID, requestID: requestID, action: "reject", actor: actor})
	return s.deliver(ctx, requestID, peerID, PathAccepted, answer)
}

// Resend sends a request, or the answer to one, again: for one the peer did not receive.
func (s *Service) Resend(ctx context.Context, actor, requestID string) (RequestView, error) {
	r, err := s.request(ctx, requestID)
	if err != nil {
		return RequestView{}, err
	}
	peerID, _ := r["peer"].(string)
	doc, _ := r["document"].(string)
	path := PathRequest
	switch {
	case r["direction"] == outgoing && r["state"] == statePending && !s.expired(r):
	case r["direction"] == incoming && (r["state"] == stateGranted || r["state"] == stateDenied):
		doc, _ = r["answer"].(string)
		path = PathAccepted
	case r["direction"] == outgoing && r["state"] == stateWithdrawn:
		doc, _ = r["answer"].(string)
		path = PathWithdrawn
	default:
		return RequestView{}, conflict("request %s has nothing to send", requestID)
	}
	s.record(ctx, event{exchange: peerID, requestID: requestID, action: "resend", actor: actor})
	return s.deliver(ctx, requestID, peerID, path, doc)
}

// Suspend stops all traffic with a peer and deletes the records copied from it.
// Its agreement is kept, so Resume restores it.
func (s *Service) Suspend(ctx context.Context, actor, id string) (int, error) {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return 0, err
	}
	if e["status"] != statusActive {
		return 0, conflict("%s is %v, not active", id, e["status"])
	}
	e["status"] = statusSuspended
	if err := s.Registry.Update(ctx, entityParticipant, e); err != nil {
		s.record(ctx, event{exchange: id, action: "suspend", actor: actor, before: statusActive, err: err})
		return 0, err
	}
	deleted, err := s.purgeIfSource(ctx, e)
	s.record(ctx, event{exchange: id, action: "suspend", actor: actor, before: statusActive, after: statusSuspended, err: err})
	return deleted, err
}

// Sync starts a sync of the records we copy from an active peer now, without
// waiting for its interval. It returns once the sync has started.
func (s *Service) Sync(ctx context.Context, actor, id string) error {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return err
	}
	if e["status"] != statusActive {
		return conflict("%s is %v, not active", id, e["status"])
	}
	if _, ok := asRecord(e["federationRole"])[directionSource]; !ok {
		return conflict("we copy no records from %s", id)
	}
	if s.SyncNow == nil {
		return fail(http.StatusNotFound, "SYNC_OFF", "%s", ErrSyncOff.Error())
	}
	err = s.SyncNow(id)
	s.record(ctx, event{exchange: id, action: "sync", actor: actor, err: err})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSyncBusy):
		return fail(http.StatusConflict, "SYNC_RUNNING", "%s", ErrSyncBusy.Error())
	case errors.Is(err, ErrSyncOff):
		return fail(http.StatusNotFound, "SYNC_OFF", "%s", ErrSyncOff.Error())
	default:
		return fail(http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", "%s", err.Error())
	}
}

// Resume restores a suspended peer's agreement.
func (s *Service) Resume(ctx context.Context, actor, id string) error {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return err
	}
	if e["status"] != statusSuspended {
		return conflict("%s is %v, not suspended", id, e["status"])
	}
	e["status"] = statusActive
	err = s.Registry.Update(ctx, entityParticipant, e)
	after := statusActive
	if err != nil {
		after = ""
	}
	s.record(ctx, event{exchange: id, action: "resume", actor: actor, before: statusSuspended, after: after, err: err})
	return err
}

// SetMappings replaces the mappings of the packs copied from a peer.
func (s *Service) SetMappings(ctx context.Context, actor, id string, mappings []Mapping) (ExchangeView, error) {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return ExchangeView{}, err
	}
	packs := stringsOf(asRecord(asRecord(e["federationRole"])[directionSource])["schemaPacks"])
	if len(packs) == 0 {
		return ExchangeView{}, conflict("this exchange copies nothing from %s", id)
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return ExchangeView{}, err
	}
	ours := map[string]bool{}
	for _, sc := range schemas {
		ours[sc.PackURL(s.ExchangeID)] = true
	}
	if err := checkMappings(mappings, packs, ours); err != nil {
		return ExchangeView{}, badRequest(err)
	}
	p, err := s.Fetcher.Fetch(ctx, id)
	if err != nil {
		return ExchangeView{}, peerFailed(err)
	}
	if err := checkSourcePacks(p, packs, mappings, schemas); err != nil {
		return ExchangeView{}, badRequest(err)
	}
	if err := s.checkContents(ctx, mappings); err != nil {
		return ExchangeView{}, err
	}
	mappings, err = s.storeContents(id, mappings)
	if err == nil {
		err = s.saveMappings(ctx, id, mappings)
	}
	status, _ := e["status"].(string)
	s.record(ctx, event{exchange: id, action: "mappings", actor: actor, before: status, after: status, packs: packs, err: err})
	if err != nil {
		return ExchangeView{}, err
	}
	saved := make([]string, 0, len(mappings))
	for _, m := range mappings {
		saved = append(saved, m.SchemaPack)
	}
	s.resumePaused(ctx, actor, id, saved)
	return s.Exchange(ctx, id)
}

// Remove deletes a peer and the records copied from it. Connecting again starts from nothing.
func (s *Service) Remove(ctx context.Context, actor, id string) (int, error) {
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return 0, err
	}
	before, _ := e["status"].(string)
	osid, _ := e["osid"].(string)
	if err := s.Registry.Delete(ctx, entityParticipant, osid); err != nil {
		s.record(ctx, event{exchange: id, action: "remove", actor: actor, before: before, err: err})
		return 0, err
	}
	if still, err := s.participant(ctx, id); err == nil && still != nil {
		err = fmt.Errorf("the registry still holds %s", id)
		s.record(ctx, event{exchange: id, action: "remove", actor: actor, before: before, err: err})
		return 0, err
	}
	deleted, err := s.purgeIfSource(ctx, e)
	s.record(ctx, event{exchange: id, action: "remove", actor: actor, before: before, after: statusAbsent, err: err})
	return deleted, err
}

// Events lists the recorded changes, newest first; for one peer when exchangeID is set.
func (s *Service) Events(ctx context.Context, exchangeID string) ([]EventView, error) {
	filters := map[string]any{}
	if exchangeID != "" {
		filters["exchangeId"] = eq(exchangeID)
	}
	rows, err := s.Registry.Search(ctx, entityEvent, filters)
	if err != nil {
		return nil, err
	}
	out := make([]EventView, 0, len(rows))
	for _, r := range rows {
		v := EventView{SchemaPacks: stringsOf(r["schemaPacks"])}
		for field, dst := range map[string]*string{
			"exchangeId": &v.ExchangeID, "requestId": &v.RequestID, "action": &v.Action, "actor": &v.Actor,
			"statusBefore": &v.StatusBefore, "statusAfter": &v.StatusAfter, "result": &v.Result,
			"error": &v.Error, "time": &v.Time, "detail": &v.Detail,
		} {
			*dst, _ = r[field].(string)
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	return out, nil
}

// ---- messages from other exchanges -----------------------------------------

// ReceiveRequest files a signed request from another exchange. It waits for an
// Operator to approve or reject it. A request already filed is accepted again.
func (s *Service) ReceiveRequest(ctx context.Context, body []byte) error {
	doc, m, p, err := s.received(ctx, body, typeRequest)
	if err != nil {
		return err
	}
	held, err := s.Registry.One(ctx, entityRequest, "requestId", m.RequestID)
	if err != nil {
		return err
	}
	if held != nil {
		if held["peer"] != m.From || held["direction"] != incoming {
			return conflict("request %s is already filed for another exchange", m.RequestID)
		}
		return nil
	}
	raw, _ := json.Marshal(doc)
	rec := Record{
		"requestId": m.RequestID, "peer": p.NetworkID(), "direction": incoming, "state": statePending,
		"schemaPacks": anyList(sorted(m.SchemaPacks)), "grantedPacks": []any{}, "mappings": []any{},
		"issuedAt": formatUTC(m.IssuedAt), "expiresAt": formatUTC(m.ExpiresAt), "document": string(raw),
	}
	if err := s.Registry.Create(ctx, entityRequest, rec); err != nil {
		return err
	}
	s.record(ctx, event{exchange: m.From, requestID: m.RequestID, action: "request_received", actor: ActorPeer, packs: m.SchemaPacks})
	return nil
}

// ReceiveAccepted applies the answer to a request this exchange sent: on a
// grant, the peer is admitted as a source of the granted packs, with the
// mappings given at connect.
func (s *Service) ReceiveAccepted(ctx context.Context, body []byte) error {
	_, m, p, err := s.received(ctx, body, typeGrant)
	if err != nil {
		return err
	}
	r, err := s.Registry.One(ctx, entityRequest, "requestId", m.RequestID)
	if err != nil {
		return err
	}
	if r == nil || r["direction"] != outgoing || r["peer"] != m.From {
		return notFound("no request %s was sent to %s", m.RequestID, m.From)
	}
	want := stateGranted
	if m.Decision == decisionDenied {
		want = stateDenied
	}
	if r["state"] == want {
		return nil // already applied
	}
	if r["state"] != statePending {
		return notPending("request %s is %v", m.RequestID, r["state"])
	}
	if s.expired(r) {
		return fail(http.StatusGone, "EXPIRED", "request %s has expired", m.RequestID)
	}
	if m.Decision == decisionDenied {
		r["state"] = stateDenied
		if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
			return err
		}
		status := s.statusOf(ctx, m.From)
		s.record(ctx, event{exchange: m.From, requestID: m.RequestID, action: "accepted_received", actor: ActorPeer, before: status, after: status})
		return nil
	}
	asked := setOf(stringsOf(r["schemaPacks"]))
	for _, g := range m.SchemaPacks {
		if !asked[g] {
			return badRequest(fmt.Errorf("%s grants %s, which was not asked for", m.From, g))
		}
	}
	granted := sorted(m.SchemaPacks)
	before := s.statusOf(ctx, m.From)
	entry, err := s.filePeer(ctx, p)
	if err == nil {
		// Packs already granted, and their mappings, stay as they are.
		heldPacks, heldMaps := grantedIn(entry, directionSource)
		err = s.admit(ctx, entry, directionSource, union(heldPacks, granted), p.Revision())
		if err == nil {
			err = s.saveMappings(ctx, m.From, mergeMappings(heldMaps, mappingsOf(r["mappings"])))
		}
	}
	if err != nil {
		s.record(ctx, event{exchange: m.From, requestID: m.RequestID, action: "accepted_received", actor: ActorPeer, before: before, packs: granted, err: err})
		return err
	}
	r["state"], r["grantedPacks"] = stateGranted, anyList(granted)
	if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
		return err
	}
	s.record(ctx, event{exchange: m.From, requestID: m.RequestID, action: "accepted_received", actor: ActorPeer, before: before, after: s.statusOf(ctx, m.From), packs: granted})
	return nil
}

// received checks a message from another exchange: its shape, that it is meant
// for this exchange, and its signature against the keys the sender publishes.
// The sender may not be in our registry yet, so its keys come from its descriptor.
func (s *Service) received(ctx context.Context, body []byte, wantType string) (map[string]any, Message, *Peer, error) {
	doc, err := Decode(body)
	if err != nil {
		return nil, Message{}, nil, badRequest(err)
	}
	m, err := parseMessage(doc, wantType, s.now())
	if err != nil {
		return nil, Message{}, nil, badRequest(err)
	}
	if m.To != s.ExchangeID {
		return nil, Message{}, nil, badRequest(fmt.Errorf("message is for %s, not this exchange", m.To))
	}
	if m.From == s.ExchangeID {
		return nil, Message{}, nil, badRequest(errors.New("message claims to come from this exchange"))
	}
	if !m.ExpiresAt.IsZero() && !s.now().Before(m.ExpiresAt) {
		return nil, Message{}, nil, fail(http.StatusGone, "EXPIRED", "message expired at %s", formatUTC(m.ExpiresAt))
	}
	p, err := s.Fetcher.Fetch(ctx, m.From)
	if err != nil {
		return nil, Message{}, nil, fail(http.StatusUnauthorized, "SENDER_UNVERIFIED", "%s", err.Error())
	}
	if err := Verify(doc, p.Keys); err != nil {
		return nil, Message{}, nil, fail(http.StatusUnauthorized, "BAD_SIGNATURE", "%s", err.Error())
	}
	return doc, m, p, nil
}

// ---- helpers ----------------------------------------------------------------

func (s *Service) ttl() time.Duration {
	if s.RequestTTL > 0 {
		return s.RequestTTL
	}
	return 7 * 24 * time.Hour
}

func (s *Service) expiresAt(r Record) time.Time {
	t, _ := parseUTC(r["expiresAt"])
	return t
}

func (s *Service) expired(r Record) bool {
	t, err := parseUTC(r["expiresAt"])
	return err == nil && !s.now().Before(t)
}

func (s *Service) request(ctx context.Context, requestID string) (Record, error) {
	if !uuidPattern.MatchString(requestID) {
		return nil, notFound("no request %s", requestID)
	}
	r, err := s.Registry.One(ctx, entityRequest, "requestId", requestID)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, notFound("no request %s", requestID)
	}
	return r, nil
}

func (s *Service) pendingIncoming(ctx context.Context, requestID string) (Record, error) {
	r, err := s.request(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if r["direction"] != incoming {
		return nil, conflict("request %s was sent by this exchange; the other exchange answers it", requestID)
	}
	if r["state"] == statePending && s.expired(r) {
		r["state"] = stateExpired
		_ = s.Registry.Update(ctx, entityRequest, r)
	}
	if r["state"] != statePending {
		return nil, notPending("request %s is %v", requestID, r["state"])
	}
	return r, nil
}

func (s *Service) statusOf(ctx context.Context, id string) string {
	e, err := s.participant(ctx, id)
	if err != nil {
		return ""
	}
	if e == nil {
		return statusAbsent
	}
	st, _ := e["status"].(string)
	return st
}

func (s *Service) purgeIfSource(ctx context.Context, e Record) (int, error) {
	if _, ok := asRecord(e["federationRole"])[directionSource]; !ok {
		return 0, nil
	}
	id, _ := e["participantId"].(string)
	n, err := s.Signals.Purge(ctx, id)
	if err != nil {
		return 0, fmt.Errorf("%w; the registry change is already made, so run the purge again", err)
	}
	return n, nil
}

// sign signs a message with this exchange's key and returns it as JSON text.
func (s *Service) sign(ctx context.Context, doc map[string]any) (string, error) {
	ks, err := s.Keys.Keyset(ctx, s.ExchangeID)
	if err != nil {
		return "", fmt.Errorf("reading this exchange's signing key: %w", err)
	}
	if ks == nil || ks.SigningPrivate == "" || ks.UniqueKeyID == "" {
		return "", fmt.Errorf("the key manager holds no signing key for %s", s.ExchangeID)
	}
	signed, err := Sign(doc, ks.SigningPrivate, ks.UniqueKeyID)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(signed)
	return string(raw), err
}

// deliver posts a signed message to the peer and records the outcome on the
// request. A failed delivery is kept for Resend, not reported as an error.
func (s *Service) deliver(ctx context.Context, requestID, peerID, path, doc string) (RequestView, error) {
	err := s.post(ctx, peerID, path, doc)
	r, rerr := s.request(ctx, requestID)
	if rerr != nil {
		return RequestView{}, rerr
	}
	if err != nil {
		r["deliveryError"] = err.Error()
	} else {
		r["deliveredAt"] = formatUTC(s.now())
		r["deliveryError"] = ""
	}
	if uerr := s.Registry.Update(ctx, entityRequest, r); uerr != nil {
		return RequestView{}, uerr
	}
	return requestView(r), nil
}

func (s *Service) post(ctx context.Context, peerID, path, doc string) error {
	scheme := s.Scheme
	if scheme == "" {
		scheme = "https"
	}
	where := scheme + "://" + peerID + path
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, where, bytes.NewReader([]byte(doc)))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		client := s.Sender
		if client == nil {
			client = &http.Client{Timeout: 15 * time.Second}
		}
		resp, err := client.Do(req)
		if err != nil {
			last = fmt.Errorf("sending to %s: %w", where, err)
			continue
		}
		answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		last = fmt.Errorf("%s answered %d: %s", where, resp.StatusCode, truncate(string(answer), 300))
		if resp.StatusCode < 500 {
			return last // the peer refused it; sending again will not help
		}
	}
	return last
}

func eq(v string) map[string]any { return map[string]any{"eq": v} }

// ---- events -------------------------------------------------------------------

type event struct {
	exchange, requestID, action, actor, before, after string
	packs                                             []string
	err                                               error
	detail                                            string // JSON text
}

// The longest detail a HandshakeEvent keeps.
const maxDetailLength = 4000

// record writes one HandshakeEvent. A failed write is logged: the change it
// describes is already made.
func (s *Service) record(ctx context.Context, e event) {
	rec := Record{
		"exchangeId": e.exchange, "action": e.action, "actor": e.actor, "result": "ok",
		"time": s.now().Format(time.RFC3339Nano),
	}
	if e.requestID != "" {
		rec["requestId"] = e.requestID
	}
	if e.before != "" {
		rec["statusBefore"] = e.before
	}
	if e.after != "" {
		rec["statusAfter"] = e.after
	}
	if len(e.packs) > 0 {
		rec["schemaPacks"] = anyList(sorted(e.packs))
	}
	if e.detail != "" {
		rec["detail"] = e.detail
	}
	if e.err != nil {
		rec["result"], rec["error"] = "error", truncate(e.err.Error(), 1000)
	}
	// Recorded even when the caller has gone: the change it describes is made.
	if err := s.Registry.Create(context.WithoutCancel(ctx), entityEvent, rec); err != nil {
		log.Errorf(ctx, err, "handshake: recording %s for %s", e.action, e.exchange)
	}
}
