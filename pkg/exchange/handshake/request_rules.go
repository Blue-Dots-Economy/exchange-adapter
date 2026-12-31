package handshake

import (
	"context"
	"fmt"
	"sort"
)

// Request rules, editing and withdrawing (R2.10 Q2, Q3, Q4).

// grantedIn returns the packs and mappings an existing agreement already grants in
// one direction. An entry that is neither active nor suspended grants nothing.
func grantedIn(entry Record, direction string) ([]string, []Mapping) {
	if entry == nil || (entry["status"] != statusActive && entry["status"] != statusSuspended) {
		return []string{}, nil
	}
	role := asRecord(asRecord(entry["federationRole"])[direction])
	var maps []Mapping
	if direction == directionSource {
		maps = mappingsOf(role["schemaMappings"])
	}
	return sorted(stringsOf(role["schemaPacks"])), maps
}

// union is a and b together, sorted, each pack once.
func union(a, b []string) []string {
	seen := setOf(a)
	out := append([]string{}, a...)
	for _, x := range b {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// connection reads what already stands between this exchange and a peer.
func (s *Service) connection(ctx context.Context, peerID string) (ConnectionView, error) {
	v := ConnectionView{Status: "none", GrantedPacks: []string{}, PendingPacks: []string{}}
	entry, err := s.participant(ctx, peerID)
	if err != nil {
		return v, err
	}
	if packs, _ := grantedIn(entry, directionSource); len(packs) > 0 {
		v.Status, _ = entry["status"].(string)
		v.GrantedPacks = packs
	}
	pending, err := s.Registry.Search(ctx, entityRequest, map[string]any{
		"peer": eq(peerID), "direction": eq(outgoing), "state": eq(statePending)})
	if err != nil {
		return v, err
	}
	var latest Record
	for _, r := range pending {
		if s.expired(r) {
			continue
		}
		if latest == nil || fmt.Sprint(r["issuedAt"]) > fmt.Sprint(latest["issuedAt"]) {
			latest = r
		}
	}
	if latest != nil {
		v.PendingRequestID, _ = latest["requestId"].(string)
		v.PendingPacks = sorted(stringsOf(latest["schemaPacks"]))
	}
	return v, nil
}

// checkRelationship refuses a request for packs the peer already grants, and
// any request while another to that peer is pending (Q2).
func (s *Service) checkRelationship(ctx context.Context, peerID string, packs []string) error {
	c, err := s.connection(ctx, peerID)
	if err != nil {
		return err
	}
	have := setOf(c.GrantedPacks)
	var dup []string
	for _, p := range packs {
		if have[p] {
			dup = append(dup, p)
		}
	}
	if len(dup) > 0 {
		return &Error{Status: 409, Code: "PACKS_ALREADY_GRANTED", Packs: dup,
			Message: fmt.Sprintf("%s already grants %d of the packs asked for", peerID, len(dup))}
	}
	if c.PendingRequestID != "" {
		return &Error{Status: 409, Code: "REQUEST_PENDING", Packs: c.PendingPacks,
			Message: fmt.Sprintf("a request to %s is already pending", peerID)}
	}
	return nil
}

// checkRequestMappings checks the mappings of a request: each among the packs
// asked for, each target one of our schemas, the landing places, and the
// content of any written mapping. Nothing is written.
func (s *Service) checkRequestMappings(ctx context.Context, p *Peer, packs []string, mappings []Mapping, schemas []ItemSchema) error {
	ours := map[string]bool{}
	for _, sc := range schemas {
		ours[sc.PackURL(s.ExchangeID)] = true
	}
	if err := checkMappings(mappings, packs, ours); err != nil {
		return badRequest(err)
	}
	if err := checkSourcePacks(p, packs, mappings, schemas); err != nil {
		return badRequest(err)
	}
	return s.checkContents(ctx, mappings)
}

// pendingOutgoing returns a request this exchange sent that is still pending.
func (s *Service) pendingOutgoing(ctx context.Context, requestID string) (Record, error) {
	r, err := s.request(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if r["direction"] != outgoing {
		return nil, notPending("request %s was not sent by this exchange", requestID)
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

// SetRequestMappings replaces the mappings of a request still pending (Q3).
// They are this exchange's own settings, applied when the answer arrives.
func (s *Service) SetRequestMappings(ctx context.Context, actor, requestID string, mappings []Mapping) (RequestView, error) {
	r, err := s.pendingOutgoing(ctx, requestID)
	if err != nil {
		return RequestView{}, err
	}
	peerID, _ := r["peer"].(string)
	packs := sorted(stringsOf(r["schemaPacks"]))
	p, err := s.Fetcher.Fetch(ctx, peerID)
	if err != nil {
		return RequestView{}, peerFailed(err)
	}
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return RequestView{}, err
	}
	if err := s.checkRequestMappings(ctx, p, packs, mappings, schemas); err != nil {
		return RequestView{}, err
	}
	mappings, err = s.storeContents(peerID, mappings)
	if err != nil {
		return RequestView{}, err
	}
	list := make([]any, 0, len(mappings))
	for _, m := range sortedMappings(mappings) {
		list = append(list, m.record())
	}
	r["mappings"] = list
	err = s.Registry.Update(ctx, entityRequest, r)
	s.record(ctx, event{exchange: peerID, requestID: requestID, action: "mappings", actor: actor, packs: packs, err: err})
	if err != nil {
		return RequestView{}, err
	}
	return requestView(r), nil
}

// Withdraw takes back a request still pending (Q4): it is withdrawn here, and
// the other exchange is told, so it can no longer approve or reject it.
func (s *Service) Withdraw(ctx context.Context, actor, requestID string) (RequestView, error) {
	r, err := s.pendingOutgoing(ctx, requestID)
	if err != nil {
		return RequestView{}, err
	}
	peerID, _ := r["peer"].(string)
	msg := Message{Type: typeWithdrawn, RequestID: requestID, From: s.ExchangeID, To: peerID, IssuedAt: s.now()}
	doc, err := s.sign(ctx, msg.document())
	if err != nil {
		return RequestView{}, err
	}
	r["state"], r["answer"], r["deliveredAt"], r["deliveryError"] = stateWithdrawn, doc, "", ""
	if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
		return RequestView{}, err
	}
	s.record(ctx, event{exchange: peerID, requestID: requestID, action: "withdraw", actor: actor,
		packs: stringsOf(r["schemaPacks"])})
	return s.deliver(ctx, requestID, peerID, PathWithdrawn, doc)
}

// ReceiveWithdrawn applies a signed withdrawal: the request, one that exchange
// sent and still pending here, can no longer be approved or rejected. One
// already withdrawn is accepted again, so a resend does no harm.
func (s *Service) ReceiveWithdrawn(ctx context.Context, body []byte) error {
	_, m, _, err := s.received(ctx, body, typeWithdrawn)
	if err != nil {
		return err
	}
	r, err := s.Registry.One(ctx, entityRequest, "requestId", m.RequestID)
	if err != nil {
		return err
	}
	if r == nil || r["direction"] != incoming || r["peer"] != m.From {
		return notPending("%s has no pending request %s here", m.From, m.RequestID)
	}
	if r["state"] == stateWithdrawn {
		return nil
	}
	if r["state"] != statePending || s.expired(r) {
		return notPending("request %s is %v", m.RequestID, r["state"])
	}
	r["state"] = stateWithdrawn
	if err := s.Registry.Update(ctx, entityRequest, r); err != nil {
		return err
	}
	s.record(ctx, event{exchange: m.From, requestID: m.RequestID, action: "withdrawn_received", actor: ActorPeer,
		packs: stringsOf(r["schemaPacks"])})
	return nil
}

// mergeMappings is the held mappings with the new ones over them, by pack.
func mergeMappings(old, fresh []Mapping) []Mapping {
	by := map[string]Mapping{}
	for _, m := range old {
		by[m.SchemaPack] = m
	}
	for _, m := range fresh {
		by[m.SchemaPack] = m
	}
	out := make([]Mapping, 0, len(by))
	for _, m := range by {
		out = append(out, m)
	}
	return sortedMappings(out)
}
