package actionentry

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
)

// ErrNotAdmitted is a request that cannot be sent: the peer is not an exchange
// we admitted as a source, or no agreement with it covers the record's pack.
// The user sees EXCHANGE_NOT_ADMITTED.
var ErrNotAdmitted = errors.New("the exchange is not admitted for this record")

// Registry lists the networks this exchange admitted.
type Registry interface {
	AdmittedNetworks(ctx context.Context) ([]model.AdmittedNetwork, error)
}

// Route is where a copy entry's action goes and what is sent (W6).
type Route struct {
	Peer        model.AdmittedNetwork
	Destination string            // the peer's /confirm
	Request     actionmsg.Request // the request in B's terms
}

// route finds the peer, the agreement and B's pack for a copy entry (R22-2,
// R22-3):
//
//   - the peer is the entry's exchange.peer and must be an admitted exchange we
//     take records from (we hold a copy of its record, so it is a source);
//   - the agreement names the packs we take from it. A copy is stored under the
//     pack the agreement maps it to (mapTo), or under the pack itself when there
//     is no mapping, so the copy's domain and item type find B's pack: the one
//     whose target pack has them. The copy's network is B's exchange id, not a
//     pack's network, so it is not compared;
//   - the target is rewritten to B's pack (network, domain, type); item id and
//     instance URL are B's already and kept; the source network becomes this
//     exchange's id, which B checks against the verified sender (R21-4);
//   - the destination is the origin of the peer's registry baseUrl plus /confirm.
//
// A pack that two agreed packs both reach is refused: from the copy alone
// there is no telling which of B's records it was.
func route(ctx context.Context, registry Registry, ownID, peerID string, request actionmsg.Request) (Route, error) {
	target, err := request.TargetItem()
	if err != nil {
		return Route{}, err
	}
	if peerID == "" || target.Network != peerID {
		return Route{}, fmt.Errorf("%w: the copy's network %q is not the peer %q", ErrNotAdmitted, target.Network, peerID)
	}

	networks, err := registry.AdmittedNetworks(ctx)
	if err != nil {
		return Route{}, fmt.Errorf("the registry could not be asked: %w", err)
	}
	var peer *model.AdmittedNetwork
	for i := range networks {
		if networks[i].ID == peerID {
			peer = &networks[i]
			break
		}
	}
	if peer == nil || !peer.IsSource() {
		return Route{}, fmt.Errorf("%w: %s", ErrNotAdmitted, peerID)
	}

	var matches []model.ItemScope
	for _, pack := range peer.SourcePacks() {
		theirs, ok := model.ItemScopeOfPack(pack)
		if !ok {
			continue
		}
		stored := pack
		if m, mapped := peer.MappingFor(pack); mapped && strings.TrimSpace(m.MapTo) != "" {
			stored = m.MapTo
		}
		ours, ok := model.ItemScopeOfPack(stored)
		if !ok || ours.Domain != target.Domain || ours.ItemType != target.Type {
			continue
		}
		if !contains(matches, theirs) {
			matches = append(matches, theirs)
		}
	}
	switch len(matches) {
	case 0:
		return Route{}, fmt.Errorf("%w: no pack agreed with %s is stored as %s/%s", ErrNotAdmitted, peerID, target.Domain, target.Type)
	case 1:
	default:
		return Route{}, fmt.Errorf("%w: more than one pack agreed with %s is stored as %s/%s", ErrNotAdmitted, peerID, target.Domain, target.Type)
	}
	theirs := matches[0]

	destination, err := endpointURL(peer.DiscoveryURL, "/confirm")
	if err != nil {
		return Route{}, err
	}
	out, err := request.WithTarget(theirs.Network, theirs.Domain, theirs.ItemType)
	if err != nil {
		return Route{}, err
	}
	out, err = out.WithSourceNetwork(ownID)
	if err != nil {
		return Route{}, err
	}
	return Route{Peer: *peer, Destination: destination, Request: out}, nil
}

func contains(list []model.ItemScope, s model.ItemScope) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// endpointURL is the origin of the peer's registry baseUrl (its discover URL,
// <origin>/discover) plus the path, which the peer's front door forwards to its
// receiver: /confirm, /on_status, /update, /cancel.
func endpointURL(baseURL, path string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", fmt.Errorf("the peer's address %q is not one a message can be sent to", baseURL)
	}
	return parsed.Scheme + "://" + parsed.Host + path, nil
}
