package sunbirdRegistry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/telemetry"
)

// EncryptionKey is the active encryption public key (X25519, base64) an
// exchange publishes in its registry entry (C121, R25-11), or "" when its entry
// holds none. A participant that is not active has none: nothing is sent to it.
//
// Lookup resolves keys by the signing key's id, which a sender that has not
// received anything from the peer yet does not know, so this reads the entry by
// participant id and picks the key by use, as toSubscription does for
// EncrPublicKey.
func (c *Client) EncryptionKey(ctx context.Context, participantID string) (string, error) {
	if strings.TrimSpace(participantID) == "" {
		return "", nil
	}
	tracer := otel.Tracer(telemetry.ScopeName, trace.WithInstrumentationVersion(telemetry.ScopeVersion))
	records, err := searchRecords[participant](ctx, c, tracer, c.searchURL, map[string]eqFilter{
		fieldParticipantID: {Eq: participantID},
	})
	if err != nil {
		return "", fmt.Errorf("could not read the registry entry of %s: %w", participantID, err)
	}
	for _, record := range records {
		if !strings.EqualFold(record.Status, statusActive) {
			continue
		}
		if key := encryptionKey(record); key != "" {
			return key, nil
		}
	}
	return "", nil
}

// CheckCrossNetworkSource refuses a caller that is not a network we take
// records from under an active agreement: a status or a cancel answer for a
// copy we hold comes only from the exchange the copy came from.
func (c *Client) CheckCrossNetworkSource(ctx context.Context, caller string) error {
	if strings.TrimSpace(caller) == "" {
		return refused(errors.New("the message names no caller"))
	}
	agreed, err := c.activeAgreementWith(ctx, caller)
	if err != nil {
		return fmt.Errorf("could not check what we agreed with %s: %w", caller, err)
	}
	if !agreed.IsSource() {
		log.Infof(ctx, "OAN registry refusing %s: a status, with no active agreement to take from them (%v)",
			caller, agreed.Directions())
		return refused(fmt.Errorf("%s is not a network we agreed to take from", caller))
	}
	return nil
}
