package handshake

import (
	"fmt"
	"time"
)

// Message types: a taker's request, and the giver's answer to it.
const (
	typeRequest   = "request"
	typeGrant     = "grant"
	typeWithdrawn = "withdrawn" // the taker withdraws a request still pending

	decisionGranted = "granted"
	decisionDenied  = "denied"

	messageVersion = "1.0"
)

// Message is the signed body sent between Adapters (R1.2 plan H24).
type Message struct {
	Type        string
	RequestID   string
	From, To    string
	SchemaPacks []string
	Decision    string // grant only
	IssuedAt    time.Time
	ExpiresAt   time.Time
}

func (m Message) document() map[string]any {
	packs := make([]any, 0, len(m.SchemaPacks))
	for _, p := range m.SchemaPacks {
		packs = append(packs, p)
	}
	doc := map[string]any{
		"version":   messageVersion,
		"type":      m.Type,
		"requestId": m.RequestID,
		"from":      m.From,
		"to":        m.To,
		"issuedAt":  formatUTC(m.IssuedAt),
	}
	if m.Type == typeWithdrawn {
		return doc // names the request only: no packs, no expiry
	}
	doc["schemaPacks"] = packs
	doc["expiresAt"] = formatUTC(m.ExpiresAt)
	if m.Type == typeGrant {
		doc["decision"] = m.Decision
	}
	return doc
}

// parseMessage checks a received body's shape and returns it. The signature is
// checked separately, against the sender's published keys.
func parseMessage(doc map[string]any, wantType string, now time.Time) (Message, error) {
	m := Message{}
	if doc["version"] != messageVersion {
		return m, fmt.Errorf("version %v is not %q", doc["version"], messageVersion)
	}
	if doc["type"] != wantType {
		return m, fmt.Errorf("type %v is not %q", doc["type"], wantType)
	}
	m.Type = wantType
	m.RequestID, _ = doc["requestId"].(string)
	if !uuidPattern.MatchString(m.RequestID) {
		return m, fmt.Errorf("requestId %q is not a UUID", m.RequestID)
	}
	m.From, _ = doc["from"].(string)
	m.To, _ = doc["to"].(string)
	if !networkIDPattern.MatchString(m.From) || !networkIDPattern.MatchString(m.To) {
		return m, fmt.Errorf("from and to must be exchange ids")
	}
	var err error
	if m.IssuedAt, err = parseUTC(doc["issuedAt"]); err != nil {
		return m, err
	}
	if wantType != typeWithdrawn {
		if m.SchemaPacks, err = ValidateSchemaPacks(doc["schemaPacks"]); err != nil {
			return m, err
		}
		if m.ExpiresAt, err = parseUTC(doc["expiresAt"]); err != nil {
			return m, err
		}
	}
	if m.IssuedAt.Sub(now) > maxClockSkew {
		return m, fmt.Errorf("issuedAt %s is in the future", formatUTC(m.IssuedAt))
	}
	if wantType == typeRequest && len(m.SchemaPacks) == 0 {
		return m, fmt.Errorf("a request names no schema packs")
	}
	if wantType == typeGrant {
		m.Decision, _ = doc["decision"].(string)
		switch m.Decision {
		case decisionGranted:
			if len(m.SchemaPacks) == 0 {
				return m, fmt.Errorf("a grant names no schema packs")
			}
		case decisionDenied:
			if len(m.SchemaPacks) != 0 {
				return m, fmt.Errorf("a denial names schema packs")
			}
		default:
			return m, fmt.Errorf("decision %q is not granted or denied", m.Decision)
		}
	}
	return m, nil
}
