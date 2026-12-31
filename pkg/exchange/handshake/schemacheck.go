package handshake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
)

// Automatic schema handling (R2.7). Before a sync, Gate compares the hashes
// of the schemas behind each agreed pack with the last good run: the other
// exchange's, from its signed descriptor, and ours, from signals. A change is
// diffed against the last good schemas, kept on the peer's registry entry
// (O-1). A breaking change pauses that pack; any other is tested on the run's
// own records, and Report keeps it when no more than 5 % of them fail.

const (
	fieldSchemaChecks = "schemaChecks"
	checkOK           = "ok"
	checkPaused       = "paused"
	reasonSchema      = "schema_changed"
	reasonFailures    = "failures"
	// More failures than this share of a run pauses the pack (D5, D6).
	maxFailurePercent = 5
	// ActorSync records what the sync decided on its own.
	ActorSync = "sync"
)

// schemaSnapshot is one version of the two schemas behind a pack: theirs and
// ours, each as hash and text.
type schemaSnapshot struct {
	TheirHash   string `json:"theirHash"`
	OurHash     string `json:"ourHash,omitempty"`
	TheirSchema string `json:"theirSchema"`
	OurSchema   string `json:"ourSchema,omitempty"`
}

// schemaCheck is one agreed pack's state.
type schemaCheck struct {
	SchemaPack string          `json:"schemaPack"`
	OurPack    string          `json:"ourPack,omitempty"`
	Good       schemaSnapshot  `json:"good"`
	Pending    *schemaSnapshot `json:"pending,omitempty"`
	State      string          `json:"state"`
	Reason     string          `json:"reason,omitempty"`
	Diff       *PackDiff       `json:"diff,omitempty"`
	Breaking   []string        `json:"breaking,omitempty"`
	Seen       int             `json:"seen,omitempty"`
	Failed     int             `json:"failed,omitempty"`
	CheckedAt  string          `json:"checkedAt"`
	NewerPacks []string        `json:"newerPacks,omitempty"`
}

// SchemaCheckView is a pack's check as the Operator sees it.
type SchemaCheckView struct {
	SchemaPack string    `json:"schemaPack"`
	State      string    `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	Diff       *PackDiff `json:"diff,omitempty"`
	Breaking   []string  `json:"breaking,omitempty"`
	Seen       int       `json:"seen,omitempty"`
	Failed     int       `json:"failed,omitempty"`
	CheckedAt  string    `json:"checkedAt"`
	NewerPacks []string  `json:"newerPacks,omitempty"`
}

// checksOf reads the checks stored on a peer's entry, by pack. They are
// written as one JSON text, so the registry never splits them into nested
// records; it reads them back decoded, as a list.
func checksOf(e Record) map[string]*schemaCheck {
	out := map[string]*schemaCheck{}
	raw := checksText(e[fieldSchemaChecks])
	if raw == "" {
		return out
	}
	var list []*schemaCheck
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return out
	}
	for _, c := range list {
		if c != nil && c.SchemaPack != "" {
			out[c.SchemaPack] = c
		}
	}
	return out
}

// checksText is the stored checks as JSON text, whether the registry gave
// them back as text or decoded; "" when there are none.
func checksText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(raw)
}

func schemaCheckViews(e Record) []SchemaCheckView {
	checks := checksOf(e)
	out := make([]SchemaCheckView, 0, len(checks))
	for _, c := range checks {
		out = append(out, SchemaCheckView{SchemaPack: c.SchemaPack, State: c.State, Reason: c.Reason,
			Diff: c.Diff, Breaking: c.Breaking, Seen: c.Seen, Failed: c.Failed,
			CheckedAt: c.CheckedAt, NewerPacks: c.NewerPacks})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SchemaPack < out[j].SchemaPack })
	return out
}

// saveChecks writes the checks back on the peer's entry, read again first so
// a change made since is kept.
func (s *Service) saveChecks(ctx context.Context, peerID string, checks map[string]*schemaCheck) error {
	e, err := s.peerEntry(ctx, peerID)
	if err != nil {
		return err
	}
	list := make([]*schemaCheck, 0, len(checks))
	for _, c := range checks {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].SchemaPack < list[j].SchemaPack })
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	updated := copyRecord(e)
	updated[fieldSchemaChecks] = string(raw)
	return s.Registry.Update(ctx, entityParticipant, updated)
}

// Gate checks the schemas behind each pack network agrees to give us, before
// it is synced. It returns the packs that must not sync this run: paused ones,
// and ones whose schema could not be read. An error means nothing can be told
// apart, and the caller syncs none of them.
func (s *Service) Gate(ctx context.Context, network model.AdmittedNetwork) (map[string]bool, error) {
	s.checksMu.Lock()
	defer s.checksMu.Unlock()
	e, err := s.peerEntry(ctx, network.ID)
	if err != nil {
		return nil, err
	}
	checks := checksOf(e)
	peer, err := s.Fetcher.Fetch(ctx, network.ID)
	if err != nil {
		return nil, fmt.Errorf("reading %s's descriptor: %w", network.ID, err)
	}
	ours, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading this exchange's item schemas: %w", err)
	}
	hold := map[string]bool{}
	changed := false
	now := formatUTC(s.now())
	for _, pack := range network.SourcePacks() {
		theirs, listed := schemaEntryFor(peer.Schemas, pack)
		if !listed {
			log.Warnf(ctx, "handshake: %s no longer lists %s; its schema is not checked", network.ID, pack)
			continue
		}
		ourPack, ourSchema := s.targetSchema(network, pack, ours)
		c := checks[pack]
		if c != nil && c.State == checkPaused {
			hold[pack] = true
			if s.noteNewerVersions(ctx, network.ID, c, pack, peer) {
				changed = true
			}
			continue
		}
		snap, err := s.snapshot(ctx, theirs, ourSchema)
		if err != nil {
			log.Errorf(ctx, err, "handshake: %s not synced this run: its schema could not be read", pack)
			hold[pack] = true
			continue
		}
		if c == nil {
			checks[pack] = &schemaCheck{SchemaPack: pack, OurPack: ourPack, Good: snap, State: checkOK, CheckedAt: now}
			changed = true
			continue
		}
		if s.noteNewerVersions(ctx, network.ID, c, pack, peer) {
			changed = true
		}
		if snap.TheirHash == c.Good.TheirHash && snap.OurHash == c.Good.OurHash {
			if c.Pending != nil {
				c.Pending, c.Diff = nil, nil
				changed = true
			}
			continue
		}
		if c.Pending != nil && c.Pending.TheirHash == snap.TheirHash && c.Pending.OurHash == snap.OurHash {
			continue // diffed already; the run tests it
		}
		diff, breaking := s.classify(ctx, network, pack, c.Good, snap)
		c.OurPack, c.Pending, c.Diff, c.Breaking, c.CheckedAt = ourPack, &snap, &diff, breaking, now
		changed = true
		if len(breaking) > 0 {
			c.State, c.Reason = checkPaused, reasonSchema
			hold[pack] = true
			s.record(ctx, event{exchange: network.ID, action: "sync_paused", actor: ActorSync,
				packs: []string{pack}, detail: detailOf(c)})
		}
	}
	if changed {
		if err := s.saveChecks(ctx, network.ID, checks); err != nil {
			return nil, fmt.Errorf("saving %s's schema checks: %w", network.ID, err)
		}
	}
	return hold, nil
}

// Report takes a pack's run: how many records it read and how many failed
// (skipped by the mapping or refused by our schema). It returns true when the
// pack is now paused, so the run must not be closed.
func (s *Service) Report(ctx context.Context, networkID, pack string, seen, failed int) bool {
	s.checksMu.Lock()
	defer s.checksMu.Unlock()
	over := seen > 0 && failed*100 > seen*maxFailurePercent
	e, err := s.peerEntry(ctx, networkID)
	if err != nil {
		log.Errorf(ctx, err, "handshake: reading %s to report a sync of %s", networkID, pack)
		return over
	}
	checks := checksOf(e)
	c := checks[pack]
	if c == nil {
		if !over {
			return false
		}
		c = &schemaCheck{SchemaPack: pack, State: checkOK}
		checks[pack] = c
	}
	switch {
	case over:
		c.State, c.Reason, c.Seen, c.Failed, c.CheckedAt = checkPaused, reasonFailures, seen, failed, formatUTC(s.now())
		s.record(ctx, event{exchange: networkID, action: "sync_paused", actor: ActorSync,
			packs: []string{pack}, detail: detailOf(c)})
	case c.Pending != nil:
		detail := detailOf(c)
		c.Good, c.Pending, c.Diff, c.Breaking = *c.Pending, nil, nil, nil
		c.Seen, c.Failed, c.CheckedAt = seen, failed, formatUTC(s.now())
		s.record(ctx, event{exchange: networkID, action: "schema_changed", actor: ActorSync,
			packs: []string{pack}, detail: detail})
	default:
		return false
	}
	if err := s.saveChecks(ctx, networkID, checks); err != nil {
		log.Errorf(ctx, err, "handshake: saving %s's schema check for %s", networkID, pack)
	}
	return over
}

// ResumePack clears the pause of one pack: the schemas it paused on become the
// last good ones, and the next run tests them on its records.
func (s *Service) ResumePack(ctx context.Context, actor, id, pack string) (ExchangeView, error) {
	if strings.TrimSpace(pack) == "" {
		return ExchangeView{}, badRequest(fmt.Errorf("name the schemaPack to resume"))
	}
	s.checksMu.Lock()
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		s.checksMu.Unlock()
		return ExchangeView{}, err
	}
	checks := checksOf(e)
	if c := checks[pack]; c == nil || c.State != checkPaused {
		s.checksMu.Unlock()
		return ExchangeView{}, conflict("sync of %s is not paused", pack)
	}
	resumeCheck(checks[pack], s.now())
	err = s.saveChecks(ctx, id, checks)
	s.checksMu.Unlock()
	s.record(ctx, event{exchange: id, action: "sync_resumed", actor: actor, packs: []string{pack}, err: err})
	if err != nil {
		return ExchangeView{}, err
	}
	return s.Exchange(ctx, id)
}

// resumePaused clears the pause of any of packs, after the Operator saved
// their mappings: the next run tests the new mapping on its records.
func (s *Service) resumePaused(ctx context.Context, actor, id string, packs []string) {
	s.checksMu.Lock()
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		s.checksMu.Unlock()
		return
	}
	checks := checksOf(e)
	var resumed []string
	for _, p := range packs {
		if c := checks[p]; c != nil && c.State == checkPaused {
			resumeCheck(c, s.now())
			resumed = append(resumed, p)
		}
	}
	if len(resumed) == 0 {
		s.checksMu.Unlock()
		return
	}
	err = s.saveChecks(ctx, id, checks)
	s.checksMu.Unlock()
	s.record(ctx, event{exchange: id, action: "sync_resumed", actor: actor, packs: resumed, err: err})
}

func resumeCheck(c *schemaCheck, now time.Time) {
	if c.Pending != nil {
		c.Good, c.Pending = *c.Pending, nil
	}
	c.State, c.Reason, c.Diff, c.Breaking, c.Seen, c.Failed = checkOK, "", nil, nil, 0, 0
	c.CheckedAt = formatUTC(now)
}

func schemaEntryFor(list []SchemaEntry, pack string) (SchemaEntry, bool) {
	for _, e := range list {
		if e.URL == pack {
			return e, true
		}
	}
	return SchemaEntry{}, false
}

// targetSchema is the pack of ours a pack of theirs is stored as, and its
// schema: the agreement's mapTo, else the item type of the same scope. The
// schema is nil when signals has none for it.
func (s *Service) targetSchema(network model.AdmittedNetwork, pack string, ours []ItemSchema) (string, map[string]any) {
	target := pack
	if m, ok := network.MappingFor(pack); ok && strings.TrimSpace(m.MapTo) != "" {
		target = strings.TrimSpace(m.MapTo)
	}
	scope, ok := packScope(target)
	if !ok {
		return target, nil
	}
	for _, sc := range ours {
		if sc.scope() == scope {
			return sc.PackURL(s.ExchangeID), sc.Schema
		}
	}
	return target, nil
}

// snapshot reads their schema file, checked against its signed hash, and
// hashes ours as Publish writes it.
func (s *Service) snapshot(ctx context.Context, theirs SchemaEntry, ourSchema map[string]any) (schemaSnapshot, error) {
	body, _, err := s.Fetcher.FetchSchema(ctx, theirs)
	if err != nil {
		return schemaSnapshot{}, err
	}
	snap := schemaSnapshot{TheirHash: theirs.SHA256, TheirSchema: string(body)}
	if ourSchema != nil {
		raw, err := documentBytes(ourSchema)
		if err != nil {
			return schemaSnapshot{}, err
		}
		sum := sha256.Sum256(raw)
		snap.OurHash, snap.OurSchema = hex.EncodeToString(sum[:]), string(raw)
	}
	return snap, nil
}

// classify diffs a new snapshot against the last good one and lists what in
// it breaks the pack's mapping.
func (s *Service) classify(ctx context.Context, network model.AdmittedNetwork, pack string, good, now schemaSnapshot) (PackDiff, []string) {
	var diff PackDiff
	if now.TheirHash != good.TheirHash {
		d := diffSchemas(decodeSchema(good.TheirSchema), decodeSchema(now.TheirSchema))
		diff.Theirs = &d
	}
	if now.OurHash != good.OurHash {
		d := diffSchemas(decodeSchema(good.OurSchema), decodeSchema(now.OurSchema))
		diff.Ours = &d
	}
	var mapping []byte
	known := true
	if m, ok := network.MappingFor(pack); ok && strings.TrimSpace(m.Mapping) != "" {
		body, err := s.readMapping(ctx, strings.TrimSpace(m.Mapping))
		if err != nil {
			log.Errorf(ctx, err, "handshake: reading the mapping of %s; every changed field counts as read", pack)
			known = false
		} else {
			mapping = body
			if mapping == nil {
				mapping = []byte{}
			}
		}
	}
	return diff, breakingFields(diff.Theirs, diff.Ours, mapping, known, decodeSchema(now.OurSchema))
}

func decodeSchema(text string) map[string]any {
	if text == "" {
		return map[string]any{}
	}
	doc, err := Decode([]byte(text))
	if err != nil {
		return map[string]any{}
	}
	return doc
}

// noteNewerVersions keeps the newer versions of pack's item type the other
// exchange lists, and records each the first time it is seen (D4): moving to
// one is a new handshake. One it no longer lists is dropped. It reports
// whether the list changed.
func (s *Service) noteNewerVersions(ctx context.Context, peerID string, c *schemaCheck, pack string, peer *Peer) bool {
	scope, ok := packScope(pack)
	if !ok {
		return false
	}
	base, version := splitVersion(scope[2])
	known := setOf(c.NewerPacks)
	var listed, found []string
	for _, e := range peer.Schemas {
		other, ok := packScope(e.URL)
		if !ok || other[0] != scope[0] || other[1] != scope[1] {
			continue
		}
		if b, v := splitVersion(other[2]); b == base && newerVersion(v, version) {
			listed = append(listed, e.URL)
			if !known[e.URL] {
				found = append(found, e.URL)
			}
		}
	}
	sort.Strings(listed)
	if len(found) > 0 {
		sort.Strings(found)
		s.record(ctx, event{exchange: peerID, action: "schema_changed", actor: ActorSync, packs: found,
			detail: fmt.Sprintf(`{"newerVersionOf":%q}`, pack)})
	}
	if reflect.DeepEqual(listed, sorted(c.NewerPacks)) || (len(listed) == 0 && len(c.NewerPacks) == 0) {
		return false
	}
	c.NewerPacks = listed
	return true
}

func splitVersion(itemType string) (string, string) {
	m := itemTypeVersion.FindStringSubmatch(itemType)
	if m == nil {
		return itemType, ""
	}
	return m[1], m[2]
}

// newerVersion compares major.minor versions.
func newerVersion(a, b string) bool {
	var amaj, amin, bmaj, bmin int
	if _, err := fmt.Sscanf(a, "%d.%d", &amaj, &amin); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(b, "%d.%d", &bmaj, &bmin); err != nil {
		return false
	}
	return amaj > bmaj || (amaj == bmaj && amin > bmin)
}

// detailOf is a History event's detail: why a pack paused or changed.
func detailOf(c *schemaCheck) string {
	d := map[string]any{}
	if c.Reason != "" {
		d["reason"] = c.Reason
	}
	if c.Diff != nil {
		d["diff"] = c.Diff
	}
	if len(c.Breaking) > 0 {
		d["breaking"] = c.Breaking
	}
	if c.Reason == reasonFailures {
		d["seen"], d["failed"] = c.Seen, c.Failed
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	return truncate(string(raw), maxDetailLength)
}
