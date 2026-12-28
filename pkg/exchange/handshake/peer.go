package handshake

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Directions of an agreement with a peer: source, we copy from it; requester,
// it copies from us.
const (
	directionSource    = "source"
	directionRequester = "requester"
)

// Participant status values.
const (
	statusActive    = "active"
	statusInactive  = "inactive"
	statusSuspended = "suspended"
	statusAbsent    = "absent"
)

// Reads of an entry holding more than one copy of an agreement return any of
// them (R1.9 G13), so a written agreement is read back more than once.
const readBacks = 3

// Mapping converts one of the peer's packs to one of ours (--map).
type Mapping struct {
	SchemaPack string `json:"schemaPack"`
	MapTo      string `json:"mapTo"`
	Mapping    string `json:"mapping,omitempty"`
	// Content is a mapping written in the console, in place of Mapping. It is
	// checked and saved as a file, and Mapping becomes its URL (M1, M4); it is
	// never stored with the agreement.
	Content string `json:"content,omitempty"`
}

func (m Mapping) record() Record {
	r := Record{"schemaPack": m.SchemaPack, "mapTo": m.MapTo}
	if m.Mapping != "" {
		r["mapping"] = m.Mapping
	}
	return r
}

func mappingsOf(v any) []Mapping {
	list, _ := v.([]any)
	out := make([]Mapping, 0, len(list))
	for _, x := range list {
		r, ok := x.(map[string]any)
		if !ok {
			continue
		}
		m := Mapping{}
		m.SchemaPack, _ = r["schemaPack"].(string)
		m.MapTo, _ = r["mapTo"].(string)
		m.Mapping, _ = r["mapping"].(string)
		out = append(out, m)
	}
	return out
}

// peerRecord shapes the peer's own documents as its registry entry. Only the
// key the descriptor's signature names is filed, under the kid itself.
func peerRecord(p *Peer) (string, Record, error) {
	kid := p.KeyID()
	if !recordIDPattern.MatchString(kid) {
		return "", nil, fmt.Errorf("kid %q is not a registry record id (1-<uuid>); the peer cannot be filed under it", kid)
	}
	services, _ := p.Descriptor["services"].(map[string]any)
	rec := Record{
		"participantId": p.NetworkID(),
		"name":          p.Name(),
		"type":          "node",
		"status":        statusActive,
		"role":          []any{"network"},
		"baseUrl":       services["discovery"],
		"keys": []any{Record{
			"osid": kid, "alg": "ed25519", "status": "active",
			"validFrom": p.Descriptor["issuedAt"],
			"key":       base64.StdEncoding.EncodeToString(p.Keys[kid]),
		}},
		"revision": p.Revision(),
	}
	if len(p.EncryptionKey) > 0 {
		// The key senders encrypt to (R25-11): read back by the registry plugin
		// as EncrPublicKey. Filed after the signing key, which stays first.
		rec["keys"] = append(rec["keys"].([]any), Record{
			"alg": "x25519", "status": "active",
			"validFrom": p.Descriptor["issuedAt"],
			"key":       base64.StdEncoding.EncodeToString(p.EncryptionKey),
		})
	}
	if ttl, ok := p.Descriptor["projectionTtl"]; ok {
		rec["projectionTtl"] = intOf(ttl)
	}
	return kid, rec, nil
}

// participant returns the peer's entry, or nil.
func (s *Service) participant(ctx context.Context, id string) (Record, error) {
	return s.Registry.One(ctx, entityParticipant, "participantId", id)
}

// filePeer creates the peer's entry or brings it up to date from its documents,
// as handshake.py's file_peer. It never touches federationRole and leaves the
// status of an existing entry as it is.
func (s *Service) filePeer(ctx context.Context, p *Peer) (Record, error) {
	kid, rec, err := peerRecord(p)
	if err != nil {
		return nil, err
	}
	key := firstKey(rec)
	held, err := s.participant(ctx, p.NetworkID())
	if err != nil {
		return nil, err
	}
	if held == nil {
		// Sunbird keeps a supplied osid only without its "1-" prefix, and only on create.
		created := copyRecord(rec)
		k := copyRecord(key)
		k["osid"] = strings.TrimPrefix(kid, "1-")
		created["keys"] = append([]any{k}, rec["keys"].([]any)[1:]...)
		if err := s.Registry.Create(ctx, entityParticipant, created); err != nil {
			return nil, err
		}
	} else {
		heldRev := intOf(held["revision"])
		if p.Revision() < heldRev {
			return nil, fmt.Errorf("revision %d is below the %d we hold; refusing a replay", p.Revision(), heldRev)
		}
		heldKeys, _ := held["keys"].([]any)
		heldSigning := signingKeys(heldKeys)
		sameKey := len(heldSigning) == 1 && keyOf(heldSigning[0]) == key["key"]
		if p.Revision() == heldRev && !(sameKey && held["baseUrl"] == rec["baseUrl"] &&
			(rec["projectionTtl"] == nil || intOf(held["projectionTtl"]) == intOf(rec["projectionTtl"]))) {
			return nil, fmt.Errorf("revision %d is the one we hold, with different contents", p.Revision())
		}
		rec["keys"] = mergedKeys(heldKeys, rec["keys"].([]any), sameKey)
		merged := copyRecord(held)
		for k, v := range rec {
			if k == "status" {
				continue
			}
			merged[k] = v
		}
		if err := s.Registry.Update(ctx, entityParticipant, merged); err != nil {
			return nil, err
		}
	}
	stored, err := s.storedAsWritten(ctx, p.NetworkID(), kid, key["key"].(string))
	if err != nil {
		return nil, err
	}
	if len(p.EncryptionKey) > 0 {
		want := base64.StdEncoding.EncodeToString(p.EncryptionKey)
		if got := activeEncryptionKey(stored); strings.TrimPrefix(got, "base64:") != want {
			return nil, fmt.Errorf("the registry did not store %s's encryption key", p.NetworkID())
		}
	}
	return stored, nil
}

// isEncryption reports whether a registry key is an encryption key. The
// Participant schema carries the purpose in alg: ed25519 signs, x25519 encrypts.
func isEncryption(v any) bool {
	a, _ := asRecord(v)["alg"].(string)
	return strings.EqualFold(a, "x25519")
}

// signingKeys are the keys of a registry entry that sign.
func signingKeys(keys []any) []any {
	var out []any
	for _, k := range keys {
		if !isEncryption(k) {
			out = append(out, k)
		}
	}
	return out
}

// activeEncryptionKey is the active encryption key an entry holds, or "".
func activeEncryptionKey(entry Record) string {
	keys, _ := entry["keys"].([]any)
	for _, k := range keys {
		if r := asRecord(k); isEncryption(k) && strings.EqualFold(fmt.Sprint(r["status"]), "active") {
			return keyOf(k)
		}
	}
	return ""
}

// mergedKeys is the keys an updated entry is filed with. The signing key is
// kept as held when unchanged. The encryption key is kept when unchanged; a
// changed one is filed active beside the old one, which is marked inactive
// (the registry cannot drop a nested record, so the old one stays, retired:
// the new key is published before the old one is retired, R25-11).
func mergedKeys(held, wanted []any, sameSigning bool) []any {
	var out []any
	if sameSigning {
		out = append(out, signingKeys(held)...)
	} else {
		out = append(out, signingKeys(wanted)...)
	}
	var newEnc Record
	for _, k := range wanted {
		if isEncryption(k) {
			newEnc = asRecord(k)
		}
	}
	for _, k := range held {
		if !isEncryption(k) {
			continue
		}
		old := copyRecord(asRecord(k))
		if newEnc != nil && keyOf(old) == newEnc["key"] {
			newEnc = nil // unchanged: keep the held record, as it is
		} else {
			// The key schema allows active or revoked only.
			old["status"] = "revoked"
		}
		out = append(out, old)
	}
	if newEnc != nil {
		out = append(out, newEnc)
	}
	return out
}

// storedAsWritten reads the entry back and refuses one the registry did not
// store as asked: the kid must have landed on the key.
func (s *Service) storedAsWritten(ctx context.Context, id, kid, key string) (Record, error) {
	stored, err := s.participant(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, fmt.Errorf("the registry did not store %s", id)
	}
	keys, _ := stored["keys"].([]any)
	found := false
	for _, k := range keys {
		if m, ok := k.(map[string]any); ok && m["osid"] == kid {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("the registry did not store %s's key as %s; signatures naming it would resolve to no key", id, kid)
	}
	if signing := signingKeys(keys); len(signing) != 1 || keyOf(signing[0]) != key {
		return nil, fmt.Errorf("the registry did not store %s's key", id)
	}
	return stored, nil
}

// admit sets one direction of the agreement with the peer and makes the entry
// active, as handshake.py's cmd_admit after file_peer.
func (s *Service) admit(ctx context.Context, entry Record, direction string, packs []string, revision int64) error {
	roles := copyRecord(asRecord(entry["federationRole"]))
	held := asRecord(roles[direction])
	now := formatUTC(s.now())
	role := copyRecord(held)
	role["schemaPacks"] = anyList(packs)
	role["descriptorRevision"] = revision
	if _, ok := held["admittedAt"]; !ok {
		role["admittedAt"] = now
	}
	role["updatedAt"] = now
	roles[direction] = role
	updated := copyRecord(entry)
	updated["federationRole"] = roles
	// Packs added to an agreement that stands do not lift a suspension.
	if !(entry["status"] == statusSuspended && len(stringsOf(held["schemaPacks"])) > 0) {
		updated["status"] = statusActive
	}
	if err := s.Registry.Update(ctx, entityParticipant, updated); err != nil {
		return err
	}
	id, _ := entry["participantId"].(string)
	want := sorted(packs)
	for i := 0; i < readBacks; i++ {
		e, err := s.participant(ctx, id)
		if err != nil {
			return err
		}
		got := asRecord(asRecord(e["federationRole"])[direction])
		if !reflect.DeepEqual(sorted(stringsOf(got["schemaPacks"])), want) || intOf(got["descriptorRevision"]) != revision {
			return fmt.Errorf("the registry does not return the %s agreement just written for %s; it may hold an older copy beside the new one: remove %s and connect again", direction, id, id)
		}
	}
	return nil
}

// saveMappings stores the source agreement's schemaMappings: mappings for packs
// no longer agreed are dropped, an unchanged mapping keeps its registry record.
func (s *Service) saveMappings(ctx context.Context, id string, mappings []Mapping) error {
	entry, err := s.participant(ctx, id)
	if err != nil {
		return err
	}
	if entry == nil {
		return fmt.Errorf("%s is not in our registry", id)
	}
	roles := asRecord(entry["federationRole"])
	source := asRecord(roles[directionSource])
	packs := setOf(stringsOf(source["schemaPacks"]))
	heldList, _ := source["schemaMappings"].([]any)
	held := map[string]Record{}
	for _, h := range heldList {
		r := asRecord(h)
		if p, _ := r["schemaPack"].(string); p != "" {
			held[p] = r
		}
	}
	var list []any
	var want []Mapping
	for _, m := range sortedMappings(mappings) {
		if !packs[m.SchemaPack] {
			continue
		}
		want = append(want, m)
		if h, ok := held[m.SchemaPack]; ok && sameMapping(h, m) {
			list = append(list, h)
		} else {
			list = append(list, m.record())
		}
	}
	if sameMappings(mappingsOf(heldList), want) {
		return nil
	}
	if list == nil {
		list = []any{}
	}
	newSource := copyRecord(source)
	newSource["schemaMappings"] = list
	newRoles := copyRecord(roles)
	newRoles[directionSource] = newSource
	updated := copyRecord(entry)
	updated["federationRole"] = newRoles
	if err := s.Registry.Update(ctx, entityParticipant, updated); err != nil {
		return err
	}
	for i := 0; i < readBacks; i++ {
		e, err := s.participant(ctx, id)
		if err != nil {
			return err
		}
		got := mappingsOf(asRecord(asRecord(e["federationRole"])[directionSource])["schemaMappings"])
		if !sameMappings(got, want) {
			return fmt.Errorf("the registry does not return the mappings just written for %s", id)
		}
	}
	return nil
}

// checkMappings checks mappings as bluedots.py's parse_maps: one per peer pack,
// each among the packs agreed, each target an item schema of this exchange's
// network, served or not, and a mapping file an https URL.
func checkMappings(mappings []Mapping, packs []string, ours map[string]bool) error {
	agreed := setOf(packs)
	seen := map[string]bool{}
	for _, m := range mappings {
		if seen[m.SchemaPack] {
			return fmt.Errorf("two mappings name %s", m.SchemaPack)
		}
		seen[m.SchemaPack] = true
		if !agreed[m.SchemaPack] {
			return fmt.Errorf("mapping %s: not among the packs agreed", m.SchemaPack)
		}
		if !ours[m.MapTo] {
			return fmt.Errorf("mapping %s: %s is not an item schema of this exchange's network", m.SchemaPack, m.MapTo)
		}
		if m.Mapping != "" && !isHTTPSURL(m.Mapping) {
			return fmt.Errorf("mapping %s: %q is not an https URL", m.SchemaPack, m.Mapping)
		}
	}
	return nil
}

// checkSourcePacks checks, as bluedots.py's check_source_packs, that every Blue
// Dots pack has somewhere to land here, and that a pack landing in an
// age-gated domain comes from a source that age-gates its own domain too.
func checkSourcePacks(p *Peer, packs []string, mappings []Mapping, schemas []ItemSchema) error {
	mapped := map[string]string{}
	for _, m := range mappings {
		mapped[m.SchemaPack] = m.MapTo
	}
	byScope := map[[3]string]ItemSchema{}
	for _, s := range schemas {
		byScope[s.scope()] = s
	}
	theirs := setOf(stringsOf(p.Descriptor["ageGatedDomains"]))
	for _, pack := range packs {
		scope, ok := packScope(pack)
		if !ok {
			continue
		}
		target := scope
		if to, ok := mapped[pack]; ok {
			if target, ok = packScope(to); !ok {
				return fmt.Errorf("%s: mapping target %s is not a schema pack URL", pack, to)
			}
		}
		schema, ok := byScope[target]
		if !ok {
			return fmt.Errorf("%s: this exchange's network has no item schema %s; name a mapping target", pack, strings.Join(scope[:], "/"))
		}
		if schema.AgeGated && !theirs[scope[0]+"/"+scope[1]] {
			return fmt.Errorf("%s: %s/%s is age-gated here, and %s does not state that it age-gates %s/%s (ageGatedDomains in its descriptor)",
				pack, target[0], target[1], p.NetworkID(), scope[0], scope[1])
		}
	}
	return nil
}

func keyFingerprint(entry Record) string {
	keys, _ := entry["keys"].([]any)
	if len(keys) == 0 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(keyOf(keys[0]), "base64:"))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func firstKey(rec Record) Record {
	keys, _ := rec["keys"].([]any)
	return asRecord(keys[0])
}

func keyOf(v any) string { s, _ := asRecord(v)["key"].(string); return s }

func asRecord(v any) Record {
	if r, ok := v.(map[string]any); ok {
		return r
	}
	return Record{}
}

func copyRecord(r Record) Record {
	out := make(Record, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

func anyList(s []string) []any {
	out := make([]any, 0, len(s))
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func setOf(s []string) map[string]bool {
	out := make(map[string]bool, len(s))
	for _, x := range s {
		out[x] = true
	}
	return out
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func sortedMappings(m []Mapping) []Mapping {
	out := append([]Mapping{}, m...)
	sort.Slice(out, func(i, j int) bool { return out[i].SchemaPack < out[j].SchemaPack })
	return out
}

func sameMapping(r Record, m Mapping) bool {
	got := mappingsOf([]any{r})
	return len(got) == 1 && got[0] == m
}

func sameMappings(a, b []Mapping) bool {
	a, b = sortedMappings(a), sortedMappings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
