package handshake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// This exchange's own entry and published documents: `register` and `publish`
// of deploy/exchange/federation, in Go (R2.10 D20, D21).

const (
	entitySchemaRegistry = "SchemaRegistry"
	capabilityPrefix     = "bluedots:"
	// Published before descriptors carried schemas[]; removed at the next Publish.
	retiredPacksFile     = "schema-packs.json"
	defaultProjectionTTL = 7200
	defaultOperatingProf = "BlueDots/v0.1"
)

var itemTypeVersion = regexp.MustCompile(`^(.+)_([0-9]+\.[0-9]+)$`)

// Publisher holds what this exchange states about itself (D22) and where its
// published files go: the directory the front door serves.
type Publisher struct {
	Name             string   // display name; default the exchange id
	OperatorName     string   // descriptor operator.name; default Name
	OperatingProfile []string // default BlueDots/v0.1
	BaseURL          string   // registry baseUrl; default https://<exchange id>
	Dir              string   // published-files root, holding .well-known/ and schemas/
	DescriptorPath   string   // default /.well-known/exchange

	mu sync.Mutex // one publish at a time, so revisions never collide
}

// SelfView is this exchange as the Operator sees it.
type SelfView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Registered    bool     `json:"registered"`
	Published     bool     `json:"published"`
	Revision      int64    `json:"revision,omitempty"`
	IssuedAt      string   `json:"issuedAt,omitempty"`
	ProjectionTTL int64    `json:"projectionTtl,omitempty"`
	Fingerprint   string   `json:"keyFingerprint,omitempty"`
	SchemaPacks   []string `json:"schemaPacks"`
	// Unpublished is what Publish would change in the published documents: an
	// item schema signals now serves that is not listed (added), one listed
	// that it no longer serves (removed), or one whose content changed
	// (changed). Nil when it could not be worked out (ChangesKnown false).
	Unpublished  []SchemaChange `json:"unpublished"`
	ChangesKnown bool           `json:"changesKnown"`
}

// SchemaChange is one item schema that differs from what is published.
type SchemaChange struct {
	ItemType string `json:"itemType"`
	Pack     string `json:"pack"`
	Change   string `json:"change"` // added, removed or changed
}

func (p *Publisher) name(id string) string {
	if p.Name != "" {
		return p.Name
	}
	return id
}

func (p *Publisher) descriptorFile() string {
	at := p.DescriptorPath
	if at == "" {
		at = defaultDescriptorAt
	}
	return filepath.Join(p.Dir, ".well-known", path.Base(at))
}

// Self returns this exchange's registration and its published documents.
func (s *Service) Self(ctx context.Context) (SelfView, error) {
	if s.Publisher == nil {
		return SelfView{}, notFound("publishing is not configured on this Adapter")
	}
	v := SelfView{ID: s.ExchangeID, Name: s.Publisher.name(s.ExchangeID), SchemaPacks: []string{}}
	entry, err := s.participant(ctx, s.ExchangeID)
	if err != nil {
		return SelfView{}, err
	}
	v.Registered = entry != nil
	d, err := readJSONFile(s.Publisher.descriptorFile())
	if err != nil {
		return SelfView{}, err
	}
	if d == nil {
		return v, nil
	}
	v.Published = true
	v.Revision = intOf(d["revision"])
	v.IssuedAt, _ = d["issuedAt"].(string)
	v.ProjectionTTL = intOf(d["projectionTtl"])
	if n, _ := d["name"].(string); n != "" {
		v.Name = n
	}
	if jwks, err := readJSONFile(filepath.Join(s.Publisher.Dir, wellKnownJWKS)); err == nil && jwks != nil {
		if keys, err := ValidateKeyset(jwks); err == nil {
			if k, ok := keys[(&Peer{Descriptor: d}).KeyID()]; ok {
				sum := sha256.Sum256(k)
				v.Fingerprint = hex.EncodeToString(sum[:])
			}
		}
	}
	listed, err := ValidateSchemas(d["schemas"], s.ExchangeID)
	if err == nil {
		v.SchemaPacks = sorted(schemaURLs(listed))
	}
	if changes, err := s.unpublished(ctx, listed); err == nil {
		v.Unpublished, v.ChangesKnown = changes, true
	} else {
		log.Warnf(ctx, "handshake: what Publish would change is unknown: %v", err)
	}
	return v, nil
}

// unpublished compares the item schemas signals serves now with the ones the
// published descriptor lists, by URL and by the hash Publish would write.
func (s *Service) unpublished(ctx context.Context, listed []SchemaEntry) ([]SchemaChange, error) {
	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return nil, err
	}
	held := map[string]SchemaEntry{}
	for _, e := range listed {
		held[e.URL] = e
	}
	out := []SchemaChange{}
	served := map[string]bool{}
	for _, sc := range schemas {
		if !sc.Served {
			continue
		}
		u := sc.PackURL(s.ExchangeID)
		served[u] = true
		raw, err := documentBytes(sc.Schema)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		e, ok := held[u]
		switch {
		case !ok:
			out = append(out, SchemaChange{ItemType: sc.ItemType, Pack: u, Change: "added"})
		case e.SHA256 != hex.EncodeToString(sum[:]):
			out = append(out, SchemaChange{ItemType: sc.ItemType, Pack: u, Change: "changed"})
		}
	}
	for _, e := range listed {
		if !served[e.URL] {
			out = append(out, SchemaChange{ItemType: e.ItemType, Pack: e.URL, Change: "removed"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pack < out[j].Pack })
	return out, nil
}

// Publish registers this exchange the first time, then signs and writes its
// documents at the next revision, as `register` then `publish` do.
func (s *Service) Publish(ctx context.Context, actor string, projectionTTL int64) (SelfView, error) {
	if s.Publisher == nil {
		return SelfView{}, notFound("publishing is not configured on this Adapter")
	}
	if projectionTTL == 0 {
		projectionTTL = defaultProjectionTTL
	}
	if projectionTTL < 0 {
		return SelfView{}, badRequest(errors.New("projectionTtl is not a positive number of seconds"))
	}
	s.Publisher.mu.Lock()
	defer s.Publisher.mu.Unlock()
	before := statusAbsent
	if e, err := s.participant(ctx, s.ExchangeID); err == nil && e != nil {
		before, _ = e["status"].(string)
	}
	err := s.publish(ctx, projectionTTL)
	after := ""
	if err == nil {
		after = statusActive
	}
	s.record(ctx, event{exchange: s.ExchangeID, action: "publish", actor: actor, before: before, after: after, err: err})
	if err != nil {
		return SelfView{}, err
	}
	return s.Self(ctx)
}

func (s *Service) publish(ctx context.Context, projectionTTL int64) error {
	p := s.Publisher
	ks, err := s.Keys.Keyset(ctx, s.ExchangeID)
	if err != nil {
		return fmt.Errorf("reading this exchange's keyset: %w", err)
	}
	if ks == nil || ks.SigningPrivate == "" || ks.SigningPublic == "" || !recordIDPattern.MatchString(ks.UniqueKeyID) {
		return fmt.Errorf("the key manager holds no usable signing keyset for %s; run exchange-keygen", s.ExchangeID)
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ks.SigningPublic, "base64:"))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("the keyset's public key is not a 32-byte Ed25519 key")
	}
	entry, err := s.register(ctx, ks.UniqueKeyID, ks.SigningPublic, ks.EncrPublic)
	if err != nil {
		return err
	}

	schemas, err := s.Signals.ItemSchemas(ctx)
	if err != nil {
		return err
	}
	var served []ItemSchema
	for _, sc := range schemas {
		if sc.Served {
			served = append(served, sc)
		}
	}
	if len(served) == 0 {
		return errors.New("signals serves no item schemas")
	}
	// Every item schema is written, so a mapping target that is not served
	// here still resolves; only the served ones are advertised.
	hashes, err := p.writeSchemas(s.ExchangeID, schemas)
	if err != nil {
		return err
	}
	if err := s.syncSchemaRows(ctx, served); err != nil {
		return err
	}

	held, err := readJSONFile(p.descriptorFile())
	if err != nil {
		return err
	}
	revision := int64(1)
	if held != nil {
		revision = intOf(held["revision"]) + 1
	}
	// The served schemas, each with the SHA-256 of the bytes just written, so
	// another exchange notices a change at the same URL (R2.7).
	sort.Slice(served, func(i, j int) bool { return served[i].PackURL(s.ExchangeID) < served[j].PackURL(s.ExchangeID) })
	listed := make([]any, 0, len(served))
	for _, sc := range served {
		u := sc.PackURL(s.ExchangeID)
		listed = append(listed, map[string]any{"itemType": sc.ItemType, "url": u, "sha256": hashes[u]})
	}

	gated := map[string]bool{}
	for _, sc := range served {
		if sc.AgeGated {
			gated[sc.Network+"/"+sc.Domain] = true
		}
	}
	var gatedList []string
	for g := range gated {
		gatedList = append(gatedList, g)
	}
	profile := p.OperatingProfile
	if len(profile) == 0 {
		profile = []string{defaultOperatingProf}
	}
	name, _ := entry["name"].(string)
	if name == "" {
		name = s.ExchangeID
	}
	operator := p.OperatorName
	if operator == "" {
		operator = name
	}
	base, _ := entry["baseUrl"].(string)
	descriptor := map[string]any{
		"version":          descriptorVersion,
		"networkId":        s.ExchangeID,
		"name":             name,
		"operator":         map[string]any{"name": operator},
		"revision":         revision,
		"status":           "Active",
		"issuedAt":         formatUTC(s.now()),
		"operatingProfile": anyList(profile),
		"schemas":          listed,
		"services":         map[string]any{"discovery": strings.TrimRight(base, "/") + "/discover"},
		"projectionTtl":    projectionTTL,
		"ageGatedDomains":  anyList(sorted(gatedList)),
	}
	if err := ValidateDescriptor(descriptor, s.now()); err != nil {
		return err
	}
	signed, err := Sign(descriptor, ks.SigningPrivate, ks.UniqueKeyID)
	if err != nil {
		return err
	}
	keys := map[string]ed25519.PublicKey{ks.UniqueKeyID: pub}
	// Checked as a peer would, before anything is written.
	if err := Verify(signed, keys); err != nil {
		return fmt.Errorf("the signed descriptor does not verify with the registered key: %w", err)
	}
	jwkeys := []any{map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": ks.UniqueKeyID, "x": b64url(pub),
	}}
	// The X25519 key other exchanges encrypt action messages to (C121), next to
	// the signing key. Its kid is derived from the key itself, so a sender and
	// this exchange name it the same way with nothing else exchanged.
	if enc := encryptionPublic(ks); enc != nil {
		jwkeys = append(jwkeys, map[string]any{
			"kty": "OKP", "crv": "X25519", "use": "enc", "kid": exchangeenvelope.KeyID(enc), "x": b64url(enc),
		})
	}
	jwks := map[string]any{"keys": jwkeys}
	// Descriptor last, so it never names a key not yet published.
	wk := filepath.Join(p.Dir, ".well-known")
	if err := os.MkdirAll(wk, 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", wk, err)
	}
	if err := writeAtomically(filepath.Join(wk, "jwks.json"), jwks); err != nil {
		return err
	}
	if err := writeAtomically(p.descriptorFile(), signed); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(wk, retiredPacksFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", retiredPacksFile, err)
	}
	return nil
}

// encryptionPublic is the keyset's X25519 public key, or nil when it holds none
// usable (an exchange keyset made before encryption keys were published).
func encryptionPublic(ks *model.Keyset) []byte {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ks.EncrPublic, "base64:"))
	if err != nil || len(raw) != 32 {
		return nil
	}
	return raw
}

// register creates this exchange's entry from the keyset if it has none, and
// checks the registry holds the key under its kid, as `register` does.
func (s *Service) register(ctx context.Context, kid, public, encrPublic string) (Record, error) {
	held, err := s.participant(ctx, s.ExchangeID)
	if err != nil {
		return nil, err
	}
	if held == nil {
		base := s.Publisher.BaseURL
		if base == "" {
			base = "https://" + s.ExchangeID
		}
		keys := []any{Record{"osid": strings.TrimPrefix(kid, "1-"), "alg": "ed25519", "key": public,
			"status": "active", "validFrom": formatUTC(s.now())}}
		if enc := encryptionPublic(&model.Keyset{EncrPublic: encrPublic}); enc != nil {
			keys = append(keys, Record{"alg": "x25519", "key": encrPublic,
				"status": "active", "validFrom": formatUTC(s.now())})
		}
		rec := Record{
			"participantId": s.ExchangeID, "name": s.Publisher.name(s.ExchangeID),
			"type": "node", "status": statusActive, "role": []any{"network"}, "baseUrl": base,
			// Sunbird keeps a supplied osid only without its "1-" prefix, and only on create.
			"keys": keys,
		}
		if err := s.Registry.Create(ctx, entityParticipant, rec); err != nil {
			return nil, err
		}
	}
	return s.storedAsWritten(ctx, s.ExchangeID, kid, public)
}

// syncSchemaRows makes the registry's Blue Dots SchemaRegistry rows the served
// item schemas: missing ones added, served ones active, the others inactive.
func (s *Service) syncSchemaRows(ctx context.Context, served []ItemSchema) error {
	wanted := map[string]Record{}
	for _, sc := range served {
		row, err := schemaRow(s.ExchangeID, sc)
		if err != nil {
			return err
		}
		wanted[row["capabilityCode"].(string)] = row
	}
	rows, err := s.Registry.Search(ctx, entitySchemaRegistry, nil)
	if err != nil {
		return err
	}
	held := map[string]Record{}
	for _, r := range rows {
		if c, _ := r["capabilityCode"].(string); strings.HasPrefix(c, capabilityPrefix) {
			held[c] = r
		}
	}
	codes := make([]string, 0, len(wanted))
	for c := range wanted {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	for _, c := range codes {
		row := wanted[c]
		current, ok := held[c]
		switch {
		case !ok:
			row["status"] = statusActive
			if err := s.Registry.Create(ctx, entitySchemaRegistry, row); err != nil {
				return err
			}
		case current["status"] != statusActive || current["schemaUrl"] != row["schemaUrl"]:
			updated := copyRecord(current)
			for k, v := range row {
				updated[k] = v
			}
			updated["status"] = statusActive
			if err := s.Registry.Update(ctx, entitySchemaRegistry, updated); err != nil {
				return err
			}
		}
	}
	for c, current := range held {
		if _, ok := wanted[c]; !ok && current["status"] == statusActive {
			updated := copyRecord(current)
			updated["status"] = statusInactive
			if err := s.Registry.Update(ctx, entitySchemaRegistry, updated); err != nil {
				return err
			}
		}
	}
	return nil
}

// schemaRow is the SchemaRegistry row for one item schema: profile_1.0 is version v1.0.
func schemaRow(exchangeID string, sc ItemSchema) (Record, error) {
	m := itemTypeVersion.FindStringSubmatch(sc.ItemType)
	if m == nil {
		return nil, fmt.Errorf("item type %q does not end in a version like _1.0", sc.ItemType)
	}
	return Record{
		"capabilityCode": fmt.Sprintf("%s%s.%s.%s", capabilityPrefix, sc.Network, sc.Domain, sc.ItemType),
		"name":           sc.ItemType,
		"version":        "v" + m[2],
		"schemaUrl":      sc.PackURL(exchangeID),
	}, nil
}

// writeSchemas writes each item schema as attributes.yaml (JSON is YAML) beside
// its context.jsonld, and returns the hex SHA-256 of each attributes.yaml by its
// pack URL.
func (p *Publisher) writeSchemas(exchangeID string, schemas []ItemSchema) (map[string]string, error) {
	hashes := map[string]string{}
	for _, sc := range schemas {
		dir := filepath.Join(p.Dir, "schemas", sc.Network, sc.Domain, sc.ItemType)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("creating %s: %w", dir, err)
		}
		raw, err := documentBytes(sc.Schema)
		if err != nil {
			return nil, err
		}
		if err := writeBytesAtomically(filepath.Join(dir, "attributes.yaml"), raw); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		hashes[sc.PackURL(exchangeID)] = hex.EncodeToString(sum[:])
		base := fmt.Sprintf("https://%s/schemas/%s/%s/%s/", exchangeID, sc.Network, sc.Domain, sc.ItemType)
		ctx := map[string]any{"@context": map[string]any{"@version": 1.1, "@vocab": base}}
		if err := writeAtomically(filepath.Join(dir, "context.jsonld"), ctx); err != nil {
			return nil, err
		}
	}
	return hashes, nil
}

// documentBytes is a published document as written: indented JSON and a newline.
func documentBytes(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// writeAtomically replaces a published file in one step, so a reader never sees half of it.
func writeAtomically(file string, v any) error {
	raw, err := documentBytes(v)
	if err != nil {
		return err
	}
	return writeBytesAtomically(file, raw)
}

func writeBytesAtomically(file string, raw []byte) error {
	tmp := filepath.Join(filepath.Dir(file), "."+filepath.Base(file)+".tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", file, err)
	}
	if err := os.Rename(tmp, file); err != nil {
		return fmt.Errorf("writing %s: %w", file, err)
	}
	return nil
}

// readJSONFile reads a published document, or nil when there is none.
// An unreadable one is an error, so a revision never goes back.
func readJSONFile(file string) (map[string]any, error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", file, err)
	}
	doc, err := Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", file, err)
	}
	return doc, nil
}
