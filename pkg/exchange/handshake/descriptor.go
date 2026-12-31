package handshake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

const (
	descriptorVersion   = "1.0"
	maxDocumentBytes    = 1 << 20
	maxClockSkew        = 300 * time.Second
	wellKnownJWKS       = "/.well-known/jwks.json"
	defaultDescriptorAt = "/.well-known/exchange"
)

var (
	networkIDPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
	// A Sunbird RC record id: the peer's key is filed under it.
	recordIDPattern = regexp.MustCompile(`^1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	utcPattern      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

// Peer is another exchange's published documents, verified against each other.
type Peer struct {
	Descriptor map[string]any
	Keys       map[string]ed25519.PublicKey
	// Schemas is the descriptor's signed schema list; SchemaPacks is its URLs.
	Schemas     []SchemaEntry
	SchemaPacks []string
	// EncryptionKey is the X25519 public key the peer publishes for the
	// messages sent to it (C121), nil when it publishes none.
	EncryptionKey []byte
}

// NetworkID is the exchange id the descriptor names.
func (p *Peer) NetworkID() string { s, _ := p.Descriptor["networkId"].(string); return s }

// Name is the descriptor's display name.
func (p *Peer) Name() string { s, _ := p.Descriptor["name"].(string); return s }

// Status is the descriptor's own status: Active, Suspended or Retired.
func (p *Peer) Status() string { s, _ := p.Descriptor["status"].(string); return s }

// Revision is the descriptor's revision.
func (p *Peer) Revision() int64 { return intOf(p.Descriptor["revision"]) }

// KeyID is the key the descriptor's signature names.
func (p *Peer) KeyID() string { s, _ := SignatureOf(p.Descriptor); return s.KeyID }

// Fingerprint is the SHA-256 of the signing key, as hex, for an Operator to compare.
func (p *Peer) Fingerprint() string {
	k, ok := p.Keys[p.KeyID()]
	if !ok {
		return ""
	}
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])
}

// Fetcher retrieves and verifies another exchange's documents over HTTPS.
type Fetcher struct {
	Client         *http.Client
	DescriptorPath string
	Scheme         string // https, except in tests
	Now            func() time.Time
}

// SchemaEntry is one item schema the descriptor lists: its item type, the URL
// of its attributes.yaml, and the SHA-256 of the exact bytes served there.
type SchemaEntry struct {
	ItemType string `json:"itemType"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
}

// Fetch reads a network's descriptor and JWKS and checks them as
// handshake.py's Fetcher does. The schema list comes from the signed descriptor.
func (f *Fetcher) Fetch(ctx context.Context, networkID string) (*Peer, error) {
	if !networkIDPattern.MatchString(networkID) {
		return nil, fmt.Errorf("%q is not a lowercase DNS domain", networkID)
	}
	path := f.DescriptorPath
	if path == "" {
		path = defaultDescriptorAt
	}
	descriptor, err := f.get(ctx, networkID, path)
	if err != nil {
		return nil, err
	}
	keyset, err := f.get(ctx, networkID, wellKnownJWKS)
	if err != nil {
		return nil, err
	}
	if id, _ := descriptor["networkId"].(string); id != networkID {
		return nil, fmt.Errorf("%s publishes a descriptor for %q", networkID, id)
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	if err := ValidateDescriptor(descriptor, now()); err != nil {
		return nil, err
	}
	keys, err := ValidateKeyset(keyset)
	if err != nil {
		return nil, err
	}
	if err := Verify(descriptor, keys); err != nil {
		return nil, err
	}
	schemas, err := ValidateSchemas(descriptor["schemas"], networkID)
	if err != nil {
		return nil, err
	}
	enc, err := EncryptionKeyOf(keyset)
	if err != nil {
		return nil, err
	}
	return &Peer{Descriptor: descriptor, Keys: keys, Schemas: schemas, SchemaPacks: schemaURLs(schemas), EncryptionKey: enc}, nil
}

// FetchSchema reads a schema file a descriptor lists and checks it is the one
// signed: its SHA-256 must be the entry's. It returns the bytes and the schema.
func (f *Fetcher) FetchSchema(ctx context.Context, e SchemaEntry) ([]byte, map[string]any, error) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return nil, nil, fmt.Errorf("%q is not a schema URL", e.URL)
	}
	body, err := f.getBytes(ctx, u.Host, u.RequestURI())
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != e.SHA256 {
		return nil, nil, fmt.Errorf("%s does not match the SHA-256 its descriptor lists", e.URL)
	}
	doc, err := Decode(body)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing %s: %w", e.URL, err)
	}
	return body, doc, nil
}

func (f *Fetcher) get(ctx context.Context, networkID, path string) (map[string]any, error) {
	body, err := f.getBytes(ctx, networkID, path)
	if err != nil {
		return nil, err
	}
	doc, err := Decode(body)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", networkID+path, err)
	}
	return doc, nil
}

func (f *Fetcher) getBytes(ctx context.Context, networkID, path string) ([]byte, error) {
	scheme := f.Scheme
	if scheme == "" {
		scheme = "https"
	}
	where := scheme + "://" + networkID + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", where, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", where, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", where, err)
	}
	if len(body) > maxDocumentBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", where, maxDocumentBytes)
	}
	return body, nil
}

// ValidateKeyset checks a JWKS and returns its Ed25519 keys by kid. Duplicate kids are refused.
func ValidateKeyset(keyset map[string]any) (map[string]ed25519.PublicKey, error) {
	entries, ok := keyset["keys"].([]any)
	if !ok {
		return nil, errors.New("JWKS is not an object with a keys array")
	}
	found := map[string]ed25519.PublicKey{}
	seen := map[string]bool{}
	for _, e := range entries {
		entry, ok := e.(map[string]any)
		kid, _ := entry["kid"].(string)
		if !ok || strings.TrimSpace(kid) == "" {
			return nil, errors.New("JWKS holds a key without a kid")
		}
		if seen[kid] {
			return nil, fmt.Errorf("JWKS holds two keys with kid %q", kid)
		}
		seen[kid] = true
		if entry["kty"] != "OKP" || entry["crv"] != "Ed25519" {
			continue
		}
		if alg, ok := entry["alg"]; ok && alg != Algorithm {
			return nil, fmt.Errorf("key %q declares alg %v", kid, alg)
		}
		if use, ok := entry["use"]; ok && use != "sig" {
			return nil, fmt.Errorf("key %q is not a signing key", kid)
		}
		x, _ := entry["x"].(string)
		raw, err := unb64url(x)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q is not a 32-byte Ed25519 key", kid)
		}
		found[kid] = ed25519.PublicKey(raw)
	}
	return found, nil
}

// EncryptionKeyOf returns the X25519 key a JWKS publishes with use "enc"
// (C121), or nil when it holds none. Two are refused: which one a sender
// encrypts to would be a guess.
func EncryptionKeyOf(keyset map[string]any) ([]byte, error) {
	entries, _ := keyset["keys"].([]any)
	var found []byte
	for _, e := range entries {
		entry, ok := e.(map[string]any)
		if !ok || entry["kty"] != "OKP" || entry["crv"] != "X25519" {
			continue
		}
		if entry["use"] != "enc" {
			return nil, fmt.Errorf("key %v is an X25519 key that is not marked for encryption", entry["kid"])
		}
		x, _ := entry["x"].(string)
		raw, err := unb64url(x)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("key %v is not a 32-byte X25519 key", entry["kid"])
		}
		if found != nil {
			return nil, errors.New("JWKS holds two encryption keys")
		}
		found = raw
	}
	return found, nil
}

// ValidateSchemaPacks checks the schemaPacks list: distinct https URLs.
func ValidateSchemaPacks(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("schema packs is not a list of distinct https URLs")
	}
	seen := map[string]bool{}
	packs := make([]string, 0, len(list))
	for _, p := range list {
		s, ok := p.(string)
		if !ok || !isHTTPSURL(s) || seen[s] {
			return nil, errors.New("schema packs is not a list of distinct https URLs")
		}
		seen[s] = true
		packs = append(packs, s)
	}
	return packs, nil
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidateSchemas checks the descriptor's schemas list: each entry names its
// item type, an https attributes.yaml URL on the exchange's own domain whose
// item type segment is that item type, and a lowercase hex SHA-256. URLs are
// distinct.
func ValidateSchemas(v any, networkID string) ([]SchemaEntry, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("schemas is not a list")
	}
	seen := map[string]bool{}
	out := make([]SchemaEntry, 0, len(list))
	for i, x := range list {
		e, _ := x.(map[string]any)
		itemType, _ := e["itemType"].(string)
		u, _ := e["url"].(string)
		sum, _ := e["sha256"].(string)
		scope, inScheme := packScope(u)
		switch {
		case e == nil:
			return nil, fmt.Errorf("schemas[%d] is not an object", i)
		case strings.TrimSpace(itemType) == "":
			return nil, fmt.Errorf("schemas[%d].itemType is missing", i)
		case !isHTTPSURL(u) || hostOf(u) != networkID:
			return nil, fmt.Errorf("schemas[%d].url is not an https URL on the network's own domain", i)
		case !inScheme || scope[2] != itemType || path.Base(u) != "attributes.yaml":
			return nil, fmt.Errorf("schemas[%d].url is not the attributes.yaml of item type %q", i, itemType)
		case !sha256Hex.MatchString(sum):
			return nil, fmt.Errorf("schemas[%d].sha256 is not a lowercase hex SHA-256", i)
		case seen[u]:
			return nil, fmt.Errorf("schemas lists %s twice", u)
		}
		seen[u] = true
		out = append(out, SchemaEntry{ItemType: itemType, URL: u, SHA256: sum})
	}
	return out, nil
}

func schemaURLs(schemas []SchemaEntry) []string {
	out := make([]string, len(schemas))
	for i, e := range schemas {
		out[i] = e.URL
	}
	return out
}

// ValidateDescriptor checks the descriptor contract, as handshake.py's validate_descriptor does.
func ValidateDescriptor(d map[string]any, now time.Time) error {
	need := func(ok bool, format string, args ...any) error {
		if !ok {
			return fmt.Errorf(format, args...)
		}
		return nil
	}
	id, _ := d["networkId"].(string)
	operator, _ := d["operator"].(map[string]any)
	opName, _ := operator["name"].(string)
	services, _ := d["services"].(map[string]any)
	discovery, _ := services["discovery"].(string)
	_, schemasErr := ValidateSchemas(d["schemas"], id)
	issued, issuedErr := parseUTC(d["issuedAt"])
	checks := []error{
		need(d["version"] == descriptorVersion, "descriptor version %v is not %q", d["version"], descriptorVersion),
		need(networkIDPattern.MatchString(id) && len(id) <= 253, "networkId %q is not a lowercase DNS domain", id),
		need(nonEmpty(d["name"]), "name is missing"),
		need(operator != nil && strings.TrimSpace(opName) != "", "operator.name is missing"),
		need(isPositiveInt(d["revision"]), "revision %v is not a positive integer", d["revision"]),
		need(d["status"] == "Active" || d["status"] == "Suspended" || d["status"] == "Retired",
			"status %v is not one of Active, Suspended, Retired", d["status"]),
		issuedErr,
		need(issuedErr != nil || issued.Sub(now) <= maxClockSkew, "issuedAt %v is in the future", d["issuedAt"]),
		need(isProfile(d["operatingProfile"]), "operatingProfile is not a non-empty list of versions"),
		schemasErr,
		need(isHTTPSURL(discovery), "services.discovery is not an https URL"),
	}
	if ttl, ok := d["projectionTtl"]; ok {
		checks = append(checks, need(isNonNegativeInt(ttl), "projectionTtl %v is not a non-negative integer", ttl))
	}
	if g, ok := d["ageGatedDomains"]; ok {
		checks = append(checks, need(isStringList(g), "ageGatedDomains is not a list of <network>/<domain> strings"))
	}
	return firstError(checks)
}

func firstError(errs []error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func parseUTC(v any) (time.Time, error) {
	s, _ := v.(string)
	if !utcPattern.MatchString(s) {
		return time.Time{}, fmt.Errorf("timestamp %q is not a UTC timestamp like 2026-09-17T10:00:00Z", s)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("timestamp %q is not a real date", s)
	}
	return t, nil
}

func formatUTC(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func nonEmpty(v any) bool { s, ok := v.(string); return ok && strings.TrimSpace(s) != "" }

func isHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != ""
}

func hostOf(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func intOf(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return i
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	}
	return 0
}

func isInt(v any) bool {
	switch n := v.(type) {
	case json.Number:
		_, err := n.Int64()
		return err == nil
	case float64:
		return n == float64(int64(n))
	case int, int64:
		return true
	}
	return false
}

func isPositiveInt(v any) bool {
	return isInt(v) && intOf(v) >= 1 && intOf(v) <= maxSafeInteger
}

func isNonNegativeInt(v any) bool { return isInt(v) && intOf(v) >= 0 }

func isProfile(v any) bool { return isStringList(v) && len(v.([]any)) > 0 }

func isStringList(v any) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, x := range list {
		if !nonEmpty(x) {
			return false
		}
	}
	return true
}

func stringsOf(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
