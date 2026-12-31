package handshake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/jsonmapper"
)

// The mapping editor (R2.10 M1-M4): write, check, try and save a mapping from
// the console, instead of placing a file by hand.

// mappingsDir is where saved mappings go, inside the published-files root the
// front door serves.
const mappingsDir = "mappings"

// SampleFunc asks a peer for one record of a pack. It returns nil, nil when
// the peer shares none.
type SampleFunc func(ctx context.Context, peer model.AdmittedNetwork, pack string) (json.RawMessage, error)

var sharedMapper struct {
	once sync.Once
	m    *jsonmapper.Mapper
	err  error
}

func (s *Service) mapper(ctx context.Context) (*jsonmapper.Mapper, error) {
	if s.Mapper != nil {
		return s.Mapper, nil
	}
	sharedMapper.once.Do(func() {
		sharedMapper.m, _, sharedMapper.err = jsonmapper.New(context.WithoutCancel(ctx), &jsonmapper.Config{})
	})
	return sharedMapper.m, sharedMapper.err
}

// ---- check (M2) -------------------------------------------------------------

// CheckView is the answer to a mapping check.
type CheckView struct {
	Valid  bool                 `json:"valid"`
	Format string               `json:"format"`
	Errors []jsonmapper.Problem `json:"errors"`
}

// CheckMapping parses a mapping and compiles every JSONata expression and
// required check, as a sync would, and reports what is wrong with it.
func (s *Service) CheckMapping(ctx context.Context, content string) (CheckView, error) {
	m, err := s.mapper(ctx)
	if err != nil {
		return CheckView{}, err
	}
	c := m.CheckContent(ctx, []byte(content))
	v := CheckView{Valid: c.Valid(), Format: c.Format, Errors: c.Problems}
	if v.Errors == nil {
		v.Errors = []jsonmapper.Problem{}
	}
	return v, nil
}

func mappingInvalid(problems []jsonmapper.Problem) error {
	return &Error{Status: http.StatusBadRequest, Code: "MAPPING_INVALID",
		Message: "the mapping does not check", Problems: problems}
}

// checkContents refuses the mappings whose content does not check, or that
// give both a URL and content. Nothing is written.
func (s *Service) checkContents(ctx context.Context, mappings []Mapping) error {
	for _, m := range mappings {
		if m.Content == "" {
			continue
		}
		if m.Mapping != "" {
			return badRequest(fmt.Errorf("mapping %s: give content or a mapping URL, not both", m.SchemaPack))
		}
		v, err := s.CheckMapping(ctx, m.Content)
		if err != nil {
			return err
		}
		if !v.Valid {
			for i := range v.Errors {
				v.Errors[i].Message = m.SchemaPack + ": " + v.Errors[i].Message
			}
			return mappingInvalid(v.Errors)
		}
	}
	return nil
}

// ---- save (M4) --------------------------------------------------------------

// ownBase is the URL this exchange's files are published under.
func (s *Service) ownBase() string {
	if s.Publisher != nil && s.Publisher.BaseURL != "" {
		return strings.TrimRight(s.Publisher.BaseURL, "/")
	}
	return "https://" + s.ExchangeID
}

// storeContents writes each mapping that carries content as a new versioned
// file and returns the mappings with Mapping set to its URL and Content cleared.
// The checks have passed (checkContents).
func (s *Service) storeContents(peerID string, mappings []Mapping) ([]Mapping, error) {
	out := make([]Mapping, len(mappings))
	copy(out, mappings)
	for i, m := range out {
		if m.Content == "" {
			continue
		}
		file, err := s.writeMappingFile(peerID, m)
		if err != nil {
			return nil, err
		}
		out[i].Mapping = s.ownBase() + "/" + mappingsDir + "/" + peerID + "/" + file
		out[i].Content = ""
	}
	return out, nil
}

// writeMappingFile saves the content as mappings/<peer>/<pack type>-<UTC time>.<json|yaml>
// in the published volume. Each save is a new file: a sync reads it at once, and
// earlier versions stay.
func (s *Service) writeMappingFile(peerID string, m Mapping) (string, error) {
	if s.Publisher == nil || s.Publisher.Dir == "" {
		return "", conflict("publishing is not configured on this Adapter, so a mapping cannot be saved")
	}
	if !networkIDPattern.MatchString(peerID) {
		return "", badRequest(fmt.Errorf("%q is not a lowercase DNS domain", peerID))
	}
	kind := "mapping"
	if scope, ok := packScope(m.SchemaPack); ok {
		kind = scope[2]
	}
	ext := jsonmapper.FormatOf([]byte(m.Content))
	root := filepath.Clean(filepath.Join(s.Publisher.Dir, mappingsDir))
	dir := filepath.Clean(filepath.Join(root, peerID))
	if !insideDir(root, dir) {
		return "", badRequest(fmt.Errorf("%q is not a lowercase DNS domain", peerID))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("creating %s: %w", dir, err)
	}
	// Two saves in one second would share a name; the later takes the next second.
	at := s.now()
	for try := 0; try < 60; try++ {
		name := fmt.Sprintf("%s-%s.%s", kind, at.Format("20060102T150405"), ext)
		file := filepath.Clean(filepath.Join(dir, name))
		if !insideDir(dir, file) {
			return "", badRequest(fmt.Errorf("%q is not a usable file name", name))
		}
		err := writeNew(file, []byte(m.Content))
		if errors.Is(err, fs.ErrExist) {
			at = at.Add(time.Second)
			continue
		}
		if err != nil {
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("no free file name in %s", dir)
}

// insideDir reports whether path, already cleaned, is below root. The peer id
// and pack type are checked before, so this only makes the bound explicit.
func insideDir(root, path string) bool {
	return strings.HasPrefix(path, root+string(filepath.Separator))
}

// writeNew writes a file that must not exist yet, completely or not at all.
func writeNew(file string, content []byte) error {
	if _, err := os.Lstat(file); err == nil {
		return fs.ErrExist
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*.tmp")
	if err != nil {
		return fmt.Errorf("writing %s: %w", file, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", file, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", file, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", file, err)
	}
	// A hard link fails when the name exists, so a concurrent save is never overwritten.
	if err := os.Link(tmp.Name(), file); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fs.ErrExist
		}
		return fmt.Errorf("writing %s: %w", file, err)
	}
	return nil
}

// ---- read ------------------------------------------------------------------

// MappingView is a pack's current mapping.
type MappingView struct {
	SchemaPack string `json:"schemaPack"`
	MapTo      string `json:"mapTo"`
	URL        string `json:"url"`
	Format     string `json:"format"`
	Content    string `json:"content"`
}

// Mapping returns the content of the mapping an agreement holds for one pack.
func (s *Service) Mapping(ctx context.Context, id, pack string) (MappingView, error) {
	if pack == "" {
		return MappingView{}, badRequest(errors.New("name the schemaPack"))
	}
	e, err := s.peerEntry(ctx, id)
	if err != nil {
		return MappingView{}, err
	}
	src := asRecord(asRecord(e["federationRole"])[directionSource])
	return s.mappingView(ctx, mappingsOf(src["schemaMappings"]), id, pack)
}

// RequestMapping returns the content of the mapping saved on a request for one pack.
func (s *Service) RequestMapping(ctx context.Context, requestID, pack string) (MappingView, error) {
	if pack == "" {
		return MappingView{}, badRequest(errors.New("name the schemaPack"))
	}
	r, err := s.request(ctx, requestID)
	if err != nil {
		return MappingView{}, err
	}
	return s.mappingView(ctx, mappingsOf(r["mappings"]), "request "+requestID, pack)
}

// mappingView reads the mapping a list holds for one pack; owner names the
// holder in the not-found message.
func (s *Service) mappingView(ctx context.Context, list []Mapping, owner, pack string) (MappingView, error) {
	for _, m := range list {
		if m.SchemaPack != pack || m.Mapping == "" {
			continue
		}
		body, err := s.readMapping(ctx, m.Mapping)
		if err != nil {
			return MappingView{}, fail(http.StatusBadGateway, "MAPPING_UNREACHABLE", "reading %s: %s", m.Mapping, err)
		}
		return MappingView{SchemaPack: pack, MapTo: m.MapTo, URL: m.Mapping,
			Format: jsonmapper.FormatOf(body), Content: string(body)}, nil
	}
	return MappingView{}, notFound("%s has no mapping for %s", owner, pack)
}

// readMapping reads a mapping's bytes: from the published volume when the URL
// is one this exchange saved, else over HTTPS, bounded as a sync's fetch is.
func (s *Service) readMapping(ctx context.Context, ref string) ([]byte, error) {
	if body, err := s.readOwnMapping(ref); err != nil || body != nil {
		return body, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return nil, err
	}
	client := s.Sender
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %s", resp.Status)
	}
	return readLimited(resp.Body)
}

func readLimited(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, jsonmapper.DefaultMaxMappingBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > jsonmapper.DefaultMaxMappingBytes {
		return nil, fmt.Errorf("larger than %d bytes", jsonmapper.DefaultMaxMappingBytes)
	}
	return body, nil
}

// readOwnMapping reads a mapping this exchange published, straight from the
// volume. It returns nil, nil for a URL that is not one, or whose file is not there.
func (s *Service) readOwnMapping(ref string) ([]byte, error) {
	if s.Publisher == nil || s.Publisher.Dir == "" {
		return nil, nil
	}
	prefix := s.ownBase() + "/" + mappingsDir + "/"
	if !strings.HasPrefix(ref, prefix) {
		return nil, nil
	}
	rel, err := url.PathUnescape(strings.TrimPrefix(ref, prefix))
	if err != nil || rel == "" || strings.ContainsAny(rel, "?#\\") {
		return nil, nil
	}
	rel = path.Clean("/" + rel)[1:]
	root := filepath.Join(s.Publisher.Dir, mappingsDir)
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, nil
	}
	return readLimited(f)
}
