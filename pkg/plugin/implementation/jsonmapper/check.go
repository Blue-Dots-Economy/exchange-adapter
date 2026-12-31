package jsonmapper

// check.go — checking and trial-running a mapping that has not been published
// yet, for an editor: the same parse and compile the sync does, on bytes
// instead of a fetched URL.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
)

// Mapping file formats Check reports.
const (
	FormatJSON = "json"
	FormatYAML = "yaml"
)

// Problem is one thing wrong with a mapping. Line is 1-based, 0 when unknown.
type Problem struct {
	Message string `json:"message"`
	Line    int    `json:"line,omitempty"`
}

// Checked is a mapping's bytes parsed and compiled. Problems is empty when it
// is valid, and only then can it be run.
type Checked struct {
	Format   string
	Problems []Problem

	m        *Mapper
	checks   []*compiledRequirement
	response *compiledMapping
}

// Valid reports whether the mapping parsed and every expression compiled.
func (c *Checked) Valid() bool { return len(c.Problems) == 0 }

var yamlLine = regexp.MustCompile(`line (\d+)`)

// FormatOf is the format a mapping's bytes are written in: JSON when they open
// with a brace, YAML otherwise.
func FormatOf(content []byte) string {
	if bytes.HasPrefix(bytes.TrimSpace(content), []byte("{")) {
		return FormatJSON
	}
	return FormatYAML
}

// CheckContent parses a mapping and compiles its required checks and both
// halves, collecting every problem rather than stopping at the first. The size
// limit is the one a sync applies when it fetches the file.
func (m *Mapper) CheckContent(ctx context.Context, content []byte) *Checked {
	c := &Checked{Format: FormatOf(content), m: m}
	if int64(len(content)) > m.config.MaxMappingBytes {
		c.Problems = append(c.Problems, Problem{Message: fmt.Sprintf(
			"the mapping is %d bytes; a sync reads at most %d", len(content), m.config.MaxMappingBytes)})
		return c
	}
	if strings.TrimSpace(string(content)) == "" {
		c.Problems = append(c.Problems, Problem{Message: "the mapping is empty"})
		return c
	}
	if c.Format == FormatJSON {
		var doc map[string]any
		if err := json.Unmarshal(content, &doc); err != nil {
			p := Problem{Message: "not valid JSON: " + err.Error()}
			var syn *json.SyntaxError
			if errors.As(err, &syn) {
				p.Line = 1 + bytes.Count(content[:min(int(syn.Offset), len(content))], []byte("\n"))
			}
			c.Problems = append(c.Problems, p)
			return c
		}
	}
	file, err := parseMapping(content)
	if err != nil {
		p := Problem{Message: "the mapping " + err.Error()}
		if found := yamlLine.FindStringSubmatch(err.Error()); found != nil {
			p.Line, _ = strconv.Atoi(found[1])
		}
		c.Problems = append(c.Problems, p)
		return c
	}
	for i, declared := range file.Required {
		where := fmt.Sprintf("required[%d]", i)
		switch {
		case strings.TrimSpace(declared.Check) == "":
			c.Problems = append(c.Problems, Problem{Message: where + ": has no check"})
		case strings.TrimSpace(declared.Message) == "":
			c.Problems = append(c.Problems, Problem{Message: where + ": has no message; say what a refused record should be told"})
		default:
			req := m.compileRequirement(ctx, "(editor)", declared)
			if req.err != nil {
				c.Problems = append(c.Problems, Problem{Message: where + ": " + compileMessage(req.err)})
				continue
			}
			c.checks = append(c.checks, req)
		}
	}
	for _, half := range []struct {
		name, source string
		d            definition.Direction
	}{{"request", file.Request, definition.DirectionRequest}, {"response", file.Response, definition.DirectionResponse}} {
		compiled := m.compileMapping(ctx, "(editor)", half.d, half.source)
		if compiled.err != nil {
			c.Problems = append(c.Problems, Problem{Message: half.name + ": " + compileMessage(compiled.err)})
		}
		if half.d == definition.DirectionResponse {
			c.response = compiled
		}
	}
	if !c.response.hasTransform() && len(c.Problems) == 0 {
		c.Problems = append(c.Problems, Problem{Message: "response: empty; a sync converts each record with the response"})
	}
	return c
}

// compileMessage is the compiler's own words, without the wrapping that names a mapping URL.
func compileMessage(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return inner.Error()
	}
	return err.Error()
}

// Verify runs the required checks over input, as a sync does. A refusal
// carries the mapping's own message.
func (c *Checked) Verify(ctx context.Context, input any) error {
	if !c.Valid() {
		return errors.New("jsonmapper: the mapping is not valid")
	}
	return c.m.verifyChecks(ctx, "(editor)", c.checks, input)
}

// Response runs the response half over input and returns its JSON.
func (c *Checked) Response(ctx context.Context, input any) ([]byte, error) {
	if !c.Valid() {
		return nil, errors.New("jsonmapper: the mapping is not valid")
	}
	return c.m.evaluate(ctx, c.response, "(editor)", definition.DirectionResponse, input)
}
