package catalogcrawler

// searchsync.go — one pack's sync into this exchange's signals-search: walk the
// other exchange's records page by page, publish each page under one run, and
// send complete only when the whole walk and every publish succeeded.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/catalogcrawler/internal/sink"
	"github.com/google/uuid"
)

// signals-search's bounds on ttlSeconds.
const (
	minSearchTTL = 60 * time.Second
	maxSearchTTL = 30 * 24 * time.Hour
)

// recordSink is where a sync publishes: this exchange's signals-search.
type recordSink interface {
	Publish(ctx context.Context, req sink.SearchPublish) (sink.SearchResult, error)
}

// SchemaGuard checks the schemas behind an exchange's agreed packs (R2.7).
type SchemaGuard interface {
	// Gate returns the packs that must not sync this run. An error syncs none.
	Gate(ctx context.Context, network model.AdmittedNetwork) (map[string]bool, error)
	// Report gives one pack's run: records read and records that failed. True
	// means the pack is now paused and the run must not be closed.
	Report(ctx context.Context, networkID, pack string, seen, failed int) bool
}

// syncTally counts one pack's run for its log line.
type syncTally struct {
	pages, accepted, unchanged, deleted, rejected, skipped int
	// invalid counts the rejections our schema made: a mapping or schema fault.
	invalid int
}

// Rejections that mean a record does not fit our schema, as opposed to one
// that is retired or out of scope.
var schemaRejections = map[string]bool{"SCHEMA_INVALID": true, "INVALID_FIELDS": true}

func (t *syncTally) add(res sink.SearchResult) {
	t.accepted += res.Accepted
	t.unchanged += res.Unchanged
	t.deleted += res.Deleted
	t.rejected += len(res.Rejected)
	for _, r := range res.Rejected {
		if schemaRejections[r.Reason] {
			t.invalid++
		}
	}
}

// packRun counts what one pack's records did in a run, for the guard.
type packRun struct{ seen, failed int }

// published counts a publish's answer and logs each record signals-search
// refused, with its reason, so a rejection can be traced from the log alone.
func (c *networkCrawl) published(ctx context.Context, networkID string, tally *syncTally, res sink.SearchResult) {
	tally.add(res)
	for _, r := range res.Rejected {
		c.log.WarnContext(ctx, "catalogcrawler: record rejected",
			"networkId", networkID, "itemId", r.ItemID, "reason", r.Reason, "fields", r.Fields)
	}
}

// errSkipRecord marks a record its mapping refused or could not convert. The
// record is skipped; the run goes on.
var errSkipRecord = errors.New("record skipped")

// sourcePack is one agreed pack resolved for a sync: where its records are
// stored, and how each is converted.
type sourcePack struct {
	pack      string
	scope     model.ItemScope
	schemaURL string                     // the agreement's mapTo, or empty
	convert   func(map[string]any) error // the mapping, or nil
}

// resolvePack reads where one pack is stored and how, or logs why it is not
// synced.
func (c *networkCrawl) resolvePack(ctx context.Context, network model.AdmittedNetwork, pack string) (sourcePack, bool) {
	scope, ok := model.ItemScopeOfPack(pack)
	if !ok {
		c.log.ErrorContext(ctx, "catalogcrawler: a source pack is not a Blue Dots pack, not synced",
			"networkId", network.ID, "schemaPack", pack)
		return sourcePack{}, false
	}
	resolved := sourcePack{pack: pack, scope: scope}
	// Stored as our own pack when the agreement maps it (R1.2 M2), through its
	// mapping file when it names one.
	var mappingRef string
	if m, mapped := network.MappingFor(pack); mapped {
		if strings.TrimSpace(m.MapTo) != "" {
			target, ok := model.ItemScopeOfPack(m.MapTo)
			if !ok {
				c.log.ErrorContext(ctx, "catalogcrawler: a mapping's mapTo is not a Blue Dots pack, not synced",
					"networkId", network.ID, "schemaPack", pack, "mapTo", m.MapTo)
				return sourcePack{}, false
			}
			resolved.scope = target
			// The copy is stored as our pack, so it names our pack's schema
			// (R1.9 W6).
			resolved.schemaURL = strings.TrimSpace(m.MapTo)
		}
		mappingRef = strings.TrimSpace(m.Mapping)
	}
	if mappingRef != "" {
		if c.mapper == nil {
			c.log.ErrorContext(ctx, "catalogcrawler: a pack has a mapping but no mapper is configured, not synced",
				"networkId", network.ID, "schemaPack", pack)
			return sourcePack{}, false
		}
		resolved.convert = func(record map[string]any) error { return c.mapRecord(ctx, mappingRef, record) }
	}
	return resolved, true
}

// syncSources copies an exchange's agreed packs, one run per scope they are
// stored under. Packs stored under the same scope (two versions mapped to one
// of ours) share the run, so the run's close deletes only records none of them
// still holds, never the other pack's.
func (c *networkCrawl) syncSources(ctx context.Context, network model.AdmittedNetwork, packs []string) {
	if network.ProjectionTTL < minSearchTTL || network.ProjectionTTL > maxSearchTTL {
		c.log.ErrorContext(ctx, "catalogcrawler: projectionTtl is outside what signals-search keeps (60 s to 30 days), not synced",
			"networkId", network.ID, "projectionTtl", network.ProjectionTTL)
		return
	}
	var hold map[string]bool
	if c.guard != nil {
		var err error
		if hold, err = c.guard.Gate(ctx, network); err != nil {
			c.log.ErrorContext(ctx, "catalogcrawler: the schema check failed; exchange not synced, nothing deleted",
				"networkId", network.ID, "error", err)
			return
		}
	}
	var order []model.ItemScope
	byScope := map[model.ItemScope][]sourcePack{}
	// A scope holding a pack that is held back is synced without closing, so
	// the held pack's copies are not deleted; they stay until they expire.
	keepOpen := map[model.ItemScope]bool{}
	for _, pack := range packs {
		pack = strings.TrimSpace(pack)
		if pack == "" {
			continue
		}
		resolved, ok := c.resolvePack(ctx, network, pack)
		if !ok {
			continue
		}
		if hold[pack] {
			c.log.WarnContext(ctx, "catalogcrawler: a pack's sync is paused or its schema unreadable; not synced, nothing deleted",
				"networkId", network.ID, "schemaPack", pack)
			keepOpen[resolved.scope] = true
			continue
		}
		if _, seen := byScope[resolved.scope]; !seen {
			order = append(order, resolved.scope)
		}
		byScope[resolved.scope] = append(byScope[resolved.scope], resolved)
	}
	for _, scope := range order {
		c.syncScope(ctx, network, scope, byScope[scope], keepOpen[scope])
	}
}

// syncScope copies the packs stored under one scope in one run. A walk,
// publish or mapping file that fails stops the run without complete, so
// nothing is deleted; what was published stays until it expires. So does a
// run that skipped every record it was given, one with keepOpen set, and one
// whose pack the guard paused on its failures.
func (c *networkCrawl) syncScope(ctx context.Context, network model.AdmittedNetwork, scope model.ItemScope, packs []sourcePack, keepOpen bool) {
	names := make([]string, len(packs))
	for i, p := range packs {
		names[i] = p.pack
	}
	schemaPack := strings.Join(names, ",")

	run := sink.SearchPublish{
		SourceExchangeID: network.ID,
		SyncRunID:        uuid.NewString(),
		TTLSeconds:       int(network.ProjectionTTL / time.Second),
		Scope:            scope,
	}
	var tally syncTally
	sent := 0
	runs := make([]packRun, len(packs))

	for i, p := range packs {
		err := c.asker.discover(ctx, network.ForSourcePack(p.pack), c.intent, func(page []json.RawMessage) error {
			records, skipped, err := recordsFor(page, scope, p.schemaURL, p.convert)
			tally.skipped += skipped
			runs[i].seen += len(page)
			runs[i].failed += skipped
			if err != nil {
				return err
			}
			tally.pages++
			sent += len(records)
			invalid := tally.invalid
			err = c.publishRecords(ctx, network.ID, &tally, run, records)
			runs[i].failed += tally.invalid - invalid
			return err
		})
		if err != nil {
			c.log.ErrorContext(ctx, "catalogcrawler: sync stopped; nothing deleted, published records stay until they expire",
				"networkId", network.ID, "schemaPack", p.pack, "syncRunId", run.SyncRunID, "error", err)
			return
		}
	}

	// The guard judges each pack on its records (5 % rule); a pack it pauses
	// keeps its copies, so the run is not closed.
	if c.guard != nil {
		for i, p := range packs {
			if c.guard.Report(ctx, network.ID, p.pack, runs[i].seen, runs[i].failed) {
				c.log.ErrorContext(ctx, "catalogcrawler: a pack's sync paused on its failures; sync not closed, nothing deleted",
					"networkId", network.ID, "schemaPack", p.pack, "seen", runs[i].seen, "failed", runs[i].failed)
				keepOpen = true
			}
		}
	}
	if keepOpen {
		c.log.InfoContext(ctx, "catalogcrawler: exchange synced without closing; nothing deleted",
			"networkId", network.ID, "schemaPack", schemaPack, "syncRunId", run.SyncRunID,
			"pages", tally.pages, "accepted", tally.accepted, "rejected", tally.rejected, "skipped", tally.skipped)
		return
	}

	// Every record skipped means a mapping or a record shape broke, not that the
	// other exchange holds nothing: closing would delete every copy it still holds.
	if sent == 0 && tally.skipped > 0 {
		c.log.ErrorContext(ctx, "catalogcrawler: every record was skipped; sync not closed, nothing deleted",
			"networkId", network.ID, "schemaPack", schemaPack, "syncRunId", run.SyncRunID, "skipped", tally.skipped)
		return
	}

	// signals-search deletes only for a run it knows from an earlier page. An
	// exchange that now holds none would never be known, and every copy of its
	// withdrawn records would stay until it expires; an empty page opens the run.
	if tally.pages == 0 {
		if err := c.publishRecords(ctx, network.ID, &tally, run, []json.RawMessage{}); err != nil {
			c.log.ErrorContext(ctx, "catalogcrawler: opening the sync failed; nothing deleted",
				"networkId", network.ID, "schemaPack", schemaPack, "syncRunId", run.SyncRunID, "error", err)
			return
		}
	}

	final := run
	final.Complete = true
	res, err := c.records.Publish(ctx, final)
	if err != nil {
		c.log.ErrorContext(ctx, "catalogcrawler: closing the sync failed; nothing deleted",
			"networkId", network.ID, "schemaPack", schemaPack, "syncRunId", run.SyncRunID, "error", err)
		return
	}
	c.published(ctx, network.ID, &tally, res)
	c.log.InfoContext(ctx, "catalogcrawler: exchange synced",
		"networkId", network.ID, "schemaPack", schemaPack, "syncRunId", run.SyncRunID,
		"pages", tally.pages, "accepted", tally.accepted, "unchanged", tally.unchanged,
		"deleted", tally.deleted, "rejected", tally.rejected, "skipped", tally.skipped)
}

// publishRecords publishes one page of a run. A page signals-search refuses as too
// large is sent again as two halves; a single record it refuses stops the run.
func (c *networkCrawl) publishRecords(ctx context.Context, networkID string, tally *syncTally,
	run sink.SearchPublish, records []json.RawMessage) error {
	req := run
	req.Records = records
	res, err := c.records.Publish(ctx, req)
	if errors.Is(err, sink.ErrTooLarge) && len(records) > 1 {
		half := len(records) / 2
		c.log.WarnContext(ctx, "catalogcrawler: page too large for signals-search, sent in halves",
			"networkId", networkID, "syncRunId", run.SyncRunID, "records", len(records))
		if err := c.publishRecords(ctx, networkID, tally, run, records[:half]); err != nil {
			return err
		}
		return c.publishRecords(ctx, networkID, tally, run, records[half:])
	}
	if err != nil {
		return err
	}
	c.published(ctx, networkID, tally, res)
	return nil
}

// requiredRecordText are the fields signals-search refuses a whole page
// without. A record missing one is skipped here, so one bad record does not
// cost the page.
var requiredRecordText = []string{
	"item_id", "item_instance_url", "item_schema_url", "created_at", "updated_at", "lifecycle_status",
}

// recordsFor turns one page into publishable records under this run's scope,
// converting each with convert when set, and counts what it had to skip. A
// non-empty schemaURL (the agreement's mapTo) replaces each record's
// item_schema_url. An error other than a skipped record stops the run.
func recordsFor(page []json.RawMessage, scope model.ItemScope, schemaURL string, convert func(map[string]any) error) ([]json.RawMessage, int, error) {
	records := make([]json.RawMessage, 0, len(page))
	skipped := 0
	for _, raw := range page {
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil || !publishable(record) {
			skipped++
			continue
		}
		if convert != nil {
			if err := convert(record); err != nil {
				if errors.Is(err, errSkipRecord) {
					skipped++
					continue
				}
				return nil, skipped, err
			}
		}
		record["item_network"] = scope.Network
		record["item_domain"] = scope.Domain
		record["item_type"] = scope.ItemType
		if schemaURL != "" {
			record["item_schema_url"] = schemaURL
		}
		out, err := json.Marshal(record)
		if err != nil {
			skipped++
			continue
		}
		records = append(records, out)
	}
	return records, skipped, nil
}

// mapRecord converts one record with the agreed mapping file (S6): required,
// then response, on {"record": …}; the result gives item_state and, when
// present, item_locations. A refusal or a failed conversion skips the record;
// a mapping that cannot be read stops the run.
func (c *networkCrawl) mapRecord(ctx context.Context, ref string, record map[string]any) error {
	input := map[string]any{"record": record}
	if err := c.mapper.Verify(ctx, ref, input); err != nil {
		return mappingFailure(err)
	}
	out, err := c.mapper.Transform(ctx, ref, definition.DirectionResponse, input)
	if err != nil {
		return mappingFailure(err)
	}
	if len(out) == 0 {
		return fmt.Errorf("catalogcrawler: mapping %s has no response transform", ref)
	}
	var mapped struct {
		State     map[string]any `json:"item_state"`
		Locations []any          `json:"item_locations"`
	}
	if err := json.Unmarshal(out, &mapped); err != nil || mapped.State == nil {
		return fmt.Errorf("mapping %s gave no item_state: %w", ref, errSkipRecord)
	}
	record["item_state"] = mapped.State
	if mapped.Locations != nil {
		record["item_locations"] = mapped.Locations
	}
	return nil
}

// mappingFailure tells a refused or unconvertible record, which the mapper
// reports as a coded error, from a mapping it could not read at all.
func mappingFailure(err error) error {
	var coded *model.CodedErr
	if errors.As(err, &coded) {
		return fmt.Errorf("%w: %v", errSkipRecord, err)
	}
	return err
}

func publishable(record map[string]any) bool {
	for _, field := range requiredRecordText {
		if text, _ := record[field].(string); text == "" {
			return false
		}
	}
	_, isObject := record["item_state"].(map[string]any)
	return isObject
}
