package catalogcrawler

// sample.go — one record of another exchange, asked for the way a sync asks:
// a signed discover index request, limit 1. Used to try a mapping on a real
// record before it is saved.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// KeysetReader reads this exchange's signing keyset.
type KeysetReader interface {
	Keyset(ctx context.Context, keyID string) (*model.Keyset, error)
}

// Sampler asks another exchange for a single record of one pack.
type Sampler struct{ caller *networkCaller }

// NewSampler signs as ourNetworkID with the keyset keys holds, as the crawler
// does with the key manager.
func NewSampler(ctx context.Context, ourNetworkID string, keys KeysetReader, timeout time.Duration, log *slog.Logger) (*Sampler, error) {
	caller, err := newNetworkCaller(ctx, networkCallerConfig{
		networkID:          ourNetworkID,
		keysFromKeyManager: true,
		discoverIndex:      true,
		timeout:            timeout,
		pageSize:           1,
	}, log)
	if err != nil {
		return nil, err
	}
	caller.useKeyManager(keys)
	return &Sampler{caller: caller}, nil
}

// Sample returns one record network shares for pack, or nil when it shares
// none. The network decides what we may see from the agreement it holds.
func (s *Sampler) Sample(ctx context.Context, network model.AdmittedNetwork, pack string) (json.RawMessage, error) {
	pack = strings.TrimSpace(pack)
	page, _, err := s.caller.discoverPage(ctx, network.ForSourcePack(pack), "", 0, 1)
	if err != nil {
		return nil, fmt.Errorf("asking %s for a sample of %s: %w", network.ID, pack, err)
	}
	if len(page) == 0 {
		return nil, nil
	}
	return page[0], nil
}
