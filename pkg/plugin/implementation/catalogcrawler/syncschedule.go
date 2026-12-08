package catalogcrawler

// syncschedule.go — how often each exchange is synced. Every exchange has its
// own interval (federationRefresh.<id>, else federationRefreshSeconds), never
// longer than half of how long it lets us keep its records, so a copy is
// renewed at least once before it expires.

import (
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

// refreshFor is how often one exchange is synced, and whether projectionTtl
// shortened it.
func (c *networkCrawl) refreshFor(network model.AdmittedNetwork) (every time.Duration, capped bool) {
	every = c.refresh
	if own, ok := c.refreshBy[network.ID]; ok {
		every = own
	}
	if half := network.ProjectionTTL / 2; network.ProjectionTTL > 0 && half < every {
		return half, true
	}
	return every, false
}

// due reports whether an exchange's interval has passed since its last sync.
// A twentieth of slack absorbs the tick landing a moment early.
func (c *networkCrawl) due(network model.AdmittedNetwork, now time.Time) bool {
	last, seen := c.lastSynced[network.ID]
	if !seen {
		return true
	}
	every, _ := c.refreshFor(network)
	return now.Round(0).Sub(last) >= every-every/20
}

// markSynced records the wall time of a sync; see dueEvery.due for why wall time.
func (c *networkCrawl) markSynced(id string, at time.Time) {
	if c.lastSynced == nil {
		c.lastSynced = map[string]time.Time{}
	}
	c.lastSynced[id] = at.Round(0)
}

// gate is how soon any of these exchanges can next be due: the shortest of
// their intervals. A capped interval is logged here, once per pass.
func (c *networkCrawl) gate(networks []model.AdmittedNetwork) time.Duration {
	shortest := shortestRefresh(c.refresh, c.refreshBy)
	for _, network := range networks {
		every, capped := c.refreshFor(network)
		if capped {
			c.log.Info("catalogcrawler: sync interval shortened to half of projectionTtl",
				"networkId", network.ID, "every", every, "projectionTtl", network.ProjectionTTL)
		}
		if every > 0 && (shortest <= 0 || every < shortest) {
			shortest = every
		}
	}
	return shortest
}

// shortestRefresh is the shortest configured interval.
func shortestRefresh(refresh time.Duration, refreshBy map[string]time.Duration) time.Duration {
	shortest := refresh
	for _, every := range refreshBy {
		if every > 0 && (shortest <= 0 || every < shortest) {
			shortest = every
		}
	}
	return shortest
}
