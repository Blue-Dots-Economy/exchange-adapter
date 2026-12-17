package model

import (
	"net/url"
	"strings"
)

// ItemScope is what one Blue Dots schema pack covers: a network, a domain and
// an item type, as signals-search names them.
type ItemScope struct {
	Network  string `json:"item_network"`
	Domain   string `json:"item_domain"`
	ItemType string `json:"item_type"`
}

// ItemScopeOfPack reads the scope from a Blue Dots pack URL,
// …/schemas/<network>/<domain>/<item_type>/<file>. False when the URL has no
// such path.
func ItemScopeOfPack(pack string) (ItemScope, bool) {
	parsed, err := url.Parse(strings.TrimSpace(pack))
	if err != nil {
		return ItemScope{}, false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	for i := len(parts) - 5; i >= 0; i-- {
		if parts[i] != "schemas" {
			continue
		}
		scope := ItemScope{Network: parts[i+1], Domain: parts[i+2], ItemType: parts[i+3]}
		if scope.Network != "" && scope.Domain != "" && scope.ItemType != "" {
			return scope, true
		}
	}
	return ItemScope{}, false
}
